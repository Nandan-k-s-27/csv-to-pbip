"""Microsoft Presidio integration with custom recognizers and transparent built-in fallback.

When `presidio-analyzer` and `presidio-anonymizer` (and a spaCy NLP model) are installed,
this module uses Presidio's real `AnalyzerEngine` and `AnonymizerEngine` with custom
recognizers for Indian PAN, Aadhaar, API keys, and JWT tokens. When Presidio is not
installed, it honestly reports `presidio_available=False` and runs deterministic
pattern/context/Luhn recognizers so PII detection still functions offline.
"""

from __future__ import annotations

import hashlib
import importlib
import re
from typing import Any

from pydantic import BaseModel, Field

from csv_to_pbip.governance import passes_luhn

CUSTOM_PATTERNS: list[tuple[str, re.Pattern[str], float, tuple[str, ...]]] = [
    ("EMAIL_ADDRESS", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), 0.9, ("email", "mail")),
    ("US_SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), 0.9, ("ssn", "social security")),
    ("INDIA_PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), 0.85, ("pan", "tax", "income")),
    ("INDIA_AADHAAR", re.compile(r"\b[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}\b"), 0.85, ("aadhaar", "aadhar", "uid")),
    (
        "PHONE_NUMBER",
        re.compile(
            r"(?<!\d)(?:\+\d{1,3}[-.\s](?:\(?\d{2,4}\)?[-.\s]\d{3,4}[-.\s]\d{3,4}|\d{4,5}[-.\s]\d{4,5})|\(\d{3}\)[-.\s]?\d{3}[-.\s]\d{4}|\d{3}-\d{3}-\d{4}|[6-9]\d{4}[-.\s]\d{5}|[6-9]\d{9})(?!\d)"
        ),
        0.75,
        ("phone", "mobile", "tel", "contact", "call"),
    ),
    ("PASSPORT_NUMBER", re.compile(r"\b[A-PR-WY][1-9]\d\s?\d{4}[1-9]\b"), 0.65, ("passport",)),
    ("IP_ADDRESS", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), 0.8, ("ip", "host", "client_ip")),
    (
        "API_KEY_OR_SECRET",
        re.compile(
            r"\b(?:AIza[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
        ),
        0.95,
        ("key", "token", "secret", "password", "auth"),
    ),
    ("CREDIT_CARD", re.compile(r"(?<![A-Za-z0-9_-])(?:\d[ -]?){13,19}(?![A-Za-z0-9_-])"), 0.9, ("card", "credit", "cc", "visa", "mastercard")),
    (
        "BANK_ACCOUNT",
        re.compile(r"(?<!\d)\d{9,18}(?!\d)"),
        0.55,
        ("bank", "account", "acct", "iban", "ifsc", "routing"),
    ),
]


class EntityDetection(BaseModel):
    """Single detected PII or secret span (never stores raw matched value)."""

    entity_type: str
    start: int
    end: int
    score: float
    engine: str


class PresidioStatus(BaseModel):
    """Truthful status of whether Microsoft Presidio is active or using fallback."""

    presidio_available: bool
    engine_name: str
    score_threshold: float
    init_error: str | None = None
    registered_custom_recognizers: list[str] = Field(default_factory=list)


class PresidioEngine:
    """Unified PII analyzer & anonymizer wrapping Microsoft Presidio with offline fallback."""

    def __init__(
        self,
        *,
        enabled_if_installed: bool = True,
        language: str = "en",
        score_threshold: float = 0.5,
    ) -> None:
        self.language = language
        self.score_threshold = score_threshold
        self._analyzer: Any = None
        self._anonymizer: Any = None
        self.presidio_available = False
        self.init_error: str | None = None
        self.registered_custom: list[str] = []

        if enabled_if_installed:
            self._try_init_presidio()

    def _try_init_presidio(self) -> None:
        try:
            analyzer_mod = importlib.import_module("presidio_analyzer")
            anonymizer_mod = importlib.import_module("presidio_anonymizer")
            analyzer_cls = analyzer_mod.AnalyzerEngine
            pattern_cls = analyzer_mod.Pattern
            recognizer_cls = analyzer_mod.PatternRecognizer
            anonymizer_cls = anonymizer_mod.AnonymizerEngine

            analyzer = analyzer_cls()
            for entity_type, compiled, score, context in CUSTOM_PATTERNS:
                if entity_type in ("INDIA_PAN", "INDIA_AADHAAR", "API_KEY_OR_SECRET"):
                    rec = recognizer_cls(
                        supported_entity=entity_type,
                        patterns=[pattern_cls(name=f"{entity_type}_pat", regex=compiled.pattern, score=score)],
                        context=list(context),
                    )
                    analyzer.registry.add_recognizer(rec)
                    self.registered_custom.append(entity_type)

            self._analyzer = analyzer
            self._anonymizer = anonymizer_cls()
            self.presidio_available = True
        except Exception as exc:
            self._analyzer = None
            self._anonymizer = None
            self.presidio_available = False
            self.init_error = f"{type(exc).__name__}: Presidio unavailable; using deterministic builtin recognizers."

    @property
    def engine_name(self) -> str:
        return "microsoft_presidio" if self.presidio_available else "deterministic_builtin"

    def status(self) -> PresidioStatus:
        return PresidioStatus(
            presidio_available=self.presidio_available,
            engine_name=self.engine_name,
            score_threshold=self.score_threshold,
            init_error=self.init_error,
            registered_custom_recognizers=list(self.registered_custom),
        )

    def analyze(self, text: str, *, column_context: str = "") -> list[EntityDetection]:
        """Analyze text for PII/secret spans using Presidio (when active) + builtin checks."""
        if not text:
            return []
        detections: list[EntityDetection] = []
        seen_spans: set[tuple[str, int, int]] = set()

        if self.presidio_available and self._analyzer is not None:
            results = self._analyzer.analyze(
                text=text,
                language=self.language,
                score_threshold=self.score_threshold,
            )
            for item in results:
                key = (str(item.entity_type), int(item.start), int(item.end))
                if key not in seen_spans:
                    seen_spans.add(key)
                    detections.append(
                        EntityDetection(
                            entity_type=key[0],
                            start=key[1],
                            end=key[2],
                            score=round(float(item.score), 3),
                            engine="microsoft_presidio",
                        )
                    )

        ctx_low = column_context.lower()
        for entity_type, pattern, base_score, ctx_words in CUSTOM_PATTERNS:
            has_context = any(w in ctx_low for w in ctx_words)
            for match in pattern.finditer(text):
                raw = match.group(0)
                if entity_type == "CREDIT_CARD":
                    digits = re.sub(r"[\s-]", "", raw)
                    if not passes_luhn(digits):
                        continue
                if entity_type == "BANK_ACCOUNT" and not has_context:
                    continue
                if entity_type == "PASSPORT_NUMBER" and not has_context:
                    continue
                score = min(1.0, base_score + (0.1 if has_context else 0.0))
                if score < self.score_threshold:
                    continue
                key = (entity_type, match.start(), match.end())
                if key not in seen_spans:
                    seen_spans.add(key)
                    detections.append(
                        EntityDetection(
                            entity_type=entity_type,
                            start=key[1],
                            end=key[2],
                            score=round(score, 3),
                            engine="deterministic_builtin",
                        )
                    )
        return detections

    def anonymize(
        self,
        text: str,
        *,
        action: str = "REDACT",
        column_context: str = "",
        hash_salt: str = "",
    ) -> str:
        """Redact, mask, or hash detected PII spans inside text."""
        if not text:
            return text
        detections = self.analyze(text, column_context=column_context)
        if not detections:
            return text

        # Merge overlapping spans from right to left so indices stay valid.
        spans = sorted(detections, key=lambda d: (d.start, -(d.end - d.start)))
        merged: list[EntityDetection] = []
        for d in spans:
            if not merged or d.start >= merged[-1].end:
                merged.append(d)
            elif d.end > merged[-1].end:
                merged[-1] = d.model_copy(update={"start": merged[-1].start})

        out = text
        for span in reversed(merged):
            segment = out[span.start : span.end]
            if action == "HASH":
                digest = hashlib.sha256(f"{hash_salt}:{segment}".encode()).hexdigest()[:12]
                repl = f"<HASH:{digest}>"
            elif action == "MASK":
                repl = "*" * min(len(segment), 8)
            else:
                repl = "[REDACTED]"
            out = out[: span.start] + repl + out[span.end :]
        return out
