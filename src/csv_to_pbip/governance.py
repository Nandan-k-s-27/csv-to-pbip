"""Zero-leakage data governance engine: policies, redaction, pseudonymization, DLP firewall, and audit log."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from csv_to_pbip.security.patterns import (
    CREDIT_CARD_VALUE_RE as _DLP_CARD_RE,
)
from csv_to_pbip.security.patterns import (
    EMAIL_VALUE_RE as _DLP_EMAIL_RE,
)
from csv_to_pbip.security.patterns import (
    INDIA_AADHAAR_VALUE_RE as _DLP_INDIA_AADHAAR_RE,
)
from csv_to_pbip.security.patterns import (
    INDIA_PAN_VALUE_RE as _DLP_INDIA_PAN_RE,
)
from csv_to_pbip.security.patterns import (
    IPV4_VALUE_RE as _DLP_IPV4_RE,
)
from csv_to_pbip.security.patterns import (
    PHONE_VALUE_RE as _DLP_PHONE_RE,
)
from csv_to_pbip.security.patterns import (
    SECRET_VALUE_RE as _DLP_SECRET_RE,
)
from csv_to_pbip.security.patterns import (
    US_SSN_VALUE_RE as _DLP_SSN_RE,
)
from csv_to_pbip.security.patterns import (
    passes_luhn,
)
from csv_to_pbip.specs.measures import MeasureSetSpec
from csv_to_pbip.specs.model import ModelSpec
from csv_to_pbip.specs.profile import ColumnProfile, ProfileSpec
from csv_to_pbip.specs.report import ReportSpec

GovernanceMode = Literal["strict", "zero_knowledge", "airgap", "standard"]
REDACTED_SOURCE = "<redacted>"

# Local path patterns (outbound DLP only; never log matched values).
_DLP_WIN_PATH_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\{1,2}[^\s\"',}\]]+")
_DLP_POSIX_PATH_RE = re.compile(r"(?<![:/\w])/(?:Users|home|root|mnt|var/data)/[^\s\"',}\]]+")

_STRUCTURAL_TABLES = frozenset({"Dim Date", "_Measures"})
_CANONICAL_DATE_COLS = frozenset(
    {"Date", "Year", "Quarter", "MonthNumber", "MonthName", "YearMonth"}
)


class GovernanceViolationError(RuntimeError):
    """Raised when an outbound LLM call or configuration violates data governance policy."""


class GovernancePolicy(BaseModel):
    """Enforceable privacy and egress controls for a pipeline run."""

    mode: GovernanceMode = "strict"
    allow_network_llm: bool = True
    include_sample_rows: bool = False
    include_top_values: bool = False
    include_value_stats: bool = False
    redact_paths: bool = True
    pseudonymize_schema: bool = False
    dlp_enforce: bool = True


def build_governance_policy(
    mode: GovernanceMode = "strict",
    *,
    include_sample_rows: bool = False,
) -> GovernancePolicy:
    """Resolve an explicit, fail-safe GovernancePolicy for the requested mode."""
    if mode == "airgap":
        return GovernancePolicy(
            mode="airgap",
            allow_network_llm=False,
            include_sample_rows=False,
            include_top_values=False,
            include_value_stats=False,
            redact_paths=True,
            pseudonymize_schema=False,
            dlp_enforce=True,
        )
    if mode == "zero_knowledge":
        return GovernancePolicy(
            mode="zero_knowledge",
            allow_network_llm=True,
            include_sample_rows=False,
            include_top_values=False,
            include_value_stats=False,
            redact_paths=True,
            pseudonymize_schema=True,
            dlp_enforce=True,
        )
    if mode == "standard":
        return GovernancePolicy(
            mode="standard",
            allow_network_llm=True,
            include_sample_rows=include_sample_rows,
            include_top_values=True,
            include_value_stats=True,
            redact_paths=True,
            pseudonymize_schema=False,
            dlp_enforce=True,
        )
    # Default: "strict" — metadata-only, zero raw rows/values/stats/paths + DLP egress firewall.
    return GovernancePolicy(
        mode="strict",
        allow_network_llm=True,
        include_sample_rows=False,
        include_top_values=False,
        include_value_stats=False,
        redact_paths=True,
        pseudonymize_schema=False,
        dlp_enforce=True,
    )


class DlpFinding(BaseModel):
    """Non-sensitive summary of a blocked DLP pattern match (never contains raw values)."""

    rule: str
    count: int


class AuditCallEvent(BaseModel):
    """Per-LLM-call governance audit record containing hashes and counts only."""

    agent: str
    payload_sha256: str
    bytes_sent: int
    network_egress: bool
    blocked: bool
    dlp_findings: list[DlpFinding] = Field(default_factory=list)
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class GovernanceAuditReport(BaseModel):
    """Audit artifact written to governance_audit.json (never stores raw client data)."""

    governance_mode: GovernanceMode
    allow_network_llm: bool
    direct_local_read: bool = True
    sample_rows_sent: int = 0
    top_values_sent: int = 0
    value_stats_sent: bool = False
    source_paths_redacted: bool = True
    pseudonymized_schema: bool = False
    pseudonymized_tables_count: int = 0
    pseudonymized_columns_count: int = 0
    source_file_count: int = 1
    pii_columns_detected: dict[str, str] = Field(default_factory=dict)
    network_calls_made: int = 0
    network_calls_blocked: int = 0
    dlp_checks_passed: bool = True
    calls: list[AuditCallEvent] = Field(default_factory=list)


def _format_dlp_block_message(agent_name: str, findings: list[DlpFinding]) -> str:
    summary = ", ".join(f"{f.rule}({f.count})" for f in findings)
    return (
        f"Outbound DLP blocked '{agent_name}' prompt due to potential client data leak: {summary}. "
        "No data was transmitted."
    )


def scan_prompt_for_leaks(
    text: str,
    *,
    forbidden_values: frozenset[str] = frozenset(),
    check_paths: bool = True,
) -> list[DlpFinding]:
    """Scan outbound prompt text for PII, secrets, paths, and protected PII cell values."""
    counts: dict[str, int] = {}

    def _record(rule: str, count: int) -> None:
        if count > 0:
            counts[rule] = counts.get(rule, 0) + count

    _record("email", len(_DLP_EMAIL_RE.findall(text)))
    _record("ssn", len(_DLP_SSN_RE.findall(text)))
    _record("india_pan", len(_DLP_INDIA_PAN_RE.findall(text)))
    _record("india_aadhaar", len(_DLP_INDIA_AADHAAR_RE.findall(text)))
    _record("phone", len(_DLP_PHONE_RE.findall(text)))
    _record("ipv4", len(_DLP_IPV4_RE.findall(text)))
    _record("api_key", len(_DLP_SECRET_RE.findall(text)))

    card_hits = 0
    for candidate in _DLP_CARD_RE.findall(text):
        digits = re.sub(r"[\s-]", "", candidate)
        if passes_luhn(digits):
            card_hits += 1
    _record("credit_card", card_hits)

    if check_paths:
        _record("local_path_windows", len(_DLP_WIN_PATH_RE.findall(text)))
        _record("local_path_posix", len(_DLP_POSIX_PATH_RE.findall(text)))

    if forbidden_values:
        low_text = text.lower()
        fp_hits = sum(1 for val in forbidden_values if len(val) >= 2 and val.lower() in low_text)
        _record("pii_value_fingerprint", fp_hits)

    return [DlpFinding(rule=r, count=c) for r, c in sorted(counts.items())]


def enforce_outbound_dlp(
    system_prompt: str,
    user_prompt: str,
    *,
    agent_name: str,
    forbidden_values: frozenset[str] = frozenset(),
    check_paths: bool = True,
) -> list[DlpFinding]:
    """Scan outbound prompts and raise GovernanceViolationError if any leak is detected."""
    combined = f"{system_prompt}\n{user_prompt}"
    findings = scan_prompt_for_leaks(
        combined,
        forbidden_values=forbidden_values,
        check_paths=check_paths,
    )
    if findings:
        raise GovernanceViolationError(_format_dlp_block_message(agent_name, findings))
    return findings


def redact_profile_for_llm(profile: ProfileSpec, policy: GovernancePolicy) -> ProfileSpec:
    """Return a copy of ProfileSpec stripped according to GovernancePolicy."""
    redacted_cols: list[ColumnProfile] = []
    for col in profile.columns:
        strip_values = col.is_pii or not policy.include_top_values
        strip_stats = col.is_pii or not policy.include_value_stats
        redacted_cols.append(
            col.model_copy(
                update={
                    "top_values": [] if strip_values else list(col.top_values),
                    "min_value": None if strip_stats else col.min_value,
                    "max_value": None if strip_stats else col.max_value,
                    "mean": None if strip_stats else col.mean,
                    "p25": None if strip_stats else col.p25,
                    "p50": None if strip_stats else col.p50,
                    "p75": None if strip_stats else col.p75,
                }
            )
        )
    return profile.model_copy(
        update={
            "source_path": REDACTED_SOURCE if policy.redact_paths else profile.source_path,
            "columns": redacted_cols,
            "sample_rows": list(profile.sample_rows) if policy.include_sample_rows else [],
            "sample_rows_included": bool(
                policy.include_sample_rows and profile.sample_rows_included
            ),
        }
    )


def redact_model_for_llm(model: ModelSpec, *, redact_paths: bool = True) -> ModelSpec:
    """Return a copy of ModelSpec with local filesystem paths and filenames stripped."""
    if not redact_paths:
        return model
    redacted_tables = [t.model_copy(update={"source_file": None}) for t in model.tables]
    return model.model_copy(
        update={
            "source_path_default": REDACTED_SOURCE,
            "tables": redacted_tables,
        }
    )


def _replace_tokens(text: str, mapping: dict[str, str], *, case_insensitive: bool = False) -> str:
    """Replace tokens with word boundaries, longest-first, to avoid partial corruption."""
    if not text or not mapping:
        return text
    ordered = sorted(mapping.items(), key=lambda kv: len(kv[0]), reverse=True)
    flags = re.IGNORECASE if case_insensitive else 0
    pattern = re.compile(r"\b(" + "|".join(re.escape(k) for k, _ in ordered) + r")\b", flags)
    if case_insensitive:
        lookup_ci = {k.lower(): v for k, v in mapping.items()}
        return pattern.sub(lambda m: lookup_ci.get(m.group(0).lower(), m.group(0)), text)
    return pattern.sub(lambda m: mapping[m.group(0)], text)


@dataclass
class SchemaPseudonymizer:
    """Reversible in-memory schema tokenizer for zero-knowledge AI mode.

    Replaces dataset, table, and column names with opaque tokens (dataset_1, tbl_1, col_01)
    before sending metadata to an LLM, then restores real names deterministically locally.
    The mapping lives solely in memory and is never persisted.
    """

    dataset_to_token: dict[str, str] = field(default_factory=dict)
    token_to_dataset: dict[str, str] = field(default_factory=dict)
    table_to_token: dict[str, str] = field(default_factory=dict)
    token_to_table: dict[str, str] = field(default_factory=dict)
    col_to_token: dict[str, str] = field(default_factory=dict)
    token_to_col_display: dict[str, str] = field(default_factory=dict)
    token_to_col_source: dict[str, str] = field(default_factory=dict)
    col_source_to_token: dict[str, str] = field(default_factory=dict)

    def _register_dataset(self, name: str) -> str:
        if name not in self.dataset_to_token:
            tok = f"dataset_{len(self.dataset_to_token) + 1}"
            self.dataset_to_token[name] = tok
            self.token_to_dataset[tok] = name
        return self.dataset_to_token[name]

    def _register_table(self, name: str) -> str:
        if name in _STRUCTURAL_TABLES:
            return name
        if name not in self.table_to_token:
            tok = f"tbl_{len(self.table_to_token) + 1}"
            self.table_to_token[name] = tok
            self.token_to_table[tok] = name
        return self.table_to_token[name]

    def _register_col(
        self,
        *,
        display_name: str,
        source_name: str,
        table_name: str | None = None,
    ) -> str:
        if table_name == "Dim Date" and display_name in _CANONICAL_DATE_COLS:
            return display_name
        existing = self.col_to_token.get(display_name) or self.col_source_to_token.get(source_name)
        if existing is not None:
            self.col_to_token.setdefault(display_name, existing)
            self.col_source_to_token.setdefault(source_name, existing)
            return existing
        tok = f"col_{len(self.token_to_col_display) + 1:02d}"
        self.col_to_token[display_name] = tok
        self.col_source_to_token[source_name] = tok
        self.token_to_col_display[tok] = display_name
        self.token_to_col_source[tok] = source_name
        return tok

    @property
    def _text_restore_map(self) -> dict[str, str]:
        merged: dict[str, str] = {}
        for tok, real in self.token_to_dataset.items():
            merged[tok] = real
            if "_" in tok:
                merged[tok.replace("_", " ")] = real.replace("_", " ").title()
        for tok, real in self.token_to_table.items():
            merged[tok] = real
            if "_" in tok:
                merged[tok.replace("_", " ")] = real
        for tok, real in self.token_to_col_display.items():
            merged[tok] = real
            if "_" in tok:
                merged[tok.replace("_", " ")] = real
        return merged

    def anonymize_profile(self, profile: ProfileSpec) -> ProfileSpec:
        ds_tok = self._register_dataset(profile.dataset_name)
        anon_cols: list[ColumnProfile] = []
        for col in profile.columns:
            tok = self._register_col(display_name=col.name, source_name=col.original_name)
            anon_cols.append(
                col.model_copy(
                    update={
                        "name": tok,
                        "original_name": tok,
                        "top_values": [],
                        "min_value": None,
                        "max_value": None,
                        "mean": None,
                        "p25": None,
                        "p50": None,
                        "p75": None,
                    }
                )
            )
        return profile.model_copy(
            update={
                "dataset_name": ds_tok,
                "source_path": REDACTED_SOURCE,
                "columns": anon_cols,
                "pk_candidates": [self.col_to_token.get(c, c) for c in profile.pk_candidates],
                "near_duplicate_pairs": [
                    (self.col_to_token.get(a, a), self.col_to_token.get(b, b))
                    for a, b in profile.near_duplicate_pairs
                ],
                "sample_rows": [],
                "sample_rows_included": False,
                "pii_masked_columns": [
                    self.col_to_token.get(c, c) for c in profile.pii_masked_columns
                ],
            }
        )

    def anonymize_model(self, model: ModelSpec) -> ModelSpec:
        anon_tables = []
        for table in model.tables:
            t_tok = self._register_table(table.name)
            anon_cols = []
            for col in table.columns:
                c_tok = self._register_col(
                    display_name=col.name,
                    source_name=col.source_column,
                    table_name=table.name,
                )
                anon_cols.append(
                    col.model_copy(
                        update={
                            "name": c_tok,
                            "source_column": c_tok,
                            "description": "",
                            "sort_by_column": (
                                self.col_to_token.get(col.sort_by_column, col.sort_by_column)
                                if col.sort_by_column
                                else None
                            ),
                        }
                    )
                )
            anon_tables.append(
                table.model_copy(
                    update={
                        "name": t_tok,
                        "source_file": None,
                        "source_columns": [
                            self.col_source_to_token.get(sc, sc) for sc in table.source_columns
                        ],
                        "columns": anon_cols,
                        "description": "",
                    }
                )
            )
        anon_rels = [
            rel.model_copy(
                update={
                    "name": f"rel_{idx}",
                    "from_table": self.table_to_token.get(rel.from_table, rel.from_table),
                    "from_column": self.col_to_token.get(rel.from_column, rel.from_column),
                    "to_table": self.table_to_token.get(rel.to_table, rel.to_table),
                    "to_column": self.col_to_token.get(rel.to_column, rel.to_column),
                }
            )
            for idx, rel in enumerate(model.relationships)
        ]
        return model.model_copy(
            update={
                "model_name": "model_1",
                "source_path_default": REDACTED_SOURCE,
                "tables": anon_tables,
                "relationships": anon_rels,
            }
        )

    def deanonymize_model(self, model: ModelSpec, *, source_path_default: str) -> ModelSpec:
        """Restore real dataset, table, and column names in a ModelSpec returned by an LLM."""
        restore = self._text_restore_map

        def _restore_label(value: str) -> str:
            return _replace_tokens(value, restore, case_insensitive=True)

        restored_tables = []
        table_rename_map: dict[str, str] = {}
        for table in model.tables:
            if table.name in _STRUCTURAL_TABLES:
                new_t_name = table.name
            elif table.name in self.token_to_table:
                new_t_name = self.token_to_table[table.name]
            else:
                new_t_name = _restore_label(table.name)
            table_rename_map[table.name] = new_t_name
            self.token_to_table.setdefault(table.name, new_t_name)
            self.table_to_token.setdefault(new_t_name, table.name)

            restored_cols = [
                col.model_copy(
                    update={
                        "name": self.token_to_col_display.get(col.name, _restore_label(col.name)),
                        "source_column": self.token_to_col_source.get(
                            col.source_column, col.source_column
                        ),
                        "description": _restore_label(col.description),
                        "sort_by_column": (
                            self.token_to_col_display.get(
                                col.sort_by_column, _restore_label(col.sort_by_column)
                            )
                            if col.sort_by_column
                            else None
                        ),
                    }
                )
                for col in table.columns
            ]
            restored_tables.append(
                table.model_copy(
                    update={
                        "name": new_t_name,
                        "source_columns": [
                            self.token_to_col_source.get(sc, sc) for sc in table.source_columns
                        ],
                        "columns": restored_cols,
                        "description": _restore_label(table.description),
                    }
                )
            )
        restored_rels = [
            rel.model_copy(
                update={
                    "name": _restore_label(rel.name),
                    "from_table": table_rename_map.get(
                        rel.from_table,
                        self.token_to_table.get(rel.from_table, _restore_label(rel.from_table)),
                    ),
                    "from_column": self.token_to_col_display.get(
                        rel.from_column, _restore_label(rel.from_column)
                    ),
                    "to_table": table_rename_map.get(
                        rel.to_table,
                        self.token_to_table.get(rel.to_table, _restore_label(rel.to_table)),
                    ),
                    "to_column": self.token_to_col_display.get(
                        rel.to_column, _restore_label(rel.to_column)
                    ),
                }
            )
            for rel in model.relationships
        ]
        return model.model_copy(
            update={
                "model_name": _restore_label(model.model_name),
                "source_path_default": source_path_default,
                "tables": restored_tables,
                "relationships": restored_rels,
            }
        )

    def deanonymize_measures(self, measures: MeasureSetSpec) -> MeasureSetSpec:
        restore = self._text_restore_map

        def _restore_col(value: str | None) -> str | None:
            if not value:
                return None
            return self.token_to_col_display.get(
                value, _replace_tokens(value, restore, case_insensitive=True)
            )

        def _restore_tbl(value: str | None) -> str | None:
            return self.token_to_table.get(value, value) if value else None

        def _restore_text(value: str | None) -> str | None:
            return _replace_tokens(value, restore, case_insensitive=True) if value else None

        restored = [
            m.model_copy(
                update={
                    "name": _replace_tokens(m.name, restore, case_insensitive=True),
                    "table": self.token_to_table.get(m.table, m.table),
                    "base_table": _restore_tbl(m.base_table),
                    "column": _restore_col(m.column),
                    "numerator_measure": _restore_text(m.numerator_measure),
                    "denominator_measure": _restore_text(m.denominator_measure),
                    "start_date_column": _restore_col(m.start_date_column),
                    "end_date_column": _restore_col(m.end_date_column),
                    "category_table": _restore_tbl(m.category_table),
                    "dimension_column": _restore_col(m.dimension_column),
                    "description": _replace_tokens(m.description, restore, case_insensitive=True),
                }
            )
            for m in measures.measures
        ]
        return measures.model_copy(update={"measures": restored})

    def deanonymize_report(self, report: ReportSpec) -> ReportSpec:
        restore = self._text_restore_map
        restored_pages = []
        for page in report.pages:
            restored_visuals = []
            for vis in page.visuals:
                restored_bindings = []
                for b in vis.bindings:
                    entity = self.token_to_table.get(
                        b.entity, _replace_tokens(b.entity, restore, case_insensitive=True)
                    )
                    prop = (
                        _replace_tokens(b.property, restore, case_insensitive=True)
                        if b.is_measure
                        else self.token_to_col_display.get(
                            b.property, _replace_tokens(b.property, restore, case_insensitive=True)
                        )
                    )
                    restored_bindings.append(
                        b.model_copy(update={"entity": entity, "property": prop})
                    )
                restored_visuals.append(
                    vis.model_copy(
                        update={
                            "title": _replace_tokens(vis.title, restore, case_insensitive=True),
                            "alt_text": _replace_tokens(
                                vis.alt_text, restore, case_insensitive=True
                            ),
                            "bindings": restored_bindings,
                        }
                    )
                )
            restored_pages.append(
                page.model_copy(
                    update={
                        "display_name": _replace_tokens(
                            page.display_name, restore, case_insensitive=True
                        ),
                        "visuals": restored_visuals,
                    }
                )
            )
        return report.model_copy(
            update={
                "report_name": _replace_tokens(report.report_name, restore, case_insensitive=True),
                "pages": restored_pages,
            }
        )


class GovernedLLMClient:
    """Enforcing proxy wrapping any LLMClient with air-gap checks, DLP scanning, and auditing."""

    def __init__(
        self,
        inner: Any,
        policy: GovernancePolicy,
        audit: GovernanceAuditReport,
        forbidden_values: frozenset[str] = frozenset(),
        *,
        is_mock: bool = False,
    ) -> None:
        if not policy.allow_network_llm and not is_mock:
            raise GovernanceViolationError(
                f"Governance mode '{policy.mode}' forbids network LLM clients; use --mock."
            )
        self.inner = inner
        self.policy = policy
        self.audit = audit
        self.forbidden_values = forbidden_values
        self.is_mock = is_mock

    def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        schema: type[BaseModel],
        agent_name: str = "agent",
    ) -> Any:
        combined = f"{system_prompt}\n{user_prompt}"
        payload_sha = hashlib.sha256(combined.encode("utf-8")).hexdigest()[:16]
        bytes_sent = len(combined.encode("utf-8"))

        findings: list[DlpFinding] = []
        if self.policy.dlp_enforce:
            findings = scan_prompt_for_leaks(
                combined,
                forbidden_values=self.forbidden_values,
                check_paths=self.policy.redact_paths,
            )
            if findings and not self.is_mock:
                self.audit.network_calls_blocked += 1
                self.audit.dlp_checks_passed = False
                self.audit.calls.append(
                    AuditCallEvent(
                        agent=agent_name,
                        payload_sha256=payload_sha,
                        bytes_sent=0,
                        network_egress=True,
                        blocked=True,
                        dlp_findings=findings,
                    )
                )
                raise GovernanceViolationError(_format_dlp_block_message(agent_name, findings))

        if not self.is_mock:
            self.audit.network_calls_made += 1
        self.audit.calls.append(
            AuditCallEvent(
                agent=agent_name,
                payload_sha256=payload_sha,
                bytes_sent=0 if self.is_mock else bytes_sent,
                network_egress=not self.is_mock,
                blocked=False,
                dlp_findings=findings,
            )
        )
        return self.inner.complete(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            schema=schema,
            agent_name=agent_name,
        )
