"""Core typed models for the AI Data Governance Framework."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

DataClassification = Literal[
    "PUBLIC",
    "INTERNAL",
    "CONFIDENTIAL",
    "RESTRICTED",
    "HIGHLY_SENSITIVE",
]
CLASSIFICATION_RANK: dict[DataClassification, int] = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "RESTRICTED": 3,
    "HIGHLY_SENSITIVE": 4,
}

PolicyAction = Literal["ALLOW", "MASK", "TOKENIZE", "HASH", "REDACT", "BLOCK"]
SensitiveDomain = Literal["identity", "financial", "business", "technical", "general"]


class Principal(BaseModel):
    """Authenticated caller identity (human user or AI agent) evaluated by RBAC/ABAC."""

    user_id: str
    role: str
    tenant_id: str
    agent_id: str | None = None
    is_agent: bool = False
    clearance: DataClassification = "INTERNAL"
    dataset_grants: frozenset[str] = Field(default_factory=frozenset)


class AccessRequest(BaseModel):
    """Structured authorization request evaluated before any data leaves the backend."""

    principal: Principal
    dataset_id: str
    dataset_tenant_id: str
    dataset_owner_id: str = ""
    requested_columns: list[str]
    purpose: str
    session_id: str = ""
    request_reversible_mask: bool = False


class ColumnClassification(BaseModel):
    """Automatic multi-signal classification decision for a single column."""

    column_name: str
    classification: DataClassification
    domain: SensitiveDomain = "general"
    categories: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    signals: list[str] = Field(default_factory=list)
    needs_human_review: bool = False
    presidio_entities: dict[str, int] = Field(default_factory=dict)


class DatasetClassificationReport(BaseModel):
    """Classification summary for an entire dataset (never stores raw sensitive values)."""

    dataset_id: str
    scan_status: Literal["FULLY_SCANNED", "NOT_FULLY_SCANNED"]
    engine_used: str
    columns: dict[str, ColumnClassification] = Field(default_factory=dict)
    sensitive_columns: list[str] = Field(default_factory=list)
    review_required_columns: list[str] = Field(default_factory=list)


class ColumnPolicyDecision(BaseModel):
    """Final backend enforcement decision for a single column."""

    column_name: str
    classification: DataClassification
    action: PolicyAction
    allowed: bool
    reason: str
    needs_human_review: bool = False


class PolicyDecision(BaseModel):
    """Complete authorization & column transformation decision for an access request."""

    allowed: bool
    policy_version: str
    policy_hash: str
    reason: str
    approved_columns: list[str] = Field(default_factory=list)
    masked_columns: list[str] = Field(default_factory=list)
    tokenized_columns: list[str] = Field(default_factory=list)
    hashed_columns: list[str] = Field(default_factory=list)
    redacted_columns: list[str] = Field(default_factory=list)
    blocked_columns: list[str] = Field(default_factory=list)
    column_decisions: dict[str, ColumnPolicyDecision] = Field(default_factory=dict)
