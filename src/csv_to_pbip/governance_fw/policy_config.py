"""Versioned YAML loader and validator for governance.yaml and security.yaml."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from csv_to_pbip.governance_fw.models import DataClassification, PolicyAction


def _default_config_path(filename: str) -> Path:
    """Resolve YAML config from CWD, repo root, or wheel-bundled package directory."""
    candidates = (
        Path("config") / filename,
        Path(__file__).resolve().parents[3] / "config" / filename,
        Path(__file__).resolve().parents[1] / "_config" / filename,
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


DEFAULT_GOVERNANCE_CONFIG = _default_config_path("governance.yaml")
DEFAULT_SECURITY_CONFIG = _default_config_path("security.yaml")


def _default_classification_actions() -> dict[DataClassification, PolicyAction]:
    return {
        "PUBLIC": "ALLOW",
        "INTERNAL": "ALLOW",
        "CONFIDENTIAL": "MASK",
        "RESTRICTED": "BLOCK",
        "HIGHLY_SENSITIVE": "BLOCK",
    }


class RolePolicy(BaseModel):
    """RBAC permissions granted to a named role."""

    allowed_actions: list[PolicyAction] = Field(default_factory=list)
    max_classification: DataClassification = "PUBLIC"
    can_view_audit: bool = False
    can_manage_policy: bool = False
    allowed_tools: list[str] = Field(default_factory=list)


class AbacConfig(BaseModel):
    """Attribute-Based Access Control constraints."""

    require_tenant_match: bool = True
    allowed_purposes: list[str] = Field(
        default_factory=lambda: ["analytics", "reporting", "dashboard_generation"]
    )
    require_dataset_owner_or_grant: bool = True
    allow_reversible_masking: bool = False
    deny_on_uncertain_classification: bool = True
    uncertainty_threshold: float = 0.7


class TenantOverrideConfig(BaseModel):
    """Tenant-specific column policy overrides and extra blocked columns."""

    column_policies: dict[str, PolicyAction] = Field(default_factory=dict)
    default_action: PolicyAction | None = None


class GovernanceConfig(BaseModel):
    """Validated versioned governance policy configuration."""

    policy_version: str = "1.0.0"
    default_action: PolicyAction = "BLOCK"
    column_policies: dict[str, PolicyAction] = Field(default_factory=dict)
    classification_defaults: dict[DataClassification, PolicyAction] = Field(
        default_factory=_default_classification_actions
    )
    roles: dict[str, RolePolicy] = Field(default_factory=dict)
    abac: AbacConfig = Field(default_factory=AbacConfig)
    tenant_overrides: dict[str, TenantOverrideConfig] = Field(default_factory=dict)

    @property
    def policy_hash(self) -> str:
        canonical = json.dumps(self.model_dump(), sort_keys=True)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


class QuerySecurityConfig(BaseModel):
    """Hard limits for AST-validated DuckDB SQL queries."""

    max_result_rows: int = 500
    max_result_bytes: int = 524_288
    execution_timeout_seconds: float = 5.0
    allow_select_star: bool = False
    allow_system_catalogs: bool = False
    enforce_tenant_filter: bool = True
    read_only_mode: bool = True
    blocked_table_functions: list[str] = Field(
        default_factory=lambda: [
            "read_csv",
            "read_csv_auto",
            "read_parquet",
            "read_json",
            "read_json_auto",
            "read_ndjson",
            "glob",
            "parquet_scan",
            "csv_scan",
            "sqlite_scan",
            "postgres_scan",
            "http_get",
        ]
    )


class SecurityConfig(BaseModel):
    """Validated runtime security configuration."""

    security_version: str = "1.0.0"
    ingestion: dict[str, Any] = Field(default_factory=dict)
    presidio: dict[str, Any] = Field(default_factory=dict)
    query_security: QuerySecurityConfig = Field(default_factory=QuerySecurityConfig)
    output_security: dict[str, Any] = Field(default_factory=dict)
    audit: dict[str, Any] = Field(default_factory=dict)
    provider_privacy: dict[str, Any] = Field(default_factory=dict)


def load_governance_config(path: Path | None = None) -> GovernanceConfig:
    """Load and validate GovernanceConfig from YAML (fails closed on invalid file)."""
    target = path or _default_config_path("governance.yaml")
    if not target.is_file():
        return GovernanceConfig()
    raw: Any = yaml.safe_load(target.read_text(encoding="utf-8"))
    if raw is None:
        return GovernanceConfig()
    if not isinstance(raw, dict):
        raise ValueError(f"Governance config must be a YAML mapping: {target}")
    cfg = GovernanceConfig.model_validate(raw)
    # Normalize column override keys to lowercase for deterministic lookup
    norm_cols = {k.strip().lower(): v for k, v in cfg.column_policies.items()}
    norm_tenants = {
        tid: ov.model_copy(
            update={
                "column_policies": {k.strip().lower(): v for k, v in ov.column_policies.items()}
            }
        )
        for tid, ov in cfg.tenant_overrides.items()
    }
    return cfg.model_copy(update={"column_policies": norm_cols, "tenant_overrides": norm_tenants})


def load_security_config(path: Path | None = None) -> SecurityConfig:
    """Load and validate SecurityConfig from YAML."""
    target = path or _default_config_path("security.yaml")
    if not target.is_file():
        return SecurityConfig()
    raw: Any = yaml.safe_load(target.read_text(encoding="utf-8"))
    if raw is None:
        return SecurityConfig()
    if not isinstance(raw, dict):
        raise ValueError(f"Security config must be a YAML mapping: {target}")
    return SecurityConfig.model_validate(raw)
