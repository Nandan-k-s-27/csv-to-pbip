# ADR-003: Pinned Vendored PBIR & PBIP JSON Schemas

## Status
Accepted

## Context
Validating PBIR JSON against live remote schema URLs is slow, flaky in CI, and breaks offline execution.

## Decision
Official Microsoft PBIP and PBIR JSON schemas from `microsoft/json-schemas` are vendored under `schemas/` with exact versions recorded in `schemas/VERSIONS.md`. Validation uses `jsonschema` with an offline `referencing.Registry`.

## Consequences
- Offline CI and `--mock` runs validate every generated PBIR file deterministically.
- Upgrading Power BI schema versions is an explicit, reviewable PR updating `schemas/` and `schemas/VERSIONS.md`.
