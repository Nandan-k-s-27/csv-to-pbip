# Known Gaps & Limitations

This document records format uncertainties, environment limitations, and items not verified locally.

1. **Power BI Desktop Opening**: Generated PBIP projects have not been interactively opened in Power BI Desktop in this environment. Validation relies on pinned Microsoft JSON Schemas (`schemas/`), structural TMDL checks, and reference integrity validators.
2. **DAX Execution Engine**: Live DAX execution via local Analysis Services (`msmdsrv`) or Tabular Editor CLI requires Windows with Power BI Desktop / Analysis Services or Tabular Editor installed. On environments without .NET SDK / Tabular Editor, TMDL is validated via Python structural checks.
3. **PBIR Visual Property Bags**: While the top-level `visualContainer` and `visualConfiguration` schemas are pinned and enforced, deep visual-specific `objects` formatting keys (e.g., per-chart axis or legend property bags) are only partially constrained by the public JSON schema.
