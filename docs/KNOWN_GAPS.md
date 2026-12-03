# Known Gaps & Limitations

This document records format uncertainties, environment limitations, and items not verified locally.

1. **Power BI Desktop Opening**: Generated PBIP projects (`examples/nyc-311`, `examples/nyc-tlc`) have not been interactively opened in Power BI Desktop in this environment. Validation relies on pinned Microsoft JSON Schemas (`schemas/`), structural TMDL checks, and reference integrity validators.
2. **Live DAX Execution Engine**: Live DAX query execution via local Analysis Services (`msmdsrv`) or Tabular Editor CLI requires Windows with Power BI Desktop / Analysis Services or Tabular Editor installed. Static DAX linting is verified locally; live DAX execution is delegated to the optional Windows CI job (`validate-pbip-windows.yml`) and was not executed locally.
3. **Real Anthropic API Mode**: `AnthropicClient` is tested with mocked SDK responses; live end-to-end runs against the Anthropic API were not executed because `ANTHROPIC_API_KEY` was not set in this environment. All end-to-end runs and evals were executed in `--mock` mode.
4. **GitHub Actions CI Status**: `gh` CLI is not installed in this environment, so remote GitHub Actions run status on `main` could not be queried from the terminal.
5. **PBIR Visual Property Bags**: Top-level `visualContainer` and `visualConfiguration` schemas are pinned and strictly enforced, while deep visual-specific `objects` formatting keys are only partially constrained by the public Microsoft JSON schema.
