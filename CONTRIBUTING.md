# Contributing to csv-to-pbip

## Development Setup

```bash
uv sync
uv run pre-commit install
uv run pytest
uv run ruff check
uv run mypy src
```

## Non-Negotiable Architecture Rules
1. LLMs never write PBIR or TMDL directly (`LLM -> Pydantic Spec -> Deterministic Compiler -> Validator`).
2. Never commit secrets, `.env`, or raw datasets (`data/raw/`, `*.parquet`).
3. All tests and CI must pass offline without `ANTHROPIC_API_KEY` via `--mock`.
4. Use Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`, `ci:`).

## Recommended Branch Protection (`main`)
- Require a pull request before merging.
- Require status checks to pass before merging: `lint-type-test` (CI).
- Do not allow force pushes or branch deletions on `main`.
