# Local Data Input Folders

Drop your local datasets here (all dataset files inside `source/` and `star_schema/` are `.gitignore`d so client data is never committed to Git).

## Folders

1. **`input/source/`** — Place **one** raw dataset file (`.csv`, `.tsv`, or `.parquet`) here when you want `csv-to-pbip` to design a star schema automatically.
2. **`input/star_schema/`** — Place pre-modeled **Fact + Dim** files (`.csv`, `.tsv`, and/or `.parquet` in any combination and any count) here. `csv-to-pbip` discovers table roles and relationships automatically each run.
3. **`output/`** — Single Power BI PBIP output folder. **Every new run replaces the previous output** inside `output/` (no historical copies accumulate).

## Running

```bash
# Automatically detects input/star_schema/ (if populated) or input/source/,
# replaces output/, and runs under default strict data governance:
uv run csv-to-pbip generate

# Or pass an explicit path and governance mode:
uv run csv-to-pbip generate input/star_schema --out output --governance zero_knowledge
uv run csv-to-pbip generate input/source/orders.csv --out output --governance airgap
```
