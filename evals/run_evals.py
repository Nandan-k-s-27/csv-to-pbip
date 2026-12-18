"""Evaluation harness for csv-to-pbip across benchmark datasets."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path
from typing import Any

from csv_to_pbip.agents import AnalysisAgent, GeminiClient, LLMClient, MockClient
from csv_to_pbip.cli import _load_dotenv
from csv_to_pbip.ingest import load_dataset, profile_dataframe
from csv_to_pbip.pipeline import run_pipeline

EVALS_DIR = Path(__file__).resolve().parent
DATASETS_DIR = EVALS_DIR / "datasets"
LABELS_DIR = EVALS_DIR / "labels"
RESULTS_DIR = EVALS_DIR / "results"


def run_evals(mock: bool = True) -> dict[str, Any]:
    """Run all eval datasets and compute schema, TMDL, DAX lint, role accuracy, cost, and latency."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []

    for csv_path in sorted(DATASETS_DIR.glob("*.csv")):
        name = csv_path.stem
        label_path = LABELS_DIR / f"{name}.json"
        labels: dict[str, str] = (
            json.loads(label_path.read_text(encoding="utf-8")).get("column_roles", {})
            if label_path.is_file()
            else {}
        )

        # Evaluate column role accuracy using the requested mode
        df, _ = load_dataset(csv_path)
        prof = profile_dataframe(df, dataset_name=name, source_path=str(csv_path))
        eval_client: LLMClient = MockClient() if mock else GeminiClient()
        analysis = AnalysisAgent(eval_client).run(prof).spec
        pred_roles = {c.name: c.role for c in analysis.columns}
        matched = sum(1 for col, role in labels.items() if pred_roles.get(col) == role)
        role_acc = round((matched / len(labels)) * 100.0, 1) if labels else 0.0

        with tempfile.TemporaryDirectory() as tmp:
            manifest = run_pipeline(csv_path, Path(tmp) / name, mock=mock)

        rows.append(
            {
                "dataset": name,
                "rows": prof.row_count,
                "cols": prof.column_count,
                "schema_valid": manifest.validation.schema_valid,
                "tmdl_valid": manifest.validation.tmdl_valid,
                "dax_lint_valid": manifest.validation.dax_lint_valid,
                "integrity_valid": manifest.validation.integrity_valid,
                "measures_count": manifest.validation.measures_checked,
                "role_accuracy_pct": role_acc,
                "cost_usd": manifest.total_cost_usd,
                "latency_ms": manifest.total_duration_ms,
            }
        )

    n = len(rows) or 1
    summary = {
        "mode": "mock" if mock else "gemini",
        "datasets_evaluated": len(rows),
        "schema_validity_rate_pct": round(sum(1 for r in rows if r["schema_valid"]) / n * 100, 1),
        "tmdl_parse_rate_pct": round(sum(1 for r in rows if r["tmdl_valid"]) / n * 100, 1),
        "measure_lint_pass_rate_pct": round(sum(1 for r in rows if r["dax_lint_valid"]) / n * 100, 1),
        "avg_role_accuracy_pct": round(sum(r["role_accuracy_pct"] for r in rows) / n, 1),
        "total_cost_usd": round(sum(r["cost_usd"] for r in rows), 6),
        "avg_latency_ms": round(sum(r["latency_ms"] for r in rows) / n, 2),
        "runs": rows,
    }

    (RESULTS_DIR / "eval_report.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )

    md_lines = [
        "| Dataset | Schema Valid | TMDL Valid | DAX Lint | Role Accuracy | Measures | Cost (USD) | Latency (ms) |",
        "| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    md_lines.extend(
        f"| `{r['dataset']}` | {'PASS' if r['schema_valid'] else 'FAIL'} | "
        f"{'PASS' if r['tmdl_valid'] else 'FAIL'} | "
        f"{'PASS' if r['dax_lint_valid'] else 'FAIL'} | "
        f"{r['role_accuracy_pct']}% | {r['measures_count']} | "
        f"${r['cost_usd']:.4f} | {r['latency_ms']:.1f} |"
        for r in rows
    )
    (RESULTS_DIR / "eval_summary.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    _load_dotenv()
    parser = argparse.ArgumentParser(description="Run csv-to-pbip eval suite.")
    parser.add_argument("--real", action="store_true", help="Use real Gemini API instead of mock.")
    args = parser.parse_args()
    res = run_evals(mock=not args.real)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
