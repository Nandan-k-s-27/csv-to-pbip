"""Fetch NYC 311 Service Requests (last 90 days, capped at 200k rows) into data/raw/."""

from __future__ import annotations

import argparse
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import polars as pl

ENDPOINT = "https://data.cityofnewyork.us/resource/erm2-nwe9.csv"


def fetch_nyc311(out_path: Path, limit: int = 200_000, days: int = 90) -> Path:
    """Download NYC 311 records from the Socrata API and save as Parquet or CSV."""
    since = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT00:00:00")
    params: dict[str, str | int] = {
        "$where": f"created_date >= '{since}'",
        "$limit": limit,
        "$order": "created_date DESC",
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        dir=out_path.parent,
        prefix=".nyc311_",
        suffix=".csv",
        delete=False,
    ) as tmp_fh:
        csv_tmp = Path(tmp_fh.name)
    try:
        with (
            httpx.Client(timeout=120.0, follow_redirects=True) as client,
            client.stream("GET", ENDPOINT, params=params) as resp,
        ):
            resp.raise_for_status()
            with csv_tmp.open("wb") as fh:
                for chunk in resp.iter_bytes():
                    fh.write(chunk)

        if out_path.suffix.lower() == ".csv":
            csv_tmp.replace(out_path)
        else:
            df = pl.read_csv(csv_tmp, infer_schema_length=10000, ignore_errors=True)
            df.write_parquet(out_path)
    finally:
        csv_tmp.unlink(missing_ok=True)
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Fetch NYC 311 Service Requests dataset.")
    parser.add_argument("--out", type=Path, default=Path("data/raw/nyc_311.parquet"))
    parser.add_argument("--limit", type=int, default=200_000)
    parser.add_argument("--days", type=int, default=90)
    args = parser.parse_args()
    out = fetch_nyc311(args.out, limit=args.limit, days=args.days)
    print(f"Saved NYC 311 dataset to {out}")


if __name__ == "__main__":
    main()
