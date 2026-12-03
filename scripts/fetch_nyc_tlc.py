"""Fetch a recent monthly NYC TLC Yellow Taxi trip Parquet file into data/raw/."""

from __future__ import annotations

import argparse
from pathlib import Path

import httpx

DEFAULT_URL = "https://d37ci6vzurychx.cloudfront.net/trip-data/yellow_tripdata_2026-01.parquet"


def fetch_nyc_tlc(out_path: Path, url: str = DEFAULT_URL) -> Path:
    """Download NYC TLC trip Parquet file into data/raw/."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with (
        httpx.Client(timeout=120.0, follow_redirects=True) as client,
        client.stream("GET", url) as resp,
    ):
        resp.raise_for_status()
        with out_path.open("wb") as fh:
            for chunk in resp.iter_bytes():
                fh.write(chunk)
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Fetch NYC TLC Yellow Taxi Parquet dataset.")
    parser.add_argument("--out", type=Path, default=Path("data/raw/nyc_tlc.parquet"))
    parser.add_argument("--url", type=str, default=DEFAULT_URL)
    args = parser.parse_args()
    out = fetch_nyc_tlc(args.out, url=args.url)
    print(f"Saved NYC TLC dataset to {out}")


if __name__ == "__main__":
    main()
