"""Deterministic dataset ingestion, PII masking, profiling, and cleaning."""

from csv_to_pbip.ingest.cleaner import clean_dataframe, write_cleaned_outputs
from csv_to_pbip.ingest.loaders import load_dataset
from csv_to_pbip.ingest.multi_table import (
    MultiTableBundle,
    discover_table_files,
    load_multi_table_directory,
)
from csv_to_pbip.ingest.pii import collect_pii_value_fingerprints, detect_pii, mask_sample_rows
from csv_to_pbip.ingest.profiler import profile_dataframe

__all__ = [
    "MultiTableBundle",
    "clean_dataframe",
    "collect_pii_value_fingerprints",
    "detect_pii",
    "discover_table_files",
    "load_dataset",
    "load_multi_table_directory",
    "mask_sample_rows",
    "profile_dataframe",
    "write_cleaned_outputs",
]
