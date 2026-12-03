# Dataset Sources & Licenses

Raw datasets are stored locally in `data/raw/` (gitignored) and never committed to the repository.

| Dataset | Source URL / Endpoint | Retrieval Date | License / Terms |
| --- | --- | --- | --- |
| NYC 311 Service Requests (2020–Present, `erm2-nwe9`) | `https://data.cityofnewyork.us/resource/erm2-nwe9.csv` ([Portal](https://data.cityofnewyork.us/Social-Services/311-Service-Requests-from-2020-to-Present/erm2-nwe9)) | 2026-12-04 | NYC Open Data Terms of Use (Public Domain / Open Data) |
| NYC TLC Yellow Taxi Trip Records (`2026-01`) | `https://d37ci6vzurychx.cloudfront.net/trip-data/yellow_tripdata_2026-01.parquet` ([Portal](https://www.nyc.gov/site/tlc/about/tlc-trip-record-data.page)) | 2026-12-04 | NYC Open Data / NYC TLC Terms of Use |
| Eval Sample: `nyc_311_sample.csv` | `evals/datasets/nyc_311_sample.csv` (schema derived from `erm2-nwe9`) | 2026-12-04 | NYC Open Data Terms of Use |
| Eval Sample: `nyc_tlc_sample.csv` | `evals/datasets/nyc_tlc_sample.csv` (schema derived from NYC TLC Yellow Taxi) | 2026-12-04 | NYC TLC Terms of Use |
| Eval Benchmark: `ecommerce_orders.csv` | `evals/datasets/ecommerce_orders.csv` (synthetic retail orders) | 2026-12-04 | MIT |
| Eval Benchmark: `saas_subscriptions.csv` | `evals/datasets/saas_subscriptions.csv` (synthetic SaaS MRR) | 2026-12-04 | MIT |
| Eval Benchmark: `support_tickets.csv` | `evals/datasets/support_tickets.csv` (synthetic IT SLA + PII email) | 2026-12-04 | MIT |
