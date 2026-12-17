<p align="center">
  <img src="docs/banner.svg" alt="vuln-sla-risk-reprioritizer hero banner" width="100%">
</p>

<p align="center">
  <a href="https://github.com/DivyaSekar123/vuln-sla-risk-reprioritizer/actions/workflows/ci.yml"><img src="https://github.com/DivyaSekar123/vuln-sla-risk-reprioritizer/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://DivyaSekar123.github.io/vuln-sla-risk-reprioritizer/"><img src="https://img.shields.io/badge/Interactive-Explorer-0284c7" alt="Interactive Explorer"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.11%20|%203.12%20|%203.13-3776ab" alt="Python"></a>
  <a href="docs/metrics.json"><img src="https://img.shields.io/badge/Tests-87%20passing-16a34a" alt="Tests"></a>
  <a href="docs/metrics.json"><img src="https://img.shields.io/badge/Coverage-99.45%25-16a34a" alt="Coverage"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-475569" alt="License"></a>
</p>

<p align="center">
  <strong>A deterministic, offline vulnerability SLA risk reprioritizer that ranks remediation queues by exposure, asset criticality, EPSS, and CISA KEV status under fixed patch capacity.</strong>
</p>

## The structural impossibility

A CVSS-only vulnerability SLA queue ranks findings by static severity score, so it cannot distinguish an internet-facing CISA KEV/exploited CVE on a Tier-1 `ePHI` or `CDE` host from an isolated internal dev-sandbox CVE with the same CVSS 9.8 or 9.9 score when remediation capacity is fixed. Three operational questions this repository answers that a CVSS-sorted scanner export cannot:

1. Under a fixed 30-patch sprint budget, how many actively exploited internet-facing Tier-1 KEVs are silently missed because internal dev-sandbox Criticals consume the top of the CVSS queue?
2. How much total exposure-weighted risk mass is actually retired across varying sprint capacity budgets (15 to 60 patches) under CVSS-only versus exposure-weighted ranking?
3. What remediation cutoff (`Top-N`) is required to reach 100% KEV capture under static CVSS versus exposure-weighted prioritization?

## Uncomfortable numbers first

On the committed 3-tier asset corpus (**120 vulnerability findings** across `ePHI`, `CDE`, and `INTERNAL` hosts, fixed Top-30 sprint capacity, zero external runtime dependencies):

- **14 of 18 internet-facing KEVs missed** under CVSS-only sorting (**22.22% CVSS-only KEV capture**): the legacy CVSS queue fills 26 of 30 sprint slots with `INTERNAL` hosts, including all **18 dev-sandbox findings under CVSS-only**.
- **Exposure-weighted recovery:** switching to exposure-weighted ranking achieves **100.00% exposure-weighted KEV capture** (`18/18` KEVs patched) and lifts retired risk mass from **19.64% CVSS risk mass** to **84.97% exposure-weighted risk mass** using the exact same 30-patch budget.
- **Cutoff efficiency:** exposure-weighted ranking captures **18/18 KEVs at Top-18**, whereas static CVSS still captures only **14/18 KEVs at Top-60 under CVSS** (needing 75 patches to clear all 18 KEVs).
- **Resolution floors:** across 120 findings, the minimum non-zero corpus step is `1/120` (**0.83% corpus resolution floor**). Across 18 KEV findings, each KEV equals `1/18` (**5.56% KEV step floor**), bounding any 100% capture claim on this sample.

All figures are verified by **87 tests** at **99.45% line coverage** and three deterministic experiments, re-checked directly against this README by `tools/check_numbers.py` in CI.

## Quickstart

Prerequisites: Python 3.11+ (zero external runtime packages; `pyyaml` is optional for workflow YAML validation, and `matplotlib`/`pillow`/`ffmpeg` are only required to regenerate charts, social preview cards, and terminal replay videos).

```bash
git clone https://github.com/DivyaSekar123/vuln-sla-risk-reprioritizer.git
cd vuln-sla-risk-reprioritizer

# 1. Compare CVSS-only vs exposure-weighted Top-30 sprint queues (offline)
PYTHONPATH=src python3 -m vuln_sla.cli prioritize --compare

# 2. Enforce strict CI SLA gate (exits 1 when CVSS baseline misses KEV floor)
PYTHONPATH=src python3 -m vuln_sla.cli prioritize --compare --strict

# 3. Export findings into SQLite and inspect the three committed analytical views
PYTHONPATH=src python3 -m vuln_sla.cli prioritize --export-db /tmp/vuln_sla.sqlite3

# 4. Run the complete offline verification gate (Unix/macOS or Windows cmd.exe)
make verify
# On Windows without GNU make:
verify.bat
```

## 1. Static CVSS wastes 26 of 30 sprint slots on internal hosts

Comparing Top-30 sprint allocation across asset tiers (`docs/experiments/exp1_cvss_vs_exposure.json`) reveals why CVSS-only SLAs leave internet-facing `ePHI` and `CDE` hosts exposed:

| Asset Criticality | Total Findings | Total KEVs | CVSS Top-30 Selected | Exposure Top-30 Selected | CVSS KEVs Captured | Exposure KEVs Captured |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ePHI` | 27 | 10 | 2 | 18 | 2 | 10 |
| `CDE` | 25 | 8 | 2 | 12 | 2 | 8 |
| `INTERNAL` | 68 | 0 | 26 | 0 | 0 | 0 |
| **TOTAL** | **120** | **18** | **30** | **30** | **4 (22.22%)** | **18 (100.00%)** |

Under static CVSS, 18 isolated dev-sandbox findings (`CVSS 9.6` to `9.9`) and 8 internal corp/QA Criticals consume 26 of the 30 available engineering slots, pushing 14 internet-facing `ePHI`/`CDE` KEVs (`CVSS 7.5` to `9.1`) out of the sprint entirely.

![Top-30 sprint capacity allocation by asset criticality](docs/charts/cvss_vs_exposure_allocation.png)

## 2. Architecture and capacity budget curve

![Vuln SLA risk reprioritizer architecture](docs/architecture.svg)

Sweeping sprint capacity from `15` to `60` patches (`docs/experiments/exp2_capacity_budget_curve.json`) shows that exposure-weighted ranking retires more than 4x the risk mass at capacity 30 and reaches full KEV coverage at capacity 20:

| Sprint Capacity | CVSS KEVs Captured | Exposure KEVs Captured | CVSS Risk Mass Retired | Exposure Risk Mass Retired | CVSS Dev-Sandbox Noise | Exposure Dev-Sandbox Noise |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 15 | 4 / 18 (22.22%) | 15 / 18 (83.33%) | 18.77% | 58.47% | 11 | 0 |
| 20 | 4 / 18 (22.22%) | 18 / 18 (100.00%) | 19.06% | 70.66% | 14 | 0 |
| 30 | 4 / 18 (22.22%) | 18 / 18 (100.00%) | 19.64% | 84.97% | 18 | 0 |
| 45 | 14 / 18 (77.78%) | 18 / 18 (100.00%) | 58.87% | 93.27% | 18 | 0 |
| 60 | 14 / 18 (77.78%) | 18 / 18 (100.00%) | 72.98% | 96.11% | 18 | 0 |

## 3. KEV capture rate curve across Top-N cutoffs

Tracing KEV capture across cutoffs from `Top-10` to `Top-75` (`docs/experiments/exp3_kev_capture_rate.json`) quantifies the exact patch-budget penalty of static severity sorting:

| Cutoff (`Top-N`) | CVSS-Only KEVs Captured | Exposure-Weighted KEVs Captured |
| ---: | ---: | ---: |
| Top-10 | 4 / 18 (22.22%) | 10 / 18 (55.56%) |
| Top-18 | 4 / 18 (22.22%) | 18 / 18 (100.00%) |
| Top-25 | 4 / 18 (22.22%) | 18 / 18 (100.00%) |
| Top-30 | 4 / 18 (22.22%) | 18 / 18 (100.00%) |
| Top-45 | 14 / 18 (77.78%) | 18 / 18 (100.00%) |
| Top-60 | 14 / 18 (77.78%) | 18 / 18 (100.00%) |
| Top-75 | 18 / 18 (100.00%) | 18 / 18 (100.00%) |

![KEV capture rate across sprint capacity budgets](docs/charts/kev_capture_budget_curve.png)

## 4. Engineering war story: the v0.1.0 CVSS * EPSS blind spot

In `v0.1.0`, the initial reprioritizer multiplied `cvss_score * epss_score` without checking `internet_facing`, `asset_criticality`, or `is_kev`. Because 10 isolated `INTERNAL` dev-sandbox findings carried both high CVSS (`9.8` to `9.9`) and high EPSS (`0.867` to `0.930`), `v0.1.0` produced **10 dev-sandbox displacements in v0.1.0** inside the Top-30 sprint and ranked isolated `dev-sandbox-01` (`VULN-0019`, score `9.207`) above internet-facing Tier-1 `ephi-portal-01` KEV `VULN-0017` (`CVSS 7.5`, `EPSS 0.79`, score `5.925`).

Commit 3 replaced the naive product with explicit exposure, criticality, and KEV multipliers (`CVSS * (0.35 + 0.65 * EPSS) * exposure_mult * criticality_mult * kev_mult`), pinned by `tests/test_war_story_regression.py`. That single change dropped dev-sandbox noise to **0 dev-sandbox displacements after fix** and placed all 18 internet-facing Tier-1 KEVs into ranks `#1` through `#18`.

| Finding | Asset (`Criticality`) | Exposure & KEV | CVSS / EPSS | CVSS Rank | Exposure Rank | Sprint Outcome |
| --- | --- | --- | ---: | ---: | ---: | --- |
| `VULN-0015` | `ephi-claims-gw` (`ePHI`) | Internet + KEV | 7.8 / 0.820 | #65 (MISS) | #13 (PATCH) | Promoted into Top-18 |
| `VULN-0016` | `cde-pay-edge` (`CDE`) | Internet + KEV | 7.8 / 0.800 | #66 (MISS) | #17 (PATCH) | Promoted into Top-18 |
| `VULN-0017` | `ephi-portal-01` (`ePHI`) | Internet + KEV | 7.5 / 0.790 | #71 (MISS) | #16 (PATCH) | Promoted into Top-18 |
| `VULN-0018` | `cde-token-api` (`CDE`) | Internet + KEV | 7.5 / 0.780 | #72 (MISS) | #18 (PATCH) | Promoted into Top-18 |
| `VULN-0019` | `dev-sandbox-01` (`INTERNAL`) | Internal, Non-KEV | 9.9 / 0.930 | #1 (WASTE) | #62 (DEFER) | Removed from Top-30 |
| `VULN-0020` | `dev-sandbox-02` (`INTERNAL`) | Internal, Non-KEV | 9.9 / 0.923 | #2 (WASTE) | #63 (DEFER) | Removed from Top-30 |
| `VULN-0021` | `dev-sandbox-01` (`INTERNAL`) | Internal, Non-KEV | 9.9 / 0.916 | #3 (WASTE) | #64 (DEFER) | Removed from Top-30 |
| `VULN-0022` | `dev-sandbox-02` (`INTERNAL`) | Internal, Non-KEV | 9.9 / 0.909 | #4 (WASTE) | #66 (DEFER) | Removed from Top-30 |


## 5. Executive report preview and real terminal replay

![Executive vulnerability SLA audit report preview](docs/screenshots/vuln_report_preview.png)

![Real stdout terminal replay](docs/demo.gif)

An offline, zero-CDN interactive explorer is published via GitHub Pages at [DivyaSekar123.github.io/vuln-sla-risk-reprioritizer](https://DivyaSekar123.github.io/vuln-sla-risk-reprioritizer/) (source in `docs/index.html`).

## 6. Measurement boundary and limitations

As documented in [ADR-003](docs/adr/ADR-003-measurement-boundary-and-synthetic-vuln-corpus-limits.md):

- **Resolution floors:** Across 120 findings, one finding equals `0.83%` (**0.83% corpus resolution floor**). Across 18 KEVs, one KEV equals `5.56%` (**5.56% KEV step floor**).
- **No runtime reachability or compensating controls:** The scorer does not inspect call-graph reachability or WAF/IPS virtual patching signatures.
- **CMDB metadata dependency:** Exposure-weighted ranking relies on accurate `internet_facing` and `asset_criticality` tags in `data/asset_inventory.json`; mislabeled production hosts will be under-scored until inventory drift is fixed.

## Layout, exit codes, and reproduction

```text
configs/policy.json             # Sprint capacity, KEV capture floor, exposure & criticality weights
data/vuln_schema.sql            # SQLite schema + 3 analytical views
data/asset_inventory.json       # Committed 12-host CMDB inventory (ePHI, CDE, INTERNAL)
data/vuln_findings.jsonl        # Committed 120-finding corpus with CVSS, EPSS, KEV, dev-sandbox tags
scripts/query_vuln_sla.sql      # Reusable SQL diagnostic queries for exported SLA databases
scripts/verify_offline.sh       # Unix offline verification wrapper
verify.bat                      # Windows Command Prompt offline verification script
src/vuln_sla/                   # Core library (models, config, fixtures, adapter, engine, store, cli)
experiments/run_all.py          # 3 deterministic experiments -> docs/experiments/*.json
tools/                          # Test runner, linter, hygiene gate, receipts, renderers, demo recorder
docs/                           # Banner, architecture SVG, charts, screenshot, demo GIF/MP4, ADRs, Explorer
```

CLI exit codes cleanly distinguish SLA gate breaches from invalid input payloads:

- `0`: Prioritization completed in advisory mode, or CVSS baseline meets configured KEV capture floor.
- `1`: Strict SLA breach (`--strict` or `"strict_mode": true` when CVSS baseline KEV capture falls below `min_kev_capture_rate_pct`).
- `2`: Input contract failure (missing file, malformed JSON/JSONL, unknown asset ID, out-of-range CVSS/EPSS, non-positive capacity, or unknown criticality filter).

```bash
make hygiene      # Zero em dashes, zero AI trailers, zero forbidden files, valid YAML, badge URL casing
make lint         # AST syntax validation + 100-char line length check
make test         # 87 unittest cases + AST line coverage (junit.xml, coverage.json)
make receipts     # Regenerate docs/metrics.json and verify anchored phrases in README.md
make verify       # Runs hygiene, lint, test, and check_numbers.py against committed docs/metrics.json
```

## Tech stack and ADRs

| Component | Role | Why chosen here |
| --- | --- | --- |
| Python 3.11+ stdlib | Risk scoring engine & CLI | Zero runtime dependencies for air-gapped GRC audits and bit-for-bit deterministic CI |
| SQLite (`vuln_schema.sql`) | Persisted SLA audit views | Enables ad-hoc SQL prioritization queries (`scripts/query_vuln_sla.sql`) without a SIEM |
| JSON/JSONL wire adapter (`adapter.py`) | Scanner + CMDB ingestion gate | Decouples scoring math from Qualys/Tenable/CrowdStrike SDKs and validates bounds (exit 2) |
| Matplotlib, Pillow & FFmpeg | Charts, screenshot, social card, demo replay | Reproducible offline visual evidence and real stdout replay with zero browser flakes |

- [ADR-001: Rank Remediation Queues by Exposure-Weighted Risk Over Static CVSS](docs/adr/ADR-001-exposure-weighted-risk-over-cvss-only-sla.md)
- [ADR-002: Choose Deterministic Python Stdlib and SQLite Over Black-Box ML Risk Scoring](docs/adr/ADR-002-deterministic-stdlib-and-sqlite-over-blackbox-ml-scoring.md)
- [ADR-003: Measurement Boundary and Synthetic Vulnerability Corpus Limits](docs/adr/ADR-003-measurement-boundary-and-synthetic-vuln-corpus-limits.md)

## The Pivot and future work

**Out of scope (the Pivot):** Live scanner API connectors (Tenable, Qualys, Wiz) and automated Jira ticket creation are intentionally excluded. Trigger condition to add them: an AppSec team triaging 5,000+ weekly findings where manual JSONL export cadence lags daily CISA KEV catalog updates.

Next logical v2 milestones:

- Add a SARIF and CycloneDX VEX ingestion converter feeding directly into `adapter.py`.
- Model compensating-control modifiers (WAF virtual patch, mTLS isolation) as bounded policy discounts.
- Track first v2 operational metric: **mean time to remediate internet-facing Tier-1 KEVs** across monthly patch cycles.
