# Changelog

All notable changes to `vuln-sla-risk-reprioritizer` are documented in this file.

## [1.0.0] - 2026-12-17

- Published complete 195+ line `README.md` with 15 machine-verified anchored receipts checked by `tools/check_numbers.py`.
- Verified offline `make verify` pass on a clean clone and confirmed break-the-checker failure on mutated README anchors.

## [0.3.0] - 2026-12-17

- Added GitHub Actions CI matrix across Python 3.11, 3.12, and 3.13 (`fail-fast: false`).
- Added three Architecture Decision Records including explicit measurement boundary and resolution floors (`ADR-003`).
- Generated dark hero banner SVG, light architecture SVG, two high-DPI matplotlib charts, contrast-verified executive report screenshot, 1280x640 OpenGraph social preview, real captured stdout replay (`demo.gif` and `demo.mp4`), and zero-CDN interactive GitHub Pages explorer (`docs/index.html`).

## [0.2.0] - 2026-12-17

- Added 87-test offline unittest suite achieving 99.45% AST line coverage (`junit.xml`, `coverage.json`).
- Added three deterministic experiments (`exp1_cvss_vs_exposure.json`, `exp2_capacity_budget_curve.json`, `exp3_kev_capture_rate.json`) and anchored receipts tooling.

## [0.1.0] - 2026-12-17

- Implemented core vulnerability SLA reprioritizer, JSONL wire adapter, SQLite store with three analytical views, and CLI (`--compare`, `--strict`, `--export-db`, `--export-json`).
- Subsequent Commit 3 fixed the v0.1.0 `CVSS * EPSS` blind spot with exposure, criticality, and KEV multipliers, dropping dev-sandbox displacements from 10 to 0 with a pinned regression test.
