# ADR-002: Choose Deterministic Python Stdlib and SQLite Over Black-Box ML Risk Scoring

- **Status:** Accepted
- **Date:** 2026-12-17

## Context

Commercial vulnerability prioritization platforms often wrap opaque gradient-boosted models or cloud SaaS APIs that cannot be audited offline by GRC teams or reproduced across Python versions in CI.

## Decision

Implement the reprioritization engine, JSONL wire adapter, CLI, and SQLite analytical store using only the Python 3.11+ standard library, exposing explicit policy multipliers in `configs/policy.json` and three committed SQL views (`v_criticality_capture_summary`, `v_missed_kevs_under_cvss`, `v_dev_sandbox_displacements`).

## Consequences

- Every rank change between CVSS-only and exposure-weighted queues is explainable by five visible multipliers and reproducible bit-for-bit offline.
- Security analysts can run ad-hoc SQL queries (`scripts/query_vuln_sla.sql`) on exported `.sqlite3` snapshots without standing up a SIEM or data warehouse.
- Non-linear interaction effects between compensating controls (WAF rules, mTLS, network segmentation) are not modeled by this multiplicative formula.
