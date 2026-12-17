# ADR-003: Measurement Boundary and Synthetic Vulnerability Corpus Limits

- **Status:** Accepted
- **Date:** 2026-12-17

## Context

An offline benchmark over 120 synthetic findings demonstrates structural ranking behavior under fixed capacity, but it cannot substitute for live scanner telemetry, reachability analysis, or asset-discovery hygiene in production.

## Decision

Document the explicit measurement boundary and sample-size resolution floors directly in `README.md` and `docs/metrics.json`:

1. **Resolution floors:** Across 120 findings, the minimum non-zero corpus step is `1/120` (`0.83%`). Across 18 KEV findings, each KEV equals `1/18` (`5.56%`); a `100.00%` (18/18) capture result carries a `5.56%` step floor.
2. **Compensating controls and reachability:** The model does not inspect whether a vulnerable library function is reachable at runtime or blocked by an upstream WAF/IPS signature.
3. **Asset metadata staleness:** If a newly exposed `ePHI` host is mislabeled as `INTERNAL` and `internet_facing=false` in CMDB exports, exposure-weighted ranking will under-score it until CMDB drift is corrected.

## Consequences

- Keeps published metrics grounded in declared corpus bounds rather than overstating real-world exploit prevention.
- Clarifies that asset inventory accuracy is the primary operational prerequisite for exposure-weighted SLAs.
