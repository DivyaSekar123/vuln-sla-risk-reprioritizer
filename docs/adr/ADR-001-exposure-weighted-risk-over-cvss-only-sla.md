# ADR-001: Rank Remediation Queues by Exposure-Weighted Risk Over Static CVSS

- **Status:** Accepted
- **Date:** 2026-12-17

## Context

Traditional vulnerability management SLAs sort scanner exports by static CVSS base score (for example, Critical 9.0+ within 15 days). Under fixed engineering patch capacity (30 patches per sprint), static CVSS treats an isolated internal dev-sandbox CVE (CVSS 9.9, non-exploited) as higher priority than an actively exploited CISA KEV vulnerability (CVSS 7.5 to 8.8) on an internet-facing `ePHI` or `CDE` production host.

## Decision

Rank findings using an explicit multiplicative risk formula combining CVSS base severity, EPSS exploitation probability (`0.35 + 0.65 * epss`), network exposure (`1.8` internet-facing vs `0.45` internal-only), asset criticality (`ePHI: 2.0`, `CDE: 1.75`, `INTERNAL: 0.40`), and active exploitation (`1.85` for CISA KEV).

## Consequences

- Lifts Top-30 sprint KEV capture from 22.22% (4/18) under CVSS-only to 100.00% (18/18) with the same 30-patch budget.
- Eliminates all 18 dev-sandbox displacements from the Top-30 queue (and fixes the v0.1.0 `CVSS * EPSS` blind spot that let 10 isolated dev boxes enter the sprint).
- Requires maintaining an accurate asset inventory (`data/asset_inventory.json`) tagging `asset_criticality` and `internet_facing` exposure.
