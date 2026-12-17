"""Pinned regression tests for the v0.1.0 CVSS * EPSS dev-sandbox ranking bug."""
from __future__ import annotations

from dataclasses import replace
import unittest

from vuln_sla.adapter import load_findings_bundle
from vuln_sla.config import load_policy
from vuln_sla.engine import prioritize_findings


class TestExposureWeightingRegression(unittest.TestCase):
    def test_exposure_weighting_eliminates_dev_sandbox_outranking_tier1_kevs(self) -> None:
        findings = load_findings_bundle()
        fixed_policy = load_policy()
        naive_policy = replace(fixed_policy, use_exposure_weighting=False)

        naive_scored, naive_summary = prioritize_findings(findings, naive_policy)
        fixed_scored, fixed_summary = prioritize_findings(findings, fixed_policy)

        # v0.1.0 naive CVSS*EPSS pushed 10 isolated dev-sandbox findings into top-30
        self.assertEqual(naive_summary.exposure_dev_sandbox_selected, 10)
        naive_by_id = {s.finding.finding_id: s for s in naive_scored}
        self.assertLess(
            naive_by_id["VULN-0019"].exposure_rank,
            naive_by_id["VULN-0017"].exposure_rank,
        )

        # Fixed exposure-weighted ranker drops dev-sandbox displacements to 0
        self.assertEqual(fixed_summary.exposure_dev_sandbox_selected, 0)
        self.assertEqual(fixed_summary.exposure_kevs_captured, 18)
        fixed_by_id = {s.finding.finding_id: s for s in fixed_scored}
        self.assertLess(
            fixed_by_id["VULN-0017"].exposure_rank,
            fixed_by_id["VULN-0019"].exposure_rank,
        )
        # All 18 internet-facing Tier-1 KEVs occupy ranks 1..18
        top18_kevs = sum(1 for s in fixed_scored[:18] if s.finding.is_kev)
        self.assertEqual(top18_kevs, 18)


if __name__ == "__main__":
    unittest.main()
