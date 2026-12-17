"""Unit tests for the vulnerability SLA reprioritization engine."""
from __future__ import annotations

from dataclasses import replace
import unittest

from vuln_sla.adapter import load_findings_bundle
from vuln_sla.config import load_policy
from vuln_sla.engine import compute_risk_score, prioritize_findings


class TestEnginePrioritization(unittest.TestCase):
    def setUp(self) -> None:
        self.findings = load_findings_bundle()
        self.policy = load_policy()
        self.scored, self.summary = prioritize_findings(self.findings, self.policy)
        self.by_id = {s.finding.finding_id: s for s in self.scored}

    def test_cvss_only_misses_14_of_18_internet_facing_kevs(self) -> None:
        self.assertEqual(self.summary.total_kevs, 18)
        self.assertEqual(self.summary.cvss_kevs_captured, 4)
        self.assertEqual(self.summary.cvss_kevs_missed, 14)
        self.assertEqual(self.summary.cvss_kev_capture_pct, 22.22)

    def test_exposure_weighted_captures_all_18_kevs_in_top_30(self) -> None:
        self.assertEqual(self.summary.exposure_kevs_captured, 18)
        self.assertEqual(self.summary.exposure_kevs_missed, 0)
        self.assertEqual(self.summary.exposure_kev_capture_pct, 100.0)

    def test_cvss_only_fills_18_sprint_slots_with_dev_sandbox_findings(self) -> None:
        self.assertEqual(self.summary.dev_sandbox_cases, 18)
        self.assertEqual(self.summary.cvss_dev_sandbox_selected, 18)
        self.assertEqual(self.summary.exposure_dev_sandbox_selected, 0)

    def test_exposure_weighted_captures_more_total_risk_mass_than_cvss(self) -> None:
        self.assertGreater(
            self.summary.exposure_risk_mass_pct,
            self.summary.cvss_risk_mass_pct,
        )

    def test_criticality_breakdown_allocates_zero_internal_slots_in_top_30(self) -> None:
        bd = self.summary.criticality_breakdown
        self.assertEqual(bd["ePHI"]["exposure_selected"], 18)
        self.assertEqual(bd["CDE"]["exposure_selected"], 12)
        self.assertEqual(bd["INTERNAL"]["exposure_selected"], 0)
        self.assertEqual(bd["INTERNAL"]["cvss_selected"], 26)

    def test_internet_facing_ephi_kev_outranks_internal_dev_cvss_99(self) -> None:
        ephi_kev = self.by_id["VULN-0017"]
        dev_crit = self.by_id["VULN-0019"]
        self.assertLess(ephi_kev.finding.cvss_score, dev_crit.finding.cvss_score)
        self.assertGreater(ephi_kev.risk_score, dev_crit.risk_score)
        self.assertLess(ephi_kev.exposure_rank, dev_crit.exposure_rank)

    def test_capacity_curve_monotonically_increases_kev_capture(self) -> None:
        cvss_caps = []
        exp_caps = []
        for cap in (15, 20, 30, 45, 60):
            pol = replace(self.policy, sprint_capacity=cap)
            _, s = prioritize_findings(self.findings, pol)
            cvss_caps.append(s.cvss_kevs_captured)
            exp_caps.append(s.exposure_kevs_captured)
        self.assertEqual(cvss_caps, sorted(cvss_caps))
        self.assertEqual(exp_caps, sorted(exp_caps))
        self.assertEqual(exp_caps[1], 18)

    def test_risk_score_respects_kev_multiplier_and_exposure(self) -> None:
        base = self.by_id["VULN-0001"].finding
        score_high = compute_risk_score(base, self.policy)
        low_pol = replace(self.policy, kev_multiplier=1.0)
        score_no_kev = compute_risk_score(base, low_pol)
        self.assertGreater(score_high, score_no_kev)

    def test_serialization_to_dict_for_finding_and_summary(self) -> None:
        fd = self.by_id["VULN-0001"].to_dict()
        self.assertEqual(fd["finding_id"], "VULN-0001")
        self.assertTrue(fd["is_kev"])
        sd = self.summary.to_dict()
        self.assertEqual(sd["exposure_kevs_captured"], 18)
