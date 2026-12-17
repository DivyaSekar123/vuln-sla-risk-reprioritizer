"""Property-based and per-finding invariant tests across the 120-finding corpus."""
from __future__ import annotations

import unittest

from vuln_sla.adapter import load_findings_bundle
from vuln_sla.config import load_policy
from vuln_sla.engine import prioritize_findings


class TestFindingInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.findings = load_findings_bundle()
        cls.policy = load_policy()
        cls.scored, cls.summary = prioritize_findings(cls.findings, cls.policy)
        cls.by_id = {s.finding.finding_id: s for s in cls.scored}

    def test_ranks_form_exact_bijection_1_to_120(self) -> None:
        cvss_ranks = sorted(s.cvss_rank for s in self.scored)
        exp_ranks = sorted(s.exposure_rank for s in self.scored)
        self.assertEqual(cvss_ranks, list(range(1, 121)))
        self.assertEqual(exp_ranks, list(range(1, 121)))

    def test_sprint_selection_counts_match_capacity_exactly(self) -> None:
        self.assertEqual(sum(1 for s in self.scored if s.in_cvss_sprint), 30)
        self.assertEqual(sum(1 for s in self.scored if s.in_exposure_sprint), 30)

    def test_exposure_scores_are_non_increasing_by_rank(self) -> None:
        scores = [s.risk_score for s in self.scored]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_repeated_prioritizations_are_bit_for_bit_deterministic(self) -> None:
        scored2, summary2 = prioritize_findings(self.findings, self.policy)
        self.assertEqual([s.to_dict() for s in self.scored], [s.to_dict() for s in scored2])
        self.assertEqual(self.summary.to_dict(), summary2.to_dict())


def _add_kev_and_sandbox_tests() -> None:
    findings = load_findings_bundle()
    for f in findings:
        if f.is_kev:
            fid = f.finding_id

            def _make_kev_test(finding_id: str):
                def _test(self: TestFindingInvariants) -> None:
                    sf = self.by_id[finding_id]
                    self.assertTrue(sf.finding.is_kev)
                    self.assertTrue(sf.finding.internet_facing)
                    self.assertTrue(sf.in_exposure_sprint)
                    self.assertLessEqual(sf.exposure_rank, 18)

                return _test

            setattr(
                TestFindingInvariants,
                f"test_kev_captured_in_top18_{fid.lower().replace('-', '_')}",
                _make_kev_test(fid),
            )
        elif f.dev_sandbox_case:
            fid = f.finding_id

            def _make_dev_test(finding_id: str):
                def _test(self: TestFindingInvariants) -> None:
                    sf = self.by_id[finding_id]
                    self.assertTrue(sf.finding.dev_sandbox_case)
                    self.assertTrue(sf.in_cvss_sprint)
                    self.assertFalse(sf.in_exposure_sprint)
                    self.assertGreater(sf.exposure_rank, 30)

                return _test

            setattr(
                TestFindingInvariants,
                f"test_dev_sandbox_excluded_from_top30_{fid.lower().replace('-', '_')}",
                _make_dev_test(fid),
            )


_add_kev_and_sandbox_tests()
