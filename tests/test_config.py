"""Unit tests for vulnerability SLA policy loading and validation."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from vuln_sla.config import load_policy
from vuln_sla.models import InputContractError


class TestConfigLoading(unittest.TestCase):
    def test_default_policy_loads_expected_weights(self) -> None:
        policy = load_policy()
        self.assertEqual(policy.policy_version, "1.0.0")
        self.assertEqual(policy.sprint_capacity, 30)
        self.assertEqual(policy.min_kev_capture_rate_pct, 95.0)
        self.assertTrue(policy.use_exposure_weighting)
        self.assertEqual(policy.ephi_mult, 2.0)
        self.assertEqual(policy.cde_mult, 1.75)
        self.assertEqual(policy.internal_mult, 0.4)

    def test_missing_policy_file_raises_contract_error(self) -> None:
        with self.assertRaises(InputContractError):
            load_policy(Path("/tmp/missing_vuln_policy_999.json"))

    def test_malformed_json_raises_contract_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{broken", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_policy(bad)

    def test_non_object_json_raises_contract_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "list.json"
            bad.write_text("[]", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_policy(bad)

    def test_missing_required_keys_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "partial.json"
            bad.write_text(json.dumps({"policy_version": "1.0"}), encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_policy(bad)

    def _write_policy(self, tmp: str, overrides: dict[str, object]) -> Path:
        base: dict[str, object] = {
            "policy_version": "1.0.0",
            "strict_mode": False,
            "sprint_capacity": 30,
            "min_kev_capture_rate_pct": 95.0,
            "use_exposure_weighting": True,
            "exposure_multipliers": {"internet_facing": 1.8, "internal_only": 0.45},
            "criticality_multipliers": {"ePHI": 2.0, "CDE": 1.75, "INTERNAL": 0.4},
            "kev_multiplier": 1.85,
        }
        base.update(overrides)
        p = Path(tmp) / "policy.json"
        p.write_text(json.dumps(base), encoding="utf-8")
        return p

    def test_non_positive_sprint_capacity_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write_policy(tmp, {"sprint_capacity": 0})
            with self.assertRaises(InputContractError):
                load_policy(p)

    def test_invalid_min_kev_capture_rate_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write_policy(tmp, {"min_kev_capture_rate_pct": 120.0})
            with self.assertRaises(InputContractError):
                load_policy(p)

    def test_non_dict_multiplier_section_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write_policy(tmp, {"exposure_multipliers": [1.8, 0.45]})
            with self.assertRaises(InputContractError):
                load_policy(p)

    def test_kev_multiplier_below_one_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write_policy(tmp, {"kev_multiplier": 0.5})
            with self.assertRaises(InputContractError):
                load_policy(p)
