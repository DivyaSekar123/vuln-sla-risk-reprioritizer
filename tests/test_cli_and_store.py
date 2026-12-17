"""Integration tests for CLI exit codes, JSON/SQLite exports, and SQL views."""
from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vuln_sla.cli import main
from vuln_sla.store import query_view


class TestCliAndStore(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with patch("sys.stdout", out), patch("sys.stderr", err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_compare_advisory_returns_zero(self) -> None:
        code, stdout, stderr = self._run_cli(["prioritize", "--compare"])
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertIn("22.22%", stdout)
        self.assertIn("100.00%", stdout)

    def test_cli_strict_returns_one_when_cvss_misses_kevs(self) -> None:
        code, stdout, _ = self._run_cli(["prioritize", "--compare", "--strict"])
        self.assertEqual(code, 1)
        self.assertIn("Verdict: FAIL", stdout)

    def test_cli_default_top_queue_mode_prints_ranked_findings(self) -> None:
        code, stdout, _ = self._run_cli(["prioritize"])
        self.assertEqual(code, 0)
        self.assertIn("Top-15 Exposure-Weighted Remediation Queue:", stdout)
        self.assertIn("KEV", stdout)

    def test_cli_criticality_filter_internal_passes_strict(self) -> None:
        code, stdout, _ = self._run_cli(
            ["prioritize", "--criticality", "INTERNAL", "--compare", "--strict"]
        )
        self.assertEqual(code, 0)
        self.assertIn("Verdict: PASS", stdout)

    def test_cli_unknown_criticality_returns_two(self) -> None:
        code, _, stderr = self._run_cli(["prioritize", "--criticality", "NONEXISTENT"])
        self.assertEqual(code, 2)
        self.assertIn("INPUT ERROR", stderr)

    def test_cli_invalid_capacity_returns_two(self) -> None:
        code, _, stderr = self._run_cli(["prioritize", "--capacity", "0"])
        self.assertEqual(code, 2)
        self.assertIn("INPUT ERROR", stderr)

    def test_cli_valid_capacity_override_works(self) -> None:
        code, stdout, _ = self._run_cli(["prioritize", "--capacity", "20", "--compare"])
        self.assertEqual(code, 0)
        self.assertIn("Top-20", stdout)

    def test_cli_missing_assets_returns_two(self) -> None:
        code, _, stderr = self._run_cli(
            ["prioritize", "--assets", "/tmp/missing_assets_999.json"]
        )
        self.assertEqual(code, 2)
        self.assertIn("INPUT ERROR", stderr)

    def test_cli_export_json_writes_full_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "out.json"
            code, _, _ = self._run_cli(["prioritize", "--export-json", str(out_json)])
            self.assertEqual(code, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["summary"]["exposure_kevs_captured"], 18)
            self.assertEqual(len(data["findings"]), 120)

    def test_cli_export_db_populates_all_three_views(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vuln.sqlite3"
            code, _, _ = self._run_cli(["prioritize", "--export-db", str(db_path)])
            self.assertEqual(code, 0)
            crits = query_view(db_path, "v_criticality_capture_summary")
            missed = query_view(db_path, "v_missed_kevs_under_cvss")
            devs = query_view(db_path, "v_dev_sandbox_displacements")
            self.assertEqual(len(crits), 3)
            self.assertEqual(len(missed), 14)
            self.assertEqual(len(devs), 18)

    def test_query_view_rejects_unknown_view_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vuln.sqlite3"
            self._run_cli(["prioritize", "--export-db", str(db_path)])
            with self.assertRaises(ValueError):
                query_view(db_path, "v_fake_view")
