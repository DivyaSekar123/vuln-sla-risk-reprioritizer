"""Unit tests for asset inventory and vulnerability findings JSONL wire adapter."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from vuln_sla.adapter import load_findings_bundle
from vuln_sla.fixtures import build_vuln_corpus, write_committed_fixtures
from vuln_sla.models import InputContractError


class TestAdapterContract(unittest.TestCase):
    def test_default_corpus_loads_120_findings(self) -> None:
        findings = load_findings_bundle()
        self.assertEqual(len(findings), 120)
        self.assertEqual(sum(1 for f in findings if f.is_kev), 18)
        self.assertEqual(sum(1 for f in findings if f.dev_sandbox_case), 18)

    def test_fixtures_writer_materializes_valid_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            write_committed_fixtures(a, f)
            loaded = load_findings_bundle(a, f)
            self.assertEqual(len(loaded), 120)

    def test_missing_assets_file_rejected(self) -> None:
        with self.assertRaises(InputContractError):
            load_findings_bundle(assets_path=Path("/tmp/missing_assets_999.json"))

    def test_missing_findings_file_rejected(self) -> None:
        with self.assertRaises(InputContractError):
            load_findings_bundle(findings_path=Path("/tmp/missing_findings_999.jsonl"))

    def test_malformed_assets_json_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            a.write_text("{bad", encoding="utf-8")
            f.write_text("", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_findings_bundle(a, f)

    def test_missing_top_level_assets_key_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            a.write_text(json.dumps({"hosts": []}), encoding="utf-8")
            f.write_text("", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_findings_bundle(a, f)

    def test_non_dict_asset_entry_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            a.write_text(json.dumps({"assets": ["bad"]}), encoding="utf-8")
            f.write_text("", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_findings_bundle(a, f)

    def test_asset_missing_key_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            a.write_text(json.dumps({"assets": [{"asset_id": "x"}]}), encoding="utf-8")
            f.write_text("", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_findings_bundle(a, f)

    def test_invalid_asset_criticality_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            a.write_text(
                json.dumps(
                    {
                        "assets": [
                            {
                                "asset_id": "x",
                                "asset_criticality": "UNKNOWN",
                                "internet_facing": True,
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            f.write_text("", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_findings_bundle(a, f)

    def test_malformed_jsonl_line_rejected(self) -> None:
        assets, _ = build_vuln_corpus()
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            a.write_text(json.dumps({"assets": assets}), encoding="utf-8")
            f.write_text("{not-json\n", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_findings_bundle(a, f)

    def test_non_object_jsonl_line_rejected(self) -> None:
        assets, _ = build_vuln_corpus()
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            a.write_text(json.dumps({"assets": assets}), encoding="utf-8")
            f.write_text("[]\n", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_findings_bundle(a, f)

    def test_missing_finding_keys_rejected(self) -> None:
        assets, _ = build_vuln_corpus()
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            a.write_text(json.dumps({"assets": assets}), encoding="utf-8")
            f.write_text(json.dumps({"finding_id": "V-1"}) + "\n", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_findings_bundle(a, f)

    def test_duplicate_finding_id_rejected(self) -> None:
        assets, rows = build_vuln_corpus()
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            a.write_text(json.dumps({"assets": assets}), encoding="utf-8")
            f.write_text(json.dumps(rows[0]) + "\n" + json.dumps(rows[0]) + "\n", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_findings_bundle(a, f)

    def test_unknown_asset_reference_rejected(self) -> None:
        assets, rows = build_vuln_corpus()
        bad = dict(rows[0])
        bad["asset_id"] = "ghost-host"
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            a.write_text(json.dumps({"assets": assets}), encoding="utf-8")
            f.write_text(json.dumps(bad) + "\n", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_findings_bundle(a, f)

    def test_cvss_out_of_range_rejected(self) -> None:
        assets, rows = build_vuln_corpus()
        bad = dict(rows[0])
        bad["cvss_score"] = 11.2
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            a.write_text(json.dumps({"assets": assets}), encoding="utf-8")
            f.write_text(json.dumps(bad) + "\n", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_findings_bundle(a, f)

    def test_epss_out_of_range_rejected(self) -> None:
        assets, rows = build_vuln_corpus()
        bad = dict(rows[0])
        bad["epss_score"] = 1.5
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            a.write_text(json.dumps({"assets": assets}), encoding="utf-8")
            f.write_text(json.dumps(bad) + "\n", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_findings_bundle(a, f)

    def test_empty_findings_corpus_rejected(self) -> None:
        assets, _ = build_vuln_corpus()
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assets.json"
            f = Path(tmp) / "findings.jsonl"
            a.write_text(json.dumps({"assets": assets}), encoding="utf-8")
            f.write_text("\n   \n", encoding="utf-8")
            with self.assertRaises(InputContractError):
                load_findings_bundle(a, f)
