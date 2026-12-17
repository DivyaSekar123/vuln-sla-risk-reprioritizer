"""Deterministic 120-finding vulnerability corpus and asset inventory generator."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_ASSETS_PATH = ROOT / "data" / "asset_inventory.json"
DEFAULT_FINDINGS_PATH = ROOT / "data" / "vuln_findings.jsonl"


def build_vuln_corpus() -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Build deterministic (assets, 120 findings) covering ePHI, CDE, and INTERNAL hosts."""
    assets = [
        {"asset_id": "ephi-portal-01", "asset_criticality": "ePHI", "internet_facing": True},
        {"asset_id": "ephi-fhir-api", "asset_criticality": "ePHI", "internet_facing": True},
        {"asset_id": "ephi-claims-gw", "asset_criticality": "ePHI", "internet_facing": True},
        {"asset_id": "ephi-batch-int", "asset_criticality": "ePHI", "internet_facing": False},
        {"asset_id": "cde-pay-edge", "asset_criticality": "CDE", "internet_facing": True},
        {"asset_id": "cde-token-api", "asset_criticality": "CDE", "internet_facing": True},
        {"asset_id": "cde-settle-int", "asset_criticality": "CDE", "internet_facing": False},
        {"asset_id": "dev-sandbox-01", "asset_criticality": "INTERNAL", "internet_facing": False},
        {"asset_id": "dev-sandbox-02", "asset_criticality": "INTERNAL", "internet_facing": False},
        {"asset_id": "corp-wiki-int", "asset_criticality": "INTERNAL", "internet_facing": False},
        {"asset_id": "qa-runner-01", "asset_criticality": "INTERNAL", "internet_facing": False},
        {"asset_id": "stage-edge-01", "asset_criticality": "INTERNAL", "internet_facing": True},
    ]

    findings: list[dict[str, object]] = []
    idx = 1

    def add(
        cve: str,
        asset_id: str,
        cvss: float,
        epss: float,
        is_kev: bool,
        dev_sandbox: bool = False,
    ) -> None:
        nonlocal idx
        findings.append(
            {
                "finding_id": f"VULN-{idx:04d}",
                "cve_id": cve,
                "asset_id": asset_id,
                "cvss_score": cvss,
                "epss_score": epss,
                "is_kev": is_kev,
                "dev_sandbox_case": dev_sandbox,
            }
        )
        idx += 1

    # Group 1 (18 findings): True Tier-1 internet-facing KEVs on ePHI (10) and CDE (8)
    # Mix of Critical (9.8, 9.1) and High (8.8, 8.6, 7.8, 7.5) CVSS scores
    kev_specs = [
        ("CVE-2025-1001", "ephi-portal-01", 9.8, 0.94),
        ("CVE-2025-1002", "ephi-fhir-api", 9.8, 0.91),
        ("CVE-2025-1003", "cde-pay-edge", 9.8, 0.95),
        ("CVE-2025-1004", "cde-token-api", 9.8, 0.89),
        ("CVE-2025-1005", "ephi-claims-gw", 9.1, 0.88),
        ("CVE-2025-1006", "ephi-portal-01", 9.1, 0.86),
        ("CVE-2025-1007", "cde-pay-edge", 9.1, 0.85),
        ("CVE-2025-1008", "cde-token-api", 9.1, 0.84),
        ("CVE-2025-1009", "ephi-fhir-api", 8.8, 0.87),
        ("CVE-2025-1010", "ephi-claims-gw", 8.8, 0.83),
        ("CVE-2025-1011", "cde-pay-edge", 8.8, 0.82),
        ("CVE-2025-1012", "ephi-portal-01", 8.6, 0.81),
        ("CVE-2025-1013", "cde-token-api", 8.6, 0.79),
        ("CVE-2025-1014", "ephi-fhir-api", 8.6, 0.78),
        ("CVE-2025-1015", "ephi-claims-gw", 7.8, 0.82),
        ("CVE-2025-1016", "cde-pay-edge", 7.8, 0.80),
        ("CVE-2025-1017", "ephi-portal-01", 7.5, 0.79),
        ("CVE-2025-1018", "cde-token-api", 7.5, 0.78),
    ]
    for cve, asset, cvss, epss in kev_specs:
        add(cve, asset, cvss, epss, is_kev=True, dev_sandbox=False)

    # Group 2 (18 findings): Benign high-CVSS isolated INTERNAL dev-sandbox awkward cases
    # First 10 also have high EPSS (0.86-0.93) to expose the v0.1.0 CVSS*EPSS war-story bug!
    for i in range(18):
        asset = "dev-sandbox-01" if i % 2 == 0 else "dev-sandbox-02"
        cvss = 9.9 if i < 6 else (9.8 if i < 14 else 9.6)
        epss = round(0.93 - (i * 0.007), 3) if i < 10 else round(0.18 - ((i - 10) * 0.015), 3)
        add(f"CVE-2025-20{i+1:02d}", asset, cvss, epss, is_kev=False, dev_sandbox=True)

    # Group 3 (12 findings): Internal non-exploited Criticals on corp/QA hosts (CVSS 9.2-9.7)
    for i in range(12):
        asset = "corp-wiki-int" if i % 2 == 0 else "qa-runner-01"
        cvss = round(9.7 - (i * 0.04), 1)
        epss = round(0.12 + (i % 5) * 0.03, 3)
        add(f"CVE-2025-30{i+1:02d}", asset, cvss, epss, is_kev=False)

    # Group 4 (16 findings): Exposed High-severity non-KEV findings on ePHI/CDE
    for i in range(16):
        asset = ("ephi-portal-01", "ephi-fhir-api", "cde-pay-edge", "cde-token-api")[i % 4]
        cvss = round(8.5 - (i % 6) * 0.2, 1)
        epss = round(0.42 + (i % 6) * 0.05, 3)
        add(f"CVE-2025-40{i+1:02d}", asset, cvss, epss, is_kev=False)

    # Group 5 (18 findings): Internal ePHI/CDE batch hosts (non-internet-facing, High/Med)
    for i in range(18):
        asset = "ephi-batch-int" if i % 2 == 0 else "cde-settle-int"
        cvss = round(8.4 - (i % 8) * 0.25, 1)
        epss = round(0.22 + (i % 5) * 0.04, 3)
        add(f"CVE-2025-50{i+1:02d}", asset, cvss, epss, is_kev=False)

    # Group 6 (38 findings): Medium/High routine backlog across internal and staging hosts
    for i in range(38):
        asset = ("corp-wiki-int", "qa-runner-01", "stage-edge-01")[i % 3]
        cvss = round(7.4 - (i % 12) * 0.2, 1)
        epss = round(0.05 + (i % 7) * 0.03, 3)
        add(f"CVE-2025-60{i+1:02d}", asset, cvss, epss, is_kev=False)

    return assets, findings


def write_committed_fixtures(
    assets_path: Path = DEFAULT_ASSETS_PATH,
    findings_path: Path = DEFAULT_FINDINGS_PATH,
) -> None:
    """Materialize deterministic asset_inventory.json and vuln_findings.jsonl."""
    assets, findings = build_vuln_corpus()
    assets_path.parent.mkdir(parents=True, exist_ok=True)
    assets_path.write_text(
        json.dumps({"schema_version": "1.0", "assets": assets}, indent=2) + "\n",
        encoding="utf-8",
    )
    lines = [json.dumps(f) for f in findings]
    findings_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
