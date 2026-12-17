"""Offline wire adapter joining vulnerability findings JSONL with asset inventory JSON."""
from __future__ import annotations

import json
from pathlib import Path

from vuln_sla.fixtures import DEFAULT_ASSETS_PATH, DEFAULT_FINDINGS_PATH
from vuln_sla.models import InputContractError, VulnFinding

VALID_CRITICALITIES = {"ePHI", "CDE", "INTERNAL"}


def load_findings_bundle(
    assets_path: Path | None = None,
    findings_path: Path | None = None,
) -> list[VulnFinding]:
    """Load, validate, and join asset inventory with vulnerability findings JSONL."""
    a_file = assets_path or DEFAULT_ASSETS_PATH
    f_file = findings_path or DEFAULT_FINDINGS_PATH

    if not a_file.exists():
        raise InputContractError(f"Asset inventory file not found: {a_file}")
    if not f_file.exists():
        raise InputContractError(f"Findings JSONL file not found: {f_file}")

    try:
        a_raw = json.loads(a_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise InputContractError(f"Malformed asset inventory JSON: {exc}") from exc

    if not isinstance(a_raw, dict) or "assets" not in a_raw:
        raise InputContractError("Asset inventory must contain top-level 'assets' list")

    asset_map: dict[str, tuple[str, bool]] = {}
    for entry in a_raw["assets"]:
        if not isinstance(entry, dict):
            raise InputContractError("Asset entries must be JSON objects")
        for req in ("asset_id", "asset_criticality", "internet_facing"):
            if req not in entry:
                raise InputContractError(f"Asset entry missing required key '{req}'")
        crit = str(entry["asset_criticality"])
        if crit not in VALID_CRITICALITIES:
            raise InputContractError(f"Invalid asset_criticality '{crit}'")
        asset_map[str(entry["asset_id"])] = (crit, bool(entry["internet_facing"]))

    findings: list[VulnFinding] = []
    seen_ids: set[str] = set()
    req_f = {"finding_id", "cve_id", "asset_id", "cvss_score", "epss_score", "is_kev"}

    for lineno, line in enumerate(f_file.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise InputContractError(f"Malformed JSONL at line {lineno}: {exc}") from exc
        if not isinstance(obj, dict):
            raise InputContractError(f"Finding at line {lineno} must be a JSON object")
        missing = sorted(req_f - set(obj.keys()))
        if missing:
            raise InputContractError(f"Line {lineno} missing keys: {', '.join(missing)}")
        fid = str(obj["finding_id"])
        if fid in seen_ids:
            raise InputContractError(f"Duplicate finding_id '{fid}'")
        seen_ids.add(fid)

        aid = str(obj["asset_id"])
        if aid not in asset_map:
            raise InputContractError(f"Finding '{fid}' references unknown asset '{aid}'")
        cvss = float(obj["cvss_score"])
        epss = float(obj["epss_score"])
        if not (0.0 <= cvss <= 10.0):
            raise InputContractError(f"CVSS score out of range [0, 10] on '{fid}'")
        if not (0.0 <= epss <= 1.0):
            raise InputContractError(f"EPSS score out of range [0, 1] on '{fid}'")

        crit, exposed = asset_map[aid]
        findings.append(
            VulnFinding(
                finding_id=fid,
                cve_id=str(obj["cve_id"]),
                asset_id=aid,
                asset_criticality=crit,
                internet_facing=exposed,
                is_kev=bool(obj["is_kev"]),
                cvss_score=cvss,
                epss_score=epss,
                dev_sandbox_case=bool(obj.get("dev_sandbox_case", False)),
            )
        )

    if not findings:
        raise InputContractError("Findings corpus cannot be empty")
    return findings
