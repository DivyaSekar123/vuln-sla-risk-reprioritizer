"""Run all three deterministic vulnerability SLA experiments and write JSON outputs."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vuln_sla.adapter import load_findings_bundle  # noqa: E402
from vuln_sla.config import load_policy  # noqa: E402
from vuln_sla.engine import prioritize_findings  # noqa: E402

EXP_DIR = ROOT / "docs" / "experiments"


def run_exp1_cvss_vs_exposure() -> dict[str, object]:
    findings = load_findings_bundle()
    policy = load_policy()
    scored, summary = prioritize_findings(findings, policy)

    naive_policy = replace(policy, use_exposure_weighting=False)
    _, naive_summary = prioritize_findings(findings, naive_policy)

    missed_kevs = [
        s.to_dict() for s in scored if s.finding.is_kev and not s.in_cvss_sprint
    ]
    criticalities = [
        {"asset_criticality": k, **v} for k, v in summary.criticality_breakdown.items()
    ]
    payload: dict[str, object] = {
        "experiment": "exp1_cvss_vs_exposure",
        "total_findings": summary.total_findings,
        "sprint_capacity": summary.sprint_capacity,
        "total_kevs": summary.total_kevs,
        "cvss_kevs_captured": summary.cvss_kevs_captured,
        "cvss_kevs_missed": summary.cvss_kevs_missed,
        "cvss_kev_capture_pct": summary.cvss_kev_capture_pct,
        "exposure_kevs_captured": summary.exposure_kevs_captured,
        "exposure_kevs_missed": summary.exposure_kevs_missed,
        "exposure_kev_capture_pct": summary.exposure_kev_capture_pct,
        "cvss_dev_sandbox_selected": summary.cvss_dev_sandbox_selected,
        "exposure_dev_sandbox_selected": summary.exposure_dev_sandbox_selected,
        "cvss_risk_mass_pct": summary.cvss_risk_mass_pct,
        "exposure_risk_mass_pct": summary.exposure_risk_mass_pct,
        "war_story_comparison": {
            "v010_cvss_epss_dev_sandbox_selected": naive_summary.exposure_dev_sandbox_selected,
            "fixed_exposure_dev_sandbox_selected": summary.exposure_dev_sandbox_selected,
        },
        "criticalities": criticalities,
        "missed_kevs_under_cvss": missed_kevs,
    }
    (EXP_DIR / "exp1_cvss_vs_exposure.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )
    return payload


def run_exp2_capacity_budget_curve() -> dict[str, object]:
    findings = load_findings_bundle()
    base_policy = load_policy()
    curve = []
    for cap in (15, 20, 30, 45, 60):
        pol = replace(base_policy, sprint_capacity=cap)
        _, summary = prioritize_findings(findings, pol)
        curve.append(
            {
                "sprint_capacity": cap,
                "cvss_kevs_captured": summary.cvss_kevs_captured,
                "cvss_kev_capture_pct": summary.cvss_kev_capture_pct,
                "exposure_kevs_captured": summary.exposure_kevs_captured,
                "exposure_kev_capture_pct": summary.exposure_kev_capture_pct,
                "cvss_risk_mass_pct": summary.cvss_risk_mass_pct,
                "exposure_risk_mass_pct": summary.exposure_risk_mass_pct,
                "cvss_dev_sandbox_selected": summary.cvss_dev_sandbox_selected,
                "exposure_dev_sandbox_selected": summary.exposure_dev_sandbox_selected,
            }
        )
    payload: dict[str, object] = {
        "experiment": "exp2_capacity_budget_curve",
        "curve": curve,
    }
    (EXP_DIR / "exp2_capacity_budget_curve.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )
    return payload


def run_exp3_kev_capture_rate() -> dict[str, object]:
    findings = load_findings_bundle()
    base_policy = load_policy()
    cutoffs = []
    for n in (10, 18, 25, 30, 45, 60, 75):
        pol = replace(base_policy, sprint_capacity=n)
        _, summary = prioritize_findings(findings, pol)
        cutoffs.append(
            {
                "top_n": n,
                "cvss_kevs_captured": summary.cvss_kevs_captured,
                "cvss_kev_capture_pct": summary.cvss_kev_capture_pct,
                "exposure_kevs_captured": summary.exposure_kevs_captured,
                "exposure_kev_capture_pct": summary.exposure_kev_capture_pct,
            }
        )
    payload: dict[str, object] = {
        "experiment": "exp3_kev_capture_rate",
        "total_kevs": 18,
        "cutoffs": cutoffs,
    }
    (EXP_DIR / "exp3_kev_capture_rate.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )
    return payload


def main() -> int:
    EXP_DIR.mkdir(parents=True, exist_ok=True)
    e1 = run_exp1_cvss_vs_exposure()
    e2 = run_exp2_capacity_budget_curve()
    e3 = run_exp3_kev_capture_rate()
    print(
        f"Exp1: CVSS captures {e1['cvss_kevs_captured']}/{e1['total_kevs']} KEVs "
        f"({e1['cvss_kev_capture_pct']}%) vs Exposure {e1['exposure_kevs_captured']}/"
        f"{e1['total_kevs']} ({e1['exposure_kev_capture_pct']}%)"
    )
    c30 = [c for c in e2["curve"] if c["sprint_capacity"] == 30][0]  # type: ignore[index]
    print(
        f"Exp2: Risk mass at cap=30: CVSS {c30['cvss_risk_mass_pct']}% vs "
        f"Exposure {c30['exposure_risk_mass_pct']}%"
    )
    k18 = [c for c in e3["cutoffs"] if c["top_n"] == 18][0]  # type: ignore[index]
    print(
        f"Exp3: At Top-18 cutoff: Exposure hits {k18['exposure_kev_capture_pct']}% KEV capture "
        f"vs CVSS {k18['cvss_kev_capture_pct']}%"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
