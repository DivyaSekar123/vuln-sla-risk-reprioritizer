"""Collect verified metrics from experiments and coverage.json into docs/metrics.json."""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    cov = json.loads((ROOT / "coverage.json").read_text(encoding="utf-8"))
    exp1 = json.loads(
        (ROOT / "docs/experiments/exp1_cvss_vs_exposure.json").read_text(encoding="utf-8")
    )
    exp2 = json.loads(
        (ROOT / "docs/experiments/exp2_capacity_budget_curve.json").read_text(encoding="utf-8")
    )
    exp3 = json.loads(
        (ROOT / "docs/experiments/exp3_kev_capture_rate.json").read_text(encoding="utf-8")
    )

    total = int(exp1["total_findings"])
    cap = int(exp1["sprint_capacity"])
    total_kevs = int(exp1["total_kevs"])
    cvss_kev = int(exp1["cvss_kevs_captured"])
    cvss_missed = int(exp1["cvss_kevs_missed"])
    cvss_pct = float(exp1["cvss_kev_capture_pct"])
    exp_kev = int(exp1["exposure_kevs_captured"])
    exp_pct = float(exp1["exposure_kev_capture_pct"])
    cvss_dev = int(exp1["cvss_dev_sandbox_selected"])
    v010_dev = int(exp1["war_story_comparison"]["v010_cvss_epss_dev_sandbox_selected"])
    fixed_dev = int(exp1["exposure_dev_sandbox_selected"])
    cvss_mass = float(exp1["cvss_risk_mass_pct"])
    exp_mass = float(exp1["exposure_risk_mass_pct"])

    k18 = [c for c in exp3["cutoffs"] if c["top_n"] == 18][0]
    k60 = [c for c in exp3["cutoffs"] if c["top_n"] == 60][0]
    res_floor = round(100.0 / total, 2)
    kev_floor = round(100.0 / total_kevs, 2)
    tests_run = int(cov["tests_run"])
    cov_pct = float(cov["line_coverage_pct"])

    anchors = [
        f"{total} vulnerability findings",
        f"{cvss_missed} of {total_kevs} internet-facing KEVs missed",
        f"{cvss_pct:.2f}% CVSS-only KEV capture",
        f"{exp_pct:.2f}% exposure-weighted KEV capture",
        f"{cvss_dev} dev-sandbox findings under CVSS-only",
        f"{v010_dev} dev-sandbox displacements in v0.1.0",
        f"{fixed_dev} dev-sandbox displacements after fix",
        f"{cvss_mass:.2f}% CVSS risk mass",
        f"{exp_mass:.2f}% exposure-weighted risk mass",
        f"{k18['exposure_kevs_captured']}/{total_kevs} KEVs at Top-18",
        f"{k60['cvss_kevs_captured']}/{total_kevs} KEVs at Top-60 under CVSS",
        f"{res_floor:.2f}% corpus resolution floor",
        f"{kev_floor:.2f}% KEV step floor",
        f"{tests_run} tests",
        f"{cov_pct:.2f}% line coverage",
    ]

    metrics = {
        "repo": "vuln-sla-risk-reprioritizer",
        "total_findings": total,
        "sprint_capacity": cap,
        "total_kevs": total_kevs,
        "cvss_kevs_captured": cvss_kev,
        "cvss_kevs_missed": cvss_missed,
        "cvss_kev_capture_pct": cvss_pct,
        "exposure_kevs_captured": exp_kev,
        "exposure_kevs_missed": int(exp1["exposure_kevs_missed"]),
        "exposure_kev_capture_pct": exp_pct,
        "cvss_dev_sandbox_selected": cvss_dev,
        "v010_dev_sandbox_selected": v010_dev,
        "exposure_dev_sandbox_selected": fixed_dev,
        "cvss_risk_mass_pct": cvss_mass,
        "exposure_risk_mass_pct": exp_mass,
        "top18_exposure_kevs": int(k18["exposure_kevs_captured"]),
        "top60_cvss_kevs": int(k60["cvss_kevs_captured"]),
        "corpus_resolution_floor_pct": res_floor,
        "kev_step_floor_pct": kev_floor,
        "capacity_curve_points": len(exp2["curve"]),
        "tests_run": tests_run,
        "line_coverage_pct": cov_pct,
        "readme_anchors": anchors,
    }
    out = ROOT / "docs" / "metrics.json"
    out.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote docs/metrics.json with {len(anchors)} anchored phrases.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
