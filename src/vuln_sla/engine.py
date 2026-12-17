"""Vulnerability SLA reprioritization engine comparing CVSS-only vs exposure-weighted queues."""
from __future__ import annotations

from vuln_sla.config import VulnSLAPolicy
from vuln_sla.models import PrioritizationSummary, ScoredFinding, VulnFinding


def compute_risk_score(finding: VulnFinding, policy: VulnSLAPolicy) -> float:
    """Compute exposure-weighted risk score (fixes v0.1.0 CVSS * EPSS blind spot)."""
    if not policy.use_exposure_weighting:
        return round(finding.cvss_score * finding.epss_score, 4)

    exposure_mult = (
        policy.internet_facing_mult if finding.internet_facing else policy.internal_only_mult
    )
    crit_map = {
        "ePHI": policy.ephi_mult,
        "CDE": policy.cde_mult,
        "INTERNAL": policy.internal_mult,
    }
    crit_mult = crit_map[finding.asset_criticality]
    kev_mult = policy.kev_multiplier if finding.is_kev else 1.0
    exploit_factor = 0.35 + (0.65 * finding.epss_score)
    score = finding.cvss_score * exploit_factor * exposure_mult * crit_mult * kev_mult
    return round(score, 4)


def prioritize_findings(
    findings: list[VulnFinding],
    policy: VulnSLAPolicy,
) -> tuple[list[ScoredFinding], PrioritizationSummary]:
    """Rank findings under CVSS-only baseline vs exposure-weighted prioritization."""
    cvss_sorted = sorted(
        findings,
        key=lambda f: (-f.cvss_score, f.finding_id),
    )
    cvss_rank_map = {f.finding_id: idx for idx, f in enumerate(cvss_sorted, start=1)}

    raw_scores = {f.finding_id: compute_risk_score(f, policy) for f in findings}
    exp_sorted = sorted(
        findings,
        key=lambda f: (-raw_scores[f.finding_id], -f.cvss_score, f.finding_id),
    )
    exp_rank_map = {f.finding_id: idx for idx, f in enumerate(exp_sorted, start=1)}

    cap = policy.sprint_capacity
    scored: list[ScoredFinding] = []
    for f in exp_sorted:
        c_rank = cvss_rank_map[f.finding_id]
        e_rank = exp_rank_map[f.finding_id]
        scored.append(
            ScoredFinding(
                finding=f,
                risk_score=raw_scores[f.finding_id],
                cvss_rank=c_rank,
                exposure_rank=e_rank,
                in_cvss_sprint=c_rank <= cap,
                in_exposure_sprint=e_rank <= cap,
            )
        )

    summary = summarize_prioritization(scored, cap)
    return scored, summary


def summarize_prioritization(
    scored: list[ScoredFinding],
    sprint_capacity: int,
) -> PrioritizationSummary:
    """Aggregate KEV capture, dev-sandbox displacement, and risk mass metrics."""
    total = len(scored)
    total_kevs = sum(1 for s in scored if s.finding.is_kev)
    cvss_kevs = sum(1 for s in scored if s.finding.is_kev and s.in_cvss_sprint)
    exp_kevs = sum(1 for s in scored if s.finding.is_kev and s.in_exposure_sprint)
    cvss_kev_pct = round(100.0 * cvss_kevs / total_kevs, 2) if total_kevs else 100.0
    exp_kev_pct = round(100.0 * exp_kevs / total_kevs, 2) if total_kevs else 100.0

    dev_cases = sum(1 for s in scored if s.finding.dev_sandbox_case)
    cvss_dev = sum(1 for s in scored if s.finding.dev_sandbox_case and s.in_cvss_sprint)
    exp_dev = sum(1 for s in scored if s.finding.dev_sandbox_case and s.in_exposure_sprint)

    total_risk = sum(s.risk_score for s in scored) or 1.0
    cvss_mass = round(
        100.0 * sum(s.risk_score for s in scored if s.in_cvss_sprint) / total_risk, 2
    )
    exp_mass = round(
        100.0 * sum(s.risk_score for s in scored if s.in_exposure_sprint) / total_risk, 2
    )

    breakdown: dict[str, dict[str, float | int]] = {}
    for crit in ("ePHI", "CDE", "INTERNAL"):
        group = [s for s in scored if s.finding.asset_criticality == crit]
        if not group:
            continue
        g_kevs = sum(1 for s in group if s.finding.is_kev)
        g_cvss_kevs = sum(1 for s in group if s.finding.is_kev and s.in_cvss_sprint)
        g_exp_kevs = sum(1 for s in group if s.finding.is_kev and s.in_exposure_sprint)
        breakdown[crit] = {
            "total_findings": len(group),
            "total_kevs": g_kevs,
            "cvss_selected": sum(1 for s in group if s.in_cvss_sprint),
            "exposure_selected": sum(1 for s in group if s.in_exposure_sprint),
            "cvss_kevs_captured": g_cvss_kevs,
            "exposure_kevs_captured": g_exp_kevs,
        }

    return PrioritizationSummary(
        total_findings=total,
        sprint_capacity=sprint_capacity,
        total_kevs=total_kevs,
        cvss_kevs_captured=cvss_kevs,
        cvss_kevs_missed=total_kevs - cvss_kevs,
        cvss_kev_capture_pct=cvss_kev_pct,
        exposure_kevs_captured=exp_kevs,
        exposure_kevs_missed=total_kevs - exp_kevs,
        exposure_kev_capture_pct=exp_kev_pct,
        dev_sandbox_cases=dev_cases,
        cvss_dev_sandbox_selected=cvss_dev,
        exposure_dev_sandbox_selected=exp_dev,
        cvss_risk_mass_pct=cvss_mass,
        exposure_risk_mass_pct=exp_mass,
        criticality_breakdown=breakdown,
    )
