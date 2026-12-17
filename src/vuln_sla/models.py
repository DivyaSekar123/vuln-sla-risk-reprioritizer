"""Typed domain models for vulnerability findings, assets, rankings, and summaries."""
from __future__ import annotations

from dataclasses import dataclass, field


class InputContractError(ValueError):
    """Raised when input vulnerability findings, asset inventory, or policy JSON is invalid."""


@dataclass(frozen=True)
class VulnFinding:
    """Single vulnerability finding joined with its host asset exposure and criticality."""

    finding_id: str
    cve_id: str
    asset_id: str
    asset_criticality: str
    internet_facing: bool
    is_kev: bool
    cvss_score: float
    epss_score: float
    dev_sandbox_case: bool = False


@dataclass(frozen=True)
class ScoredFinding:
    """Finding annotated with CVSS-only and risk-weighted ranks and sprint inclusion."""

    finding: VulnFinding
    risk_score: float
    cvss_rank: int
    exposure_rank: int
    in_cvss_sprint: bool
    in_exposure_sprint: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "finding_id": self.finding.finding_id,
            "cve_id": self.finding.cve_id,
            "asset_id": self.finding.asset_id,
            "asset_criticality": self.finding.asset_criticality,
            "internet_facing": self.finding.internet_facing,
            "is_kev": self.finding.is_kev,
            "dev_sandbox_case": self.finding.dev_sandbox_case,
            "cvss_score": self.finding.cvss_score,
            "epss_score": self.finding.epss_score,
            "risk_score": self.risk_score,
            "cvss_rank": self.cvss_rank,
            "exposure_rank": self.exposure_rank,
            "in_cvss_sprint": self.in_cvss_sprint,
            "in_exposure_sprint": self.in_exposure_sprint,
        }


@dataclass(frozen=True)
class PrioritizationSummary:
    """Aggregate comparison between CVSS-only SLA queue and risk-reprioritized queue."""

    total_findings: int
    sprint_capacity: int
    total_kevs: int
    cvss_kevs_captured: int
    cvss_kevs_missed: int
    cvss_kev_capture_pct: float
    exposure_kevs_captured: int
    exposure_kevs_missed: int
    exposure_kev_capture_pct: float
    dev_sandbox_cases: int
    cvss_dev_sandbox_selected: int
    exposure_dev_sandbox_selected: int
    cvss_risk_mass_pct: float
    exposure_risk_mass_pct: float
    criticality_breakdown: dict[str, dict[str, float | int]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "total_findings": self.total_findings,
            "sprint_capacity": self.sprint_capacity,
            "total_kevs": self.total_kevs,
            "cvss_kevs_captured": self.cvss_kevs_captured,
            "cvss_kevs_missed": self.cvss_kevs_missed,
            "cvss_kev_capture_pct": self.cvss_kev_capture_pct,
            "exposure_kevs_captured": self.exposure_kevs_captured,
            "exposure_kevs_missed": self.exposure_kevs_missed,
            "exposure_kev_capture_pct": self.exposure_kev_capture_pct,
            "dev_sandbox_cases": self.dev_sandbox_cases,
            "cvss_dev_sandbox_selected": self.cvss_dev_sandbox_selected,
            "exposure_dev_sandbox_selected": self.exposure_dev_sandbox_selected,
            "cvss_risk_mass_pct": self.cvss_risk_mass_pct,
            "exposure_risk_mass_pct": self.exposure_risk_mass_pct,
            "criticality_breakdown": self.criticality_breakdown,
        }
