"""Policy loader and validation for vulnerability SLA risk reprioritization."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path

from vuln_sla.models import InputContractError

ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_POLICY_PATH = ROOT / "configs" / "policy.json"


@dataclass(frozen=True)
class VulnSLAPolicy:
    """Validated vulnerability prioritization policy weights and capacity budget."""

    policy_version: str
    strict_mode: bool
    sprint_capacity: int
    min_kev_capture_rate_pct: float
    use_exposure_weighting: bool
    internet_facing_mult: float
    internal_only_mult: float
    ephi_mult: float
    cde_mult: float
    internal_mult: float
    kev_multiplier: float


def load_policy(path: Path | None = None) -> VulnSLAPolicy:
    """Load and validate SLA reprioritization policy JSON from disk."""
    target = path or DEFAULT_POLICY_PATH
    if not target.exists():
        raise InputContractError(f"Policy file not found: {target}")
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise InputContractError(f"Malformed policy JSON in {target}: {exc}") from exc

    if not isinstance(raw, dict):
        raise InputContractError("Policy payload must be a JSON object")

    required = {
        "policy_version",
        "strict_mode",
        "sprint_capacity",
        "min_kev_capture_rate_pct",
        "use_exposure_weighting",
        "exposure_multipliers",
        "criticality_multipliers",
        "kev_multiplier",
    }
    missing = sorted(required - set(raw.keys()))
    if missing:
        raise InputContractError(f"Policy missing required keys: {', '.join(missing)}")

    capacity = int(raw["sprint_capacity"])
    if capacity <= 0:
        raise InputContractError("sprint_capacity must be positive")

    min_kev = float(raw["min_kev_capture_rate_pct"])
    if not (0.0 <= min_kev <= 100.0):
        raise InputContractError("min_kev_capture_rate_pct must be between 0 and 100")

    exp_m = raw["exposure_multipliers"]
    crit_m = raw["criticality_multipliers"]
    if not isinstance(exp_m, dict) or not isinstance(crit_m, dict):
        raise InputContractError("Multiplier sections must be JSON objects")

    kev_mult = float(raw["kev_multiplier"])
    if kev_mult < 1.0:
        raise InputContractError("kev_multiplier must be >= 1.0")

    return VulnSLAPolicy(
        policy_version=str(raw["policy_version"]),
        strict_mode=bool(raw["strict_mode"]),
        sprint_capacity=capacity,
        min_kev_capture_rate_pct=min_kev,
        use_exposure_weighting=bool(raw["use_exposure_weighting"]),
        internet_facing_mult=float(exp_m.get("internet_facing", 1.8)),
        internal_only_mult=float(exp_m.get("internal_only", 0.45)),
        ephi_mult=float(crit_m.get("ePHI", 2.0)),
        cde_mult=float(crit_m.get("CDE", 1.75)),
        internal_mult=float(crit_m.get("INTERNAL", 0.4)),
        kev_multiplier=kev_mult,
    )
