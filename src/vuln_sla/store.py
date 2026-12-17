"""SQLite persistence layer executing data/vuln_schema.sql and analytical views."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from vuln_sla.config import VulnSLAPolicy
from vuln_sla.models import PrioritizationSummary, ScoredFinding

ROOT = Path(__file__).resolve().parent.parent.parent
SCHEMA_PATH = ROOT / "data" / "vuln_schema.sql"


def export_to_sqlite(
    db_path: Path,
    scored: list[ScoredFinding],
    summary: PrioritizationSummary,
    policy: VulnSLAPolicy,
    run_id: str = "run-001",
) -> Path:
    """Create or populate a SQLite database with prioritization runs, rows, and 3 views."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(schema_sql)
        conn.execute("DELETE FROM scored_findings WHERE run_id = ?", (run_id,))
        conn.execute("DELETE FROM prioritization_runs WHERE run_id = ?", (run_id,))
        conn.execute(
            """
            INSERT INTO prioritization_runs (
                run_id, policy_version, sprint_capacity, total_findings,
                total_kevs, cvss_kevs_captured, exposure_kevs_captured,
                exposure_kev_capture_pct, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                policy.policy_version,
                policy.sprint_capacity,
                summary.total_findings,
                summary.total_kevs,
                summary.cvss_kevs_captured,
                summary.exposure_kevs_captured,
                summary.exposure_kev_capture_pct,
                created_at,
            ),
        )
        rows = [
            (
                run_id,
                s.finding.finding_id,
                s.finding.cve_id,
                s.finding.asset_id,
                s.finding.asset_criticality,
                int(s.finding.internet_facing),
                int(s.finding.is_kev),
                int(s.finding.dev_sandbox_case),
                s.finding.cvss_score,
                s.finding.epss_score,
                s.risk_score,
                s.cvss_rank,
                s.exposure_rank,
                int(s.in_cvss_sprint),
                int(s.in_exposure_sprint),
            )
            for s in scored
        ]
        conn.executemany(
            """
            INSERT INTO scored_findings (
                run_id, finding_id, cve_id, asset_id, asset_criticality,
                internet_facing, is_kev, dev_sandbox_case, cvss_score,
                epss_score, risk_score, cvss_rank, exposure_rank,
                in_cvss_sprint, in_exposure_sprint
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
    finally:
        conn.close()
    return db_path


def query_view(db_path: Path, view_name: str) -> list[dict[str, object]]:
    """Query one of the three committed analytical SQLite views as dictionaries."""
    allowed = {
        "v_criticality_capture_summary",
        "v_missed_kevs_under_cvss",
        "v_dev_sandbox_displacements",
    }
    if view_name not in allowed:
        raise ValueError(f"Unknown analytical view: {view_name}")
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(f"SELECT * FROM {view_name}").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
