-- SQLite schema and analytical views for vulnerability SLA risk reprioritization
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS prioritization_runs (
    run_id TEXT PRIMARY KEY,
    policy_version TEXT NOT NULL,
    sprint_capacity INTEGER NOT NULL,
    total_findings INTEGER NOT NULL,
    total_kevs INTEGER NOT NULL,
    cvss_kevs_captured INTEGER NOT NULL,
    exposure_kevs_captured INTEGER NOT NULL,
    exposure_kev_capture_pct REAL NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scored_findings (
    run_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    asset_criticality TEXT NOT NULL,
    internet_facing INTEGER NOT NULL,
    is_kev INTEGER NOT NULL,
    dev_sandbox_case INTEGER NOT NULL,
    cvss_score REAL NOT NULL,
    epss_score REAL NOT NULL,
    risk_score REAL NOT NULL,
    cvss_rank INTEGER NOT NULL,
    exposure_rank INTEGER NOT NULL,
    in_cvss_sprint INTEGER NOT NULL,
    in_exposure_sprint INTEGER NOT NULL,
    PRIMARY KEY (run_id, finding_id),
    FOREIGN KEY (run_id) REFERENCES prioritization_runs(run_id)
);

CREATE VIEW IF NOT EXISTS v_criticality_capture_summary AS
SELECT
    asset_criticality,
    COUNT(*) AS total_findings,
    SUM(is_kev) AS total_kevs,
    SUM(in_cvss_sprint) AS cvss_selected,
    SUM(in_exposure_sprint) AS exposure_selected,
    SUM(CASE WHEN is_kev = 1 AND in_cvss_sprint = 1 THEN 1 ELSE 0 END) AS cvss_kevs_captured,
    SUM(CASE WHEN is_kev = 1 AND in_exposure_sprint = 1 THEN 1 ELSE 0 END) AS exposure_kevs_captured
FROM scored_findings
GROUP BY asset_criticality;

CREATE VIEW IF NOT EXISTS v_missed_kevs_under_cvss AS
SELECT
    finding_id,
    cve_id,
    asset_id,
    asset_criticality,
    cvss_score,
    epss_score,
    risk_score,
    cvss_rank,
    exposure_rank
FROM scored_findings
WHERE is_kev = 1 AND in_cvss_sprint = 0
ORDER BY exposure_rank ASC;

CREATE VIEW IF NOT EXISTS v_dev_sandbox_displacements AS
SELECT
    finding_id,
    cve_id,
    asset_id,
    cvss_score,
    epss_score,
    risk_score,
    cvss_rank,
    exposure_rank,
    in_cvss_sprint,
    in_exposure_sprint
FROM scored_findings
WHERE dev_sandbox_case = 1
ORDER BY cvss_rank ASC;
