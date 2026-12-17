-- Analytical queries against an exported vuln-sla-risk-reprioritizer SQLite database
.headers on
.mode column

SELECT * FROM v_criticality_capture_summary ORDER BY total_kevs DESC;
SELECT * FROM v_missed_kevs_under_cvss LIMIT 12;
SELECT * FROM v_dev_sandbox_displacements LIMIT 10;
