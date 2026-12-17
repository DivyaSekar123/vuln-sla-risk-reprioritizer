"""Command-line interface for vulnerability SLA risk reprioritization."""
from __future__ import annotations

import argparse
from dataclasses import replace
import json
from pathlib import Path
import sys

from vuln_sla.adapter import load_findings_bundle
from vuln_sla.config import load_policy
from vuln_sla.engine import prioritize_findings, summarize_prioritization
from vuln_sla.models import InputContractError, PrioritizationSummary, ScoredFinding
from vuln_sla.store import export_to_sqlite


def _format_compare_table(
    summary: PrioritizationSummary, strict: bool, min_kev_pct: float
) -> str:
    lines = [
        f"Vuln SLA Risk Reprioritizer | Top-{summary.sprint_capacity} Sprint Queue Comparison",
        "=" * 76,
        f"{'Criticality':<12} {'Findings':>8} {'KEVs':>6} {'CVSS Sel':>9} "
        f"{'Risk Sel':>9} {'CVSS KEV':>9} {'Risk KEV':>9}",
        "-" * 76,
    ]
    for crit, stats in summary.criticality_breakdown.items():
        lines.append(
            f"{crit:<12} {stats['total_findings']:>8} {stats['total_kevs']:>6} "
            f"{stats['cvss_selected']:>9} {stats['exposure_selected']:>9} "
            f"{stats['cvss_kevs_captured']:>9} {stats['exposure_kevs_captured']:>9}"
        )
    lines.append("-" * 76)
    lines.append(
        f"{'TOTAL':<12} {summary.total_findings:>8} {summary.total_kevs:>6} "
        f"{summary.sprint_capacity:>9} {summary.sprint_capacity:>9} "
        f"{summary.cvss_kevs_captured:>9} {summary.exposure_kevs_captured:>9}"
    )
    lines.append(
        f"KEV Capture: CVSS-only {summary.cvss_kev_capture_pct:.2f}% "
        f"({summary.cvss_kevs_missed} missed) vs Exposure-Weighted "
        f"{summary.exposure_kev_capture_pct:.2f}% ({summary.exposure_kevs_missed} missed)"
    )
    lines.append(
        f"Dev-Sandbox Displacements in Top-{summary.sprint_capacity}: "
        f"CVSS-only={summary.cvss_dev_sandbox_selected} vs "
        f"Exposure-Weighted={summary.exposure_dev_sandbox_selected}"
    )
    breached = summary.cvss_kev_capture_pct < min_kev_pct
    verdict = "FAIL" if (strict and breached) else "PASS"
    mode = "STRICT" if strict else "ADVISORY"
    lines.append(
        f"Gate Mode: {mode} | CVSS Baseline KEV Floor: >= {min_kev_pct:.1f}% | Verdict: {verdict}"
    )
    return "\n".join(lines)


def _format_top_queue(scored: list[ScoredFinding], limit: int) -> str:
    lines = [f"Top-{limit} Exposure-Weighted Remediation Queue:"]
    for item in scored[:limit]:
        f = item.finding
        kev_tag = "KEV" if f.is_kev else "   "
        exp_tag = "EXT" if f.internet_facing else "INT"
        lines.append(
            f"  #{item.exposure_rank:<2} {f.finding_id} {f.cve_id} | {f.asset_criticality:<8} "
            f"{exp_tag} {kev_tag} | CVSS={f.cvss_score:.1f} EPSS={f.epss_score:.2f} "
            f"Risk={item.risk_score:>5.2f} (CVSS rank #{item.cvss_rank})"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vuln-sla", description="Exposure-weighted vulnerability SLA reprioritizer"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    pri = sub.add_parser("prioritize", help="Compare CVSS-only vs exposure-weighted SLA queues")
    pri.add_argument("--assets", type=Path, default=None, help="Path to asset inventory JSON")
    pri.add_argument("--findings", type=Path, default=None, help="Path to findings JSONL")
    pri.add_argument("--policy", type=Path, default=None, help="Path to policy JSON")
    pri.add_argument("--capacity", type=int, default=None, help="Override sprint patch capacity")
    pri.add_argument("--criticality", type=str, default=None, help="Filter by asset criticality")
    pri.add_argument("--compare", action="store_true", help="Print CVSS vs exposure comparison")
    pri.add_argument("--strict", action="store_true", help="Exit 1 when CVSS queue breaches SLA")
    pri.add_argument("--export-db", type=Path, default=None, help="Export findings to SQLite DB")
    pri.add_argument("--export-json", type=Path, default=None, help="Export findings to JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        policy = load_policy(args.policy)
        if args.capacity is not None:
            if args.capacity <= 0:
                raise InputContractError("capacity must be positive")
            policy = replace(policy, sprint_capacity=args.capacity)
        findings = load_findings_bundle(args.assets, args.findings)
    except InputContractError as exc:
        print(f"INPUT ERROR: {exc}", file=sys.stderr)
        return 2

    scored, summary = prioritize_findings(findings, policy)
    if args.criticality:
        filtered = [s for s in scored if s.finding.asset_criticality == args.criticality]
        if not filtered:
            print(f"INPUT ERROR: Unknown criticality '{args.criticality}'", file=sys.stderr)
            return 2
        scored = filtered
        summary = summarize_prioritization(scored, policy.sprint_capacity)

    strict = args.strict or policy.strict_mode
    if args.export_db:
        export_to_sqlite(args.export_db, scored, summary, policy)
    if args.export_json:
        payload = {
            "summary": summary.to_dict(),
            "findings": [s.to_dict() for s in scored],
        }
        args.export_json.parent.mkdir(parents=True, exist_ok=True)
        args.export_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if args.compare:
        table = _format_compare_table(
            summary, strict=strict, min_kev_pct=policy.min_kev_capture_rate_pct
        )
        print(table)
    else:
        print(_format_top_queue(scored, min(15, policy.sprint_capacity)))

    if strict and summary.cvss_kev_capture_pct < policy.min_kev_capture_rate_pct:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
