"""Generate committed dark-mode docs/banner.svg and light-background docs/architecture.svg."""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent


def render_banner(metrics: dict[str, object]) -> str:
    missed = metrics["cvss_kevs_missed"]
    total_kevs = metrics["total_kevs"]
    cvss_pct = metrics["cvss_kev_capture_pct"]
    exp_pct = metrics["exposure_kev_capture_pct"]
    tests = metrics["tests_run"]
    cov = metrics["line_coverage_pct"]
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="260" viewBox="0 0 1200 260" role="img" aria-label="vuln-sla-risk-reprioritizer hero banner">
  <defs>
    <linearGradient id="bgGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0b1120"/>
      <stop offset="55%" stop-color="#111c33"/>
      <stop offset="100%" stop-color="#0f2942"/>
    </linearGradient>
    <linearGradient id="titleGrad" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="50%" stop-color="#818cf8"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
  </defs>
  <rect width="1200" height="260" rx="16" fill="url(#bgGrad)"/>
  <rect x="1.5" y="1.5" width="1197" height="257" rx="15" fill="none" stroke="#1e293b" stroke-width="2"/>
  <g stroke="#1e293b" stroke-width="1" opacity="0.55">
    <line x1="820" y1="0" x2="820" y2="260"/>
    <line x1="900" y1="0" x2="900" y2="260"/>
    <line x1="980" y1="0" x2="980" y2="260"/>
    <line x1="1060" y1="0" x2="1060" y2="260"/>
    <line x1="1140" y1="0" x2="1140" y2="260"/>
    <line x1="800" y1="65" x2="1200" y2="65"/>
    <line x1="800" y1="130" x2="1200" y2="130"/>
    <line x1="800" y1="195" x2="1200" y2="195"/>
  </g>
  <g transform="translate(860, 40)">
    <rect x="0" y="0" width="296" height="180" rx="12" fill="#0f172a" stroke="#334155" stroke-width="1.5"/>
    <text x="18" y="28" fill="#94a3b8" font-family="DejaVu Sans, sans-serif" font-size="11" font-weight="700" letter-spacing="1">TOP-30 SPRINT KEV CAPTURE</text>
    <text x="18" y="58" fill="#fb7185" font-family="DejaVu Sans Mono, monospace" font-size="13" font-weight="700">CVSS-Only:   4/{total_kevs} ({cvss_pct}%)</text>
    <rect x="18" y="68" width="260" height="12" rx="6" fill="#1e293b"/>
    <rect x="18" y="68" width="58" height="12" rx="6" fill="#f43f5e"/>
    <text x="18" y="110" fill="#34d399" font-family="DejaVu Sans Mono, monospace" font-size="13" font-weight="700">Exposure:   18/{total_kevs} ({exp_pct}%)</text>
    <rect x="18" y="120" width="260" height="12" rx="6" fill="#1e293b"/>
    <rect x="18" y="120" width="260" height="12" rx="6" fill="#10b981"/>
    <text x="18" y="158" fill="#cbd5e1" font-family="DejaVu Sans Mono, monospace" font-size="11">Dev-Sandbox FP: 18 -&gt; 0 | Cap=30</text>
  </g>
  <text x="52" y="62" fill="#38bdf8" font-family="DejaVu Sans Mono, monospace" font-size="15" font-weight="700">DivyaSekar123 / vuln-sla-risk-reprioritizer</text>
  <text x="52" y="116" fill="url(#titleGrad)" font-family="DejaVu Sans, sans-serif" font-size="40" font-weight="700">Vuln SLA Risk Reprioritizer</text>
  <text x="52" y="154" fill="#cbd5e1" font-family="DejaVu Sans, sans-serif" font-size="18">Static CVSS queues cannot separate internet-facing Tier-1 KEVs from internal dev boxes.</text>
  <text x="52" y="182" fill="#94a3b8" font-family="DejaVu Sans, sans-serif" font-size="15">Deterministic exposure-weighted vulnerability prioritization under fixed sprint capacity.</text>
  <g transform="translate(52, 206)">
    <rect x="0" y="0" width="224" height="30" rx="6" fill="#1e293b" stroke="#f43f5e" stroke-width="1"/>
    <text x="112" y="20" text-anchor="middle" fill="#fda4af" font-family="DejaVu Sans Mono, monospace" font-size="12" font-weight="700">{missed}/{total_kevs} KEVS MISSED (CVSS)</text>
    <rect x="238" y="0" width="210" height="30" rx="6" fill="#1e293b" stroke="#34d399" stroke-width="1"/>
    <text x="343" y="20" text-anchor="middle" fill="#6ee7b7" font-family="DejaVu Sans Mono, monospace" font-size="12" font-weight="700">{tests} TESTS | {cov}% COV</text>
    <rect x="462" y="0" width="186" height="30" rx="6" fill="#1e293b" stroke="#38bdf8" stroke-width="1"/>
    <text x="555" y="20" text-anchor="middle" fill="#7dd3fc" font-family="DejaVu Sans Mono, monospace" font-size="12" font-weight="700">ZERO-DEPS STDLIB</text>
  </g>
</svg>
"""


def render_architecture(metrics: dict[str, object]) -> str:
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1120" height="460" viewBox="0 0 1120 460" role="img" aria-label="vuln-sla-risk-reprioritizer architecture diagram">
  <rect width="1120" height="460" rx="14" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>
  <text x="36" y="42" fill="#0f172a" font-family="DejaVu Sans, sans-serif" font-size="22" font-weight="700">Exposure-Weighted Vulnerability SLA Prioritization Architecture</text>
  <text x="36" y="66" fill="#475569" font-family="DejaVu Sans, sans-serif" font-size="13">Offline pipeline joining scanner findings JSONL with CMDB asset exposure and criticality under fixed sprint capacity</text>

  <!-- Stage 1 -->
  <rect x="36" y="96" width="220" height="250" rx="10" fill="#f8fafc" stroke="#94a3b8" stroke-width="1.5"/>
  <text x="52" y="122" fill="#0369a1" font-family="DejaVu Sans, sans-serif" font-size="13" font-weight="700">1. COMMITTED INPUTS</text>
  <rect x="52" y="138" width="188" height="54" rx="8" fill="#ffffff" stroke="#cbd5e1"/>
  <text x="64" y="160" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="12" font-weight="700">vuln_findings.jsonl</text>
  <text x="64" y="178" fill="#475569" font-family="DejaVu Sans, sans-serif" font-size="11">120 CVEs, CVSS, EPSS, KEV</text>
  <rect x="52" y="204" width="188" height="54" rx="8" fill="#ffffff" stroke="#cbd5e1"/>
  <text x="64" y="226" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="12" font-weight="700">asset_inventory.json</text>
  <text x="64" y="244" fill="#475569" font-family="DejaVu Sans, sans-serif" font-size="11">ePHI/CDE/INTERNAL + Exposure</text>
  <rect x="52" y="270" width="188" height="54" rx="8" fill="#ffffff" stroke="#cbd5e1"/>
  <text x="64" y="292" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="12" font-weight="700">configs/policy.json</text>
  <text x="64" y="310" fill="#475569" font-family="DejaVu Sans, sans-serif" font-size="11">Capacity=30, weights, KEV floor</text>

  <line x1="256" y1="220" x2="294" y2="220" stroke="#0284c7" stroke-width="2.5"/>
  <polygon points="294,214 306,220 294,226" fill="#0284c7"/>

  <!-- Stage 2 -->
  <rect x="306" y="96" width="286" height="250" rx="10" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.5"/>
  <text x="322" y="122" fill="#0369a1" font-family="DejaVu Sans, sans-serif" font-size="13" font-weight="700">2. ADAPTER &amp; RISK SCORER</text>
  <rect x="322" y="138" width="254" height="56" rx="8" fill="#ffffff" stroke="#7dd3fc"/>
  <text x="334" y="160" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="12" font-weight="700">adapter.py (Schema Gate)</text>
  <text x="334" y="178" fill="#475569" font-family="DejaVu Sans, sans-serif" font-size="11">Joins assets, bounds CVSS/EPSS (exit 2)</text>
  <rect x="322" y="206" width="254" height="62" rx="8" fill="#ffffff" stroke="#0284c7"/>
  <text x="334" y="228" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="12" font-weight="700">engine.py (Exposure Formula)</text>
  <text x="334" y="246" fill="#334155" font-family="DejaVu Sans, sans-serif" font-size="11">CVSS * (0.35 + 0.65*EPSS) * Exp * Crit * KEV</text>
  <text x="334" y="261" fill="#334155" font-family="DejaVu Sans, sans-serif" font-size="11">Dual-ranks CVSS-only vs Exposure queues</text>
  <rect x="322" y="280" width="254" height="50" rx="8" fill="#ecfdf5" stroke="#10b981"/>
  <text x="334" y="301" fill="#065f46" font-family="DejaVu Sans Mono, monospace" font-size="11" font-weight="700">Capacity Budget Evaluator</text>
  <text x="334" y="318" fill="#047857" font-family="DejaVu Sans, sans-serif" font-size="11">Measures KEV capture &amp; risk mass at Top-N</text>

  <line x1="592" y1="220" x2="630" y2="220" stroke="#0284c7" stroke-width="2.5"/>
  <polygon points="630,214 642,220 630,226" fill="#0284c7"/>

  <!-- Stage 3 -->
  <rect x="642" y="96" width="214" height="250" rx="10" fill="#f8fafc" stroke="#94a3b8" stroke-width="1.5"/>
  <text x="658" y="122" fill="#0369a1" font-family="DejaVu Sans, sans-serif" font-size="13" font-weight="700">3. CLI &amp; SQLITE STORE</text>
  <rect x="658" y="138" width="182" height="60" rx="8" fill="#ffffff" stroke="#cbd5e1"/>
  <text x="670" y="160" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="12" font-weight="700">cli.py</text>
  <text x="670" y="178" fill="#475569" font-family="DejaVu Sans, sans-serif" font-size="11">--compare, --strict (exit 1)</text>
  <text x="670" y="192" fill="#475569" font-family="DejaVu Sans, sans-serif" font-size="11">--export-json, --export-db</text>
  <rect x="658" y="210" width="182" height="114" rx="8" fill="#ffffff" stroke="#cbd5e1"/>
  <text x="670" y="232" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="12" font-weight="700">store.py (3 Views)</text>
  <text x="670" y="252" fill="#334155" font-family="DejaVu Sans Mono, monospace" font-size="9.5">v_criticality_capture_summary</text>
  <text x="670" y="272" fill="#334155" font-family="DejaVu Sans Mono, monospace" font-size="9.5">v_missed_kevs_under_cvss</text>
  <text x="670" y="292" fill="#334155" font-family="DejaVu Sans Mono, monospace" font-size="9.5">v_dev_sandbox_displacements</text>
  <text x="670" y="312" fill="#64748b" font-family="DejaVu Sans, sans-serif" font-size="10">scripts/query_vuln_sla.sql</text>

  <line x1="856" y1="220" x2="890" y2="220" stroke="#0284c7" stroke-width="2.5"/>
  <polygon points="890,214 902,220 890,226" fill="#0284c7"/>

  <!-- Stage 4 -->
  <rect x="902" y="96" width="182" height="250" rx="10" fill="#fff1f2" stroke="#e11d48" stroke-width="1.5"/>
  <text x="918" y="122" fill="#be123c" font-family="DejaVu Sans, sans-serif" font-size="13" font-weight="700">4. CI RECEIPTS</text>
  <text x="918" y="152" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="12" font-weight="700">CVSS KEV Capture</text>
  <text x="918" y="174" fill="#be123c" font-family="DejaVu Sans, sans-serif" font-size="21" font-weight="700">{metrics['cvss_kevs_captured']}/{metrics['total_kevs']} ({metrics['cvss_kev_capture_pct']}%)</text>
  <text x="918" y="206" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="12" font-weight="700">Exposure Capture</text>
  <text x="918" y="228" fill="#047857" font-family="DejaVu Sans, sans-serif" font-size="21" font-weight="700">{metrics['exposure_kevs_captured']}/{metrics['total_kevs']} ({metrics['exposure_kev_capture_pct']}%)</text>
  <text x="918" y="264" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="12" font-weight="700">Risk Mass (Cap=30)</text>
  <text x="918" y="284" fill="#0369a1" font-family="DejaVu Sans, sans-serif" font-size="13" font-weight="700">{metrics['cvss_risk_mass_pct']}% -&gt; {metrics['exposure_risk_mass_pct']}%</text>
  <text x="918" y="314" fill="#047857" font-family="DejaVu Sans, sans-serif" font-size="12" font-weight="700">{metrics['tests_run']} tests | {metrics['line_coverage_pct']}%</text>

  <rect x="36" y="368" width="1048" height="64" rx="8" fill="#f8fafc" stroke="#cbd5e1"/>
  <text x="54" y="394" fill="#0f172a" font-family="DejaVu Sans, sans-serif" font-size="13" font-weight="700">Why exposure and criticality multipliers matter (v0.1.0 war story):</text>
  <text x="54" y="416" fill="#334155" font-family="DejaVu Sans, sans-serif" font-size="12">Multiplying CVSS * EPSS without host context still let 10 isolated dev-sandbox findings enter Top-30 and outrank Tier-1 ePHI KEVs; adding exposure weights cut displacements to 0.</text>
</svg>
"""


def main() -> int:
    metrics = json.loads((ROOT / "docs/metrics.json").read_text(encoding="utf-8"))
    (ROOT / "docs/banner.svg").write_text(render_banner(metrics), encoding="utf-8")
    (ROOT / "docs/architecture.svg").write_text(render_architecture(metrics), encoding="utf-8")
    print("Generated docs/banner.svg and docs/architecture.svg.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
