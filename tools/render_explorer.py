"""Generate zero-CDN interactive GitHub Pages explorer at docs/index.html."""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    metrics = json.loads((ROOT / "docs/metrics.json").read_text(encoding="utf-8"))
    exp1 = json.loads(
        (ROOT / "docs/experiments/exp1_cvss_vs_exposure.json").read_text(encoding="utf-8")
    )
    exp2 = json.loads(
        (ROOT / "docs/experiments/exp2_capacity_budget_curve.json").read_text(encoding="utf-8")
    )
    exp3 = json.loads(
        (ROOT / "docs/experiments/exp3_kev_capture_rate.json").read_text(encoding="utf-8")
    )

    embedded = json.dumps(
        {
            "metrics": metrics,
            "criticalities": exp1["criticalities"],
            "missed_kevs": exp1["missed_kevs_under_cvss"],
            "curve": exp2["curve"],
            "cutoffs": exp3["cutoffs"],
        }
    )

    html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Vuln SLA Risk Reprioritizer | Interactive Explorer</title>
  <style>
    :root {{ --bg:#0b1120; --card:#111c33; --border:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --danger:#fb7185; --ok:#34d399; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
    .wrap {{ max-width:1120px; margin:0 auto; padding:28px 20px 64px; }}
    header {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:24px; }}
    h1 {{ margin:0; font-size:26px; color:#f8fafc; }}
    .sub {{ color:var(--muted); font-size:14px; }}
    .btn {{ display:inline-block; padding:8px 14px; border-radius:8px; background:#0284c7; color:#fff; text-decoration:none; font-weight:600; font-size:13px; }}
    .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:14px; margin-bottom:24px; }}
    .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }}
    .kpi-label {{ font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.06em; }}
    .kpi-val {{ font-size:24px; font-weight:700; margin-top:4px; }}
    .danger {{ color:var(--danger); }} .ok {{ color:var(--ok); }} .accent {{ color:var(--accent); }}
    .controls {{ display:flex; flex-wrap:wrap; gap:12px; align-items:center; margin-bottom:16px; }}
    select {{ background:#0f172a; color:var(--text); border:1px solid #334155; border-radius:8px; padding:8px 12px; font-size:14px; }}
    table {{ width:100%; border-collapse:collapse; font-size:13px; }}
    th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); }}
    th {{ color:var(--muted); font-weight:600; background:#0f172a; }}
    code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:#7dd3fc; }}
    .grid2 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:16px; margin-top:24px; }}
    .pill {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; }}
    .pill-bad {{ background:#3f1122; color:#fda4af; }}
    .pill-ok {{ background:#064e3b; color:#6ee7b7; }}
  </style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Vuln SLA Risk Reprioritizer</h1>
      <div class="sub">Zero-CDN offline explorer for 120-finding exposure-weighted vulnerability prioritization</div>
    </div>
    <a class="btn" href="https://github.com/DivyaSekar123/vuln-sla-risk-reprioritizer">View on GitHub</a>
  </header>

  <section class="kpis" id="kpis"></section>

  <section class="card">
    <h2 style="margin-top:0;font-size:18px;">Internet-Facing KEVs Missed by CVSS-Only Top-30 Queue</h2>
    <div class="controls">
      <label>Asset Criticality:
        <select id="critFilter"><option value="ALL">All Criticalities</option><option value="ePHI">ePHI</option><option value="CDE">CDE</option></select>
      </label>
      <label>Sprint Capacity Budget:
        <select id="capSelect"></select>
      </label>
      <span id="capSummary" class="sub"></span>
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr><th>Finding</th><th>CVE</th><th>Asset</th><th>Criticality</th><th>CVSS / EPSS</th><th>CVSS Rank</th><th>Exposure Rank</th><th>Risk Score</th></tr>
        </thead>
        <tbody id="kevRows"></tbody>
      </table>
    </div>
  </section>

  <section class="grid2">
    <div class="card">
      <h2 style="margin-top:0;font-size:17px;">Top-30 Allocation by Criticality</h2>
      <table>
        <thead><tr><th>Tier</th><th>KEVs</th><th>CVSS Sel</th><th>Exposure Sel</th><th>CVSS KEVs</th><th>Exposure KEVs</th></tr></thead>
        <tbody id="critRows"></tbody>
      </table>
    </div>
    <div class="card">
      <h2 style="margin-top:0;font-size:17px;">KEV Capture Cutoff Curve</h2>
      <table>
        <thead><tr><th>Top-N</th><th>CVSS KEVs</th><th>Exposure KEVs</th></tr></thead>
        <tbody id="cutoffRows"></tbody>
      </table>
    </div>
  </section>
</div>
<script>
const DATA = {embedded};
const m = DATA.metrics;
document.getElementById("kpis").innerHTML = [
  ["CVSS-Only KEV Capture", `${{m.cvss_kevs_captured}}/${{m.total_kevs}} (${{m.cvss_kev_capture_pct}}%)`, "danger"],
  ["Exposure KEV Capture", `${{m.exposure_kevs_captured}}/${{m.total_kevs}} (${{m.exposure_kev_capture_pct}}%)`, "ok"],
  ["Risk Mass (Top-30)", `${{m.cvss_risk_mass_pct}}% -> ${{m.exposure_risk_mass_pct}}%`, "accent"],
  ["Verified Suite", `${{m.tests_run}} tests | ${{m.line_coverage_pct}}%`, "ok"]
].map(([k,v,c]) => `<div class="card"><div class="kpi-label">${{k}}</div><div class="kpi-val ${{c}}">${{v}}</div></div>`).join("");

const critSel = document.getElementById("critFilter");
function renderKevs() {{
  const c = critSel.value;
  const rows = DATA.missed_kevs.filter(r => c === "ALL" || r.asset_criticality === c);
  document.getElementById("kevRows").innerHTML = rows.map(r => `
    <tr>
      <td><code>${{r.finding_id}}</code></td>
      <td><code>${{r.cve_id}}</code></td>
      <td>${{r.asset_id}}</td>
      <td>${{r.asset_criticality}}</td>
      <td>${{r.cvss_score.toFixed(1)}} / ${{r.epss_score.toFixed(2)}}</td>
      <td><span class="pill pill-bad">#${{r.cvss_rank}} (MISS)</span></td>
      <td><span class="pill pill-ok">#${{r.exposure_rank}} (PATCH)</span></td>
      <td><strong>${{r.risk_score.toFixed(2)}}</strong></td>
    </tr>`).join("");
}}
critSel.addEventListener("change", renderKevs);
renderKevs();

const capSel = document.getElementById("capSelect");
DATA.curve.forEach((pt, i) => {{
  const opt = document.createElement("option"); opt.value = i; opt.textContent = `Top-${{pt.sprint_capacity}} patches`; capSel.appendChild(opt);
}});
capSel.value = "2";
function renderCap() {{
  const pt = DATA.curve[Number(capSel.value)];
  document.getElementById("capSummary").textContent =
    `CVSS KEVs: ${{pt.cvss_kevs_captured}}/18 (${{pt.cvss_kev_capture_pct}}%) | Exposure KEVs: ${{pt.exposure_kevs_captured}}/18 (${{pt.exposure_kev_capture_pct}}%) | Risk Mass: ${{pt.cvss_risk_mass_pct}}% -> ${{pt.exposure_risk_mass_pct}}%`;
}}
capSel.addEventListener("change", renderCap);
renderCap();

document.getElementById("critRows").innerHTML = DATA.criticalities.map(c => `
  <tr><td><code>${{c.asset_criticality}}</code></td><td>${{c.total_kevs}}</td><td>${{c.cvss_selected}}</td><td>${{c.exposure_selected}}</td><td class="danger">${{c.cvss_kevs_captured}}</td><td class="ok">${{c.exposure_kevs_captured}}</td></tr>`).join("");

document.getElementById("cutoffRows").innerHTML = DATA.cutoffs.map(c => `
  <tr><td>Top-${{c.top_n}}</td><td class="danger">${{c.cvss_kevs_captured}}/18 (${{c.cvss_kev_capture_pct}}%)</td><td class="ok">${{c.exposure_kevs_captured}}/18 (${{c.exposure_kev_capture_pct}}%)</td></tr>`).join("");
</script>
</body>
</html>
"""
    (ROOT / "docs" / "index.html").write_text(html, encoding="utf-8")
    print("Generated zero-CDN interactive docs/index.html.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
