"""Generates a self-contained HTML compliance audit report (before vs. after hardening)."""

import argparse
from datetime import datetime, timezone
import html
from pathlib import Path

from compliance.audit_runner import NormalizedFinding, evaluate_compliance


def _render_rows(findings: list[NormalizedFinding]) -> str:
    rows = []
    for f in findings:
        badge_cls = "pass" if f.status == "PASS" else "fail"
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(f.control_id)}</code></td>"
            f"<td>{html.escape(f.source)}</td>"
            f"<td>{html.escape(f.severity)}</td>"
            f"<td><span class='badge {badge_cls}'>{html.escape(f.status)}</span></td>"
            f"<td>{html.escape(f.description)}</td>"
            f"<td>{html.escape(f.iso27001)}</td>"
            f"<td>{html.escape(f.remediation)}</td>"
            "</tr>"
        )
    return "\n".join(rows)


def generate_html_report(output_path: Path) -> Path:
    """Build and write the HTML compliance audit report."""
    summary = evaluate_compliance()
    before = summary["before"]
    after = summary["after"]
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>DevSecOps Compliance Audit Report (CIS &amp; ISO 27001)</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem auto; max-width: 1120px; color: #0f172a; background: #f8fafc; }}
    h1, h2 {{ color: #0f172a; }}
    .meta {{ color: #475569; margin-bottom: 1.5rem; }}
    .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; margin-bottom: 2rem; }}
    .card {{ background: #ffffff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 1.25rem; }}
    .score {{ font-size: 2rem; font-weight: 700; margin: 0.25rem 0; }}
    .before {{ color: #dc2626; }}
    .after {{ color: #16a34a; }}
    .delta {{ color: #0284c7; }}
    .bar-wrap {{ background: #e2e8f0; border-radius: 999px; height: 12px; overflow: hidden; margin-top: 0.5rem; }}
    .bar-fill {{ height: 100%; }}
    table {{ width: 100%; border-collapse: collapse; background: #ffffff; border: 1px solid #cbd5e1; margin-bottom: 2rem; font-size: 0.9rem; }}
    th, td {{ padding: 0.65rem; border-bottom: 1px solid #e2e8f0; text-align: left; vertical-align: top; }}
    th {{ background: #f1f5f9; }}
    .badge {{ padding: 0.2rem 0.55rem; border-radius: 999px; font-weight: 600; font-size: 0.75rem; }}
    .pass {{ background: #dcfce7; color: #166534; }}
    .fail {{ background: #fee2e2; color: #991b1b; }}
  </style>
</head>
<body>
  <h1>Automated Compliance &amp; Hardening Audit Report</h1>
  <p class="meta">Frameworks: CIS AWS Foundations + CIS Kubernetes Benchmark + ISO/IEC 27001:2022 | Generated: {generated_at}</p>

  <div class="grid">
    <div class="card">
      <div>Baseline Score (Before Hardening)</div>
      <div class="score before">{before["overall"]["score_percent"]}%</div>
      <div>{before["overall"]["passed"]} / {before["overall"]["total"]} controls compliant</div>
      <div class="bar-wrap"><div class="bar-fill" style="width:{before["overall"]["score_percent"]}%;background:#dc2626;"></div></div>
    </div>
    <div class="card">
      <div>Hardened Score (After Hardening)</div>
      <div class="score after">{after["overall"]["score_percent"]}%</div>
      <div>{after["overall"]["passed"]} / {after["overall"]["total"]} controls compliant</div>
      <div class="bar-wrap"><div class="bar-fill" style="width:{after["overall"]["score_percent"]}%;background:#16a34a;"></div></div>
    </div>
    <div class="card">
      <div>Compliance Gain</div>
      <div class="score delta">+{summary["improvement_points"]}%</div>
      <div>Prowler (AWS): {before["prowler"]["score_percent"]}% &rarr; {after["prowler"]["score_percent"]}%<br/>kube-bench (K8s): {before["kube_bench"]["score_percent"]}% &rarr; {after["kube_bench"]["score_percent"]}%</div>
    </div>
  </div>

  <h2>Hardened Platform Controls (After Remediation)</h2>
  <table>
    <thead>
      <tr><th>Control ID</th><th>Source</th><th>Severity</th><th>Status</th><th>Description</th><th>ISO 27001</th><th>Evidence / Remediation</th></tr>
    </thead>
    <tbody>
      {_render_rows(after["findings"])}
    </tbody>
  </table>

  <h2>Baseline Audit Findings (Before Hardening)</h2>
  <table>
    <thead>
      <tr><th>Control ID</th><th>Source</th><th>Severity</th><th>Status</th><th>Description</th><th>ISO 27001</th><th>Required Fix</th></tr>
    </thead>
    <tbody>
      {_render_rows(before["findings"])}
    </tbody>
  </table>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(document, encoding="utf-8")
    return output_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate HTML compliance audit report.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("artifacts/compliance-report.html"),
        help="Destination path for the HTML report",
    )
    args = parser.parse_args()
    out = generate_html_report(args.output)
    print(f"Compliance report generated: {out}")


if __name__ == "__main__":
    main()
