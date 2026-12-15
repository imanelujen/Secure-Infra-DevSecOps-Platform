"""Unit tests for CIS/ISO 27001 compliance scoring and report generation."""

from pathlib import Path

from compliance.audit_runner import evaluate_compliance
from compliance.report_generator import generate_html_report


def test_before_and_after_compliance_scores():
    result = evaluate_compliance()
    before_pct = result["before"]["overall"]["score_percent"]
    after_pct = result["after"]["overall"]["score_percent"]

    assert before_pct < 30.0
    assert after_pct == 100.0
    assert result["improvement_points"] > 70.0
    assert result["after"]["prowler"]["total"] == 10
    assert result["after"]["kube_bench"]["total"] == 8


def test_generate_html_report(tmp_path: Path):
    out = tmp_path / "compliance-report.html"
    generated = generate_html_report(out)
    assert generated.exists()
    content = generated.read_text(encoding="utf-8")
    assert "Automated Compliance &amp; Hardening Audit Report" in content
    assert "CIS-AWS-5.2" in content
    assert "CIS-K8S-4.2.6" in content
    assert "A.8.24" in content
