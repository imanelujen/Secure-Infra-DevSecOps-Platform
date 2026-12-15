"""Parses Prowler and kube-bench reports and computes CIS / ISO 27001 compliance scores."""

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

import yaml

COMPLIANCE_DIR = Path(__file__).resolve().parent
SAMPLE_DIR = COMPLIANCE_DIR / "sample_reports"
MAPPING_FILE = COMPLIANCE_DIR / "iso27001_mapping.yaml"


@dataclass(frozen=True)
class NormalizedFinding:
    """Uniform representation of a compliance control check."""

    control_id: str
    source: str  # "prowler" or "kube-bench"
    resource: str
    status: str  # "PASS" or "FAIL"
    severity: str
    description: str
    remediation: str
    iso27001: str
    nist_csf: str


def load_iso27001_mapping(mapping_path: Path = MAPPING_FILE) -> dict[str, dict[str, str]]:
    """Load CIS-to-ISO 27001 / NIST CSF mapping from YAML."""
    data = yaml.safe_load(mapping_path.read_text(encoding="utf-8")) or {}
    return data.get("mappings", {})


def parse_prowler_report(report_path: Path, mapping: dict[str, dict[str, str]]) -> list[NormalizedFinding]:
    """Parse a Prowler JSON report into normalized findings."""
    raw: list[dict[str, Any]] = json.loads(report_path.read_text(encoding="utf-8"))
    findings: list[NormalizedFinding] = []
    for item in raw:
        cid = item["check_id"]
        meta = mapping.get(cid, {})
        findings.append(
            NormalizedFinding(
                control_id=cid,
                source="prowler",
                resource=item.get("resource", "aws"),
                status=item.get("status", "FAIL").upper(),
                severity=item.get("severity", meta.get("severity", "MEDIUM")).upper(),
                description=item.get("description", ""),
                remediation=item.get("remediation", ""),
                iso27001=meta.get("iso27001", "A.8.9 (Configuration management)"),
                nist_csf=meta.get("nist_csf", "PR.IP-1"),
            )
        )
    return findings


def parse_kube_bench_report(report_path: Path, mapping: dict[str, dict[str, str]]) -> list[NormalizedFinding]:
    """Parse a kube-bench JSON report into normalized findings."""
    raw: dict[str, Any] = json.loads(report_path.read_text(encoding="utf-8"))
    findings: list[NormalizedFinding] = []
    for ctrl in raw.get("Controls", []):
        for test_group in ctrl.get("tests", []):
            for res in test_group.get("results", []):
                cid = res["test_number"]
                meta = mapping.get(cid, {})
                findings.append(
                    NormalizedFinding(
                        control_id=cid,
                        source="kube-bench",
                        resource=f"kubernetes/{test_group.get('section', 'cluster')}",
                        status=res.get("status", "FAIL").upper(),
                        severity=res.get("severity", meta.get("severity", "MEDIUM")).upper(),
                        description=res.get("test_desc", ""),
                        remediation=res.get("remediation", ""),
                        iso27001=meta.get("iso27001", "A.8.9 (Configuration management)"),
                        nist_csf=meta.get("nist_csf", "PR.PT-3"),
                    )
                )
    return findings


def compute_score(findings: list[NormalizedFinding]) -> dict[str, Any]:
    """Compute pass/fail totals and percentage compliance score."""
    total = len(findings)
    passed = sum(1 for f in findings if f.status == "PASS")
    failed = total - passed
    pct = round((passed / total) * 100.0, 1) if total else 0.0
    return {
        "total": total,
        "passed": passed,
        "failed": failed,
        "score_percent": pct,
    }


def evaluate_compliance(reports_dir: Path = SAMPLE_DIR) -> dict[str, Any]:
    """Evaluate before-hardening and after-hardening compliance across Prowler and kube-bench."""
    mapping = load_iso27001_mapping()

    prowler_before = parse_prowler_report(reports_dir / "prowler_before.json", mapping)
    prowler_after = parse_prowler_report(reports_dir / "prowler_after.json", mapping)
    kb_before = parse_kube_bench_report(reports_dir / "kube_bench_before.json", mapping)
    kb_after = parse_kube_bench_report(reports_dir / "kube_bench_after.json", mapping)

    before_all = prowler_before + kb_before
    after_all = prowler_after + kb_after

    before_score = compute_score(before_all)
    after_score = compute_score(after_all)

    return {
        "before": {
            "overall": before_score,
            "prowler": compute_score(prowler_before),
            "kube_bench": compute_score(kb_before),
            "findings": before_all,
        },
        "after": {
            "overall": after_score,
            "prowler": compute_score(prowler_after),
            "kube_bench": compute_score(kb_after),
            "findings": after_all,
        },
        "improvement_points": round(after_score["score_percent"] - before_score["score_percent"], 1),
    }
