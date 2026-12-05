import argparse
import json
import os
import xml.etree.ElementTree as ET
from datetime import datetime, timezone


def load_json_safe(path: str) -> dict | list:
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def parse_pytest(xml_path: str) -> dict:
    if not os.path.exists(xml_path):
        return {"total": 0, "failures": 1, "errors": 0, "failed_cases": ["pytest.xml tidak ditemukan"]}
    tree = ET.parse(xml_path)
    root = tree.getroot()
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    if suite is None:
        return {"total": 0, "failures": 1, "errors": 0, "failed_cases": ["Format XML pytest tidak valid"]}

    total = int(suite.attrib.get("tests", 0))
    failures = int(suite.attrib.get("failures", 0))
    errors = int(suite.attrib.get("errors", 0))
    failed_cases = []
    for tc in suite.findall("testcase"):
        if tc.find("failure") is not None or tc.find("error") is not None:
            failed_cases.append(f"{tc.attrib.get('classname')}::{tc.attrib.get('name')}")
    return {"total": total, "failures": failures, "errors": errors, "failed_cases": failed_cases}


def main():
    parser = argparse.ArgumentParser(description="Mika L2 Security Audit Analyzer")
    parser.add_argument("--reports-dir", required=True)
    parser.add_argument("--output-md", required=True)
    parser.add_argument("--output-json", required=True)
    args = parser.parse_args()

    rdir = args.reports_dir
    pytest_res = parse_pytest(os.path.join(rdir, "pytest.xml"))
    bandit_res = load_json_safe(os.path.join(rdir, "bandit.json"))
    semgrep_res = load_json_safe(os.path.join(rdir, "semgrep.json"))
    gitleaks_res = load_json_safe(os.path.join(rdir, "gitleaks.json"))
    pip_audit_res = load_json_safe(os.path.join(rdir, "pip_audit.json"))

    bandit_issues = bandit_res.get("results", []) if isinstance(bandit_res, dict) else []
    bandit_high_crit = [i for i in bandit_issues if i.get("issue_severity") in ("HIGH", "CRITICAL")]

    semgrep_issues = semgrep_res.get("results", []) if isinstance(semgrep_res, dict) else []
    semgrep_errors = [i for i in semgrep_issues if i.get("extra", {}).get("severity") == "ERROR"]

    secrets_found = gitleaks_res if isinstance(gitleaks_res, list) else []

    vuln_deps = []
    if isinstance(pip_audit_res, dict):
        for dep in pip_audit_res.get("dependencies", []):
            if dep.get("vulns"):
                vuln_deps.append(f"{dep.get('name')}=={dep.get('version')} ({len(dep['vulns'])} CVE)")

    # Evaluasi Gate (Fail-Closed)
    blockers = []
    if pytest_res["failures"] > 0 or pytest_res["errors"] > 0:
        blockers.append(f"Pytest gagal ({pytest_res['failures']} fail, {pytest_res['errors']} error)")
    if secrets_found:
        blockers.append(f"Gitleaks mendeteksi {len(secrets_found)} potensi secret/token bocor")
    if semgrep_errors:
        blockers.append(f"Semgrep AI/Web Security mendeteksi {len(semgrep_errors)} pelanggaran kritis")
    if bandit_high_crit:
        blockers.append(f"Bandit SAST mendeteksi {len(bandit_high_crit)} isu High/Critical")

    gate_passed = len(blockers) == 0
    status_badge = "PASS — Siap Review Manusia" if gate_passed else "FAIL — Merge Diblokir"
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        f"## 🛡️ Mika Autonomous Security Audit Report",
        f"**Status Gate:** `{status_badge}` · **Waktu:** `{now_str}`",
        "",
        "> **Prinsip Audit:** CI hijau bukan berarti sistem aman; CI hijau berarti seluruh pemeriksaan regresi dan keamanan yang didefinisikan berhasil dilewati. Perubahan keamanan & merge tetap memerlukan **persetujuan manusia**.",
        "",
        "### 1. Ringkasan Eksekusi L1",
        "| Lapisan Pemeriksaan | Hasil | Detail |",
        "| :--- | :--- | :--- |",
        f"| **Unit & Security Regression (`pytest`)** | {'PASS' if (pytest_res['failures'] + pytest_res['errors']) == 0 else 'FAIL'} | {pytest_res['total']} total, {pytest_res['failures']} fail, {pytest_res['errors']} error |",
        f"| **AI & Web SAST (`semgrep`)** | {'PASS' if not semgrep_errors else 'FAIL'} | {len(semgrep_errors)} error, {len(semgrep_issues) - len(semgrep_errors)} warning |",
        f"| **Python SAST (`bandit`)** | {'PASS' if not bandit_high_crit else 'FAIL'} | {len(bandit_high_crit)} High/Critical, {len(bandit_issues)} total |",
        f"| **Secret Scanning (`gitleaks`)** | {'PASS' if not secrets_found else 'FAIL'} | {len(secrets_found)} temuan |",
        f"| **Dependency Audit (`pip-audit`)** | {'PASS' if not vuln_deps else 'WARN'} | {len(vuln_deps)} paket rentan |",
        "",
    ]

    if blockers:
        lines.append("### 2. Temuan Pemblokir (Wajib Diperbaiki Sebelum Merge)")
        for b in blockers:
            lines.append(f"- ❌ **{b}**")
        lines.append("")

    if pytest_res["failed_cases"]:
        lines.append("#### Test Regresi yang Gagal:")
        for fc in pytest_res["failed_cases"][:15]:
            lines.append(f"- `{fc}`")
        lines.append("")

    if semgrep_issues:
        lines.append("#### Pelanggaran Aturan Keamanan AKIMIKA (Semgrep):")
        for s in semgrep_issues[:15]:
            path = s.get("path", "unknown")
            line = s.get("start", {}).get("line", 0)
            msg = s.get("extra", {}).get("message", "")
            lines.append(f"- **`{path}:{line}`** — {msg}")
        lines.append("")

    if secrets_found:
        lines.append("#### Potensi Kebocoran Rahasia (Gitleaks):")
        for sec in secrets_found[:10]:
            lines.append(f"- **`{sec.get('File')}:{sec.get('StartLine')}`** — Rule `{sec.get('RuleID')}`")
        lines.append("")

    summary = {
        "gate_passed": gate_passed,
        "timestamp": now_str,
        "blockers": blockers,
        "metrics": {
            "pytest_total": pytest_res["total"],
            "pytest_failures": pytest_res["failures"] + pytest_res["errors"],
            "semgrep_errors": len(semgrep_errors),
            "bandit_high_crit": len(bandit_high_crit),
            "secrets_found": len(secrets_found),
            "vulnerable_deps": len(vuln_deps),
        },
    }

    with open(args.output_md, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    with open(args.output_json, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n".join(lines))


if __name__ == "__main__":
    main()