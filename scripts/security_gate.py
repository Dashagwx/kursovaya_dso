#!/usr/bin/env python3
"""Composite security gate.

Reads the reports of every pipeline stage from reports/, applies the security
policy, prints a Markdown summary (also written to $GITHUB_STEP_SUMMARY) and
exits with 1 when a blocking threshold is exceeded.

Also produces:
  reports/gate-result.json  machine-readable counts and metrics (chapter 4)
  reports/sonarqube.sarif   SonarQube issues + hotspots for GitHub code scanning

Usage: python3 scripts/security_gate.py [reports_dir]
"""
import json
import os
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone

R = sys.argv[1] if len(sys.argv) > 1 else "reports"


def path(name):
    return os.path.join(R, name)


def load_json(name):
    try:
        with open(path(name), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def junit_counts(name):
    """Return (tests, failures+errors) of a JUnit XML file or None."""
    try:
        root = ET.parse(path(name)).getroot()
    except (OSError, ET.ParseError):
        return None
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    tests = sum(int(s.get("tests", 0)) for s in suites)
    bad = sum(int(s.get("failures", 0)) + int(s.get("errors", 0)) for s in suites)
    return tests, bad


# --------------------------------------------------------------------------
# Policy: what blocks the release. GOST R 56939-2024 requires the criteria
# to be defined in the regulations of each process (5.10.2, 5.11.2, 5.16.2).
# --------------------------------------------------------------------------
POLICY = {
    "secrets": "любая найденная утечка секрета",
    "sast": "Quality Gate SonarQube = ERROR",
    "sca": "уязвимость зависимости с CVSS >= 7.0",
    "container": "CRITICAL-уязвимость образа, для которой есть исправление",
    "iac": "любая непройденная проверка Checkov (кроме обоснованных исключений)",
    "dast": "предупреждение ZAP с риском High",
    "fuzzing": "ответ 5xx при фаззинге (аварийный отказ)",
    "functional": "любой упавший функциональный тест",
    "security_tests": "любой упавший тест безопасности",
    "runtime": "событие Falco с приоритетом CRITICAL",
}

results = []  # dicts: stage, tool, found, detail, blocking(bool|None), executed
metrics = {}


# Stages whose report is mandatory. A missing report blocks the release
# (fail-closed): a scanner that crashed must not look like "nothing found".
REQUIRED = {"secrets", "sast", "sca", "container", "iac", "dast", "fuzzing",
            "functional", "security_tests", "runtime"}


def add(stage, tool, executed, found="—", detail="", blocking=False):
    if not executed and stage in REQUIRED:
        detail, blocking = "отчёт отсутствует: этап не выполнен или завершился с ошибкой", True
    results.append({"stage": stage, "tool": tool, "executed": executed,
                    "found": found, "detail": detail, "blocking": blocking})


# 1. Secrets ----------------------------------------------------------------
gl = load_json("gitleaks.json")
if gl is None:
    add("secrets", "Gitleaks", False)
else:
    rules = Counter(f.get("RuleID", "?") for f in gl)
    add("secrets", "Gitleaks", True, str(len(gl)),
        ", ".join(f"{k}: {v}" for k, v in rules.items()), len(gl) > 0)
    metrics["secrets_findings"] = len(gl)

# 2. SAST -------------------------------------------------------------------
qg = load_json("sonar-qualitygate.json")
hs = load_json("sonar-hotspots.json")
iss = load_json("sonar-issues.json")
if qg is None:
    add("sast", "SonarQube CE", False)
else:
    status = qg["projectStatus"]["status"]
    hotspots = hs.get("hotspots", []) if hs else []
    issues = iss.get("issues", []) if iss else []
    prob = Counter(h["vulnerabilityProbability"] for h in hotspots)
    failed = [c["metricKey"] for c in qg["projectStatus"].get("conditions", [])
              if c["status"] == "ERROR"]
    add("sast", "SonarQube CE", True,
        f"{len(issues)} issues, {len(hotspots)} hotspots",
        f"QG={status}; hotspots HIGH={prob.get('HIGH', 0)} MEDIUM={prob.get('MEDIUM', 0)} "
        f"LOW={prob.get('LOW', 0)}; условия ERROR: {', '.join(failed) or 'нет'}",
        status == "ERROR")
    metrics.update(sast_issues=len(issues), sast_hotspots=len(hotspots),
                   sast_quality_gate=status)

# 3. SCA --------------------------------------------------------------------
dc = load_json("dependency-check-report.json")
if dc is None:
    add("sca", "OWASP Dependency-Check", False)
else:
    vulns = []
    for dep in dc.get("dependencies", []):
        for v in dep.get("vulnerabilities", []) or []:
            score = (v.get("cvssv3") or {}).get("baseScore") or \
                    (v.get("cvssv2") or {}).get("score") or 0
            vulns.append((dep.get("fileName"), v.get("name"), float(score)))
    unique = {(f, n): s for f, n, s in vulns}
    high = sorted({n for (f, n), s in unique.items() if s >= 7.0})
    deps = sorted({f for (f, n) in unique})
    add("sca", "OWASP Dependency-Check", True, str(len(unique)),
        f"CVSS>=7: {len(high)}; уязвимые пакеты: {', '.join(deps[:8])}"
        + (" …" if len(deps) > 8 else ""), len(high) > 0)
    metrics.update(sca_vulns=len(unique), sca_high=len(high))

# 4. Container / filesystem (Trivy) ----------------------------------------
def trivy_counts(doc):
    sev, fixable_crit, misconf, secrets = Counter(), 0, 0, 0
    for res in (doc or {}).get("Results", []) or []:
        for v in res.get("Vulnerabilities", []) or []:
            sev[v.get("Severity", "UNKNOWN")] += 1
            if v.get("Severity") == "CRITICAL" and v.get("FixedVersion"):
                fixable_crit += 1
        misconf += len([m for m in res.get("Misconfigurations", []) or []
                        if m.get("Status") == "FAIL"])
        secrets += len(res.get("Secrets", []) or [])
    return sev, fixable_crit, misconf, secrets


ti = load_json("trivy-image.json")
if ti is None:
    add("container", "Trivy (image)", False)
else:
    sev, fix_crit, misconf, sec = trivy_counts(ti)
    add("container", "Trivy (image)", True,
        f"C={sev['CRITICAL']} H={sev['HIGH']} M={sev['MEDIUM']} L={sev['LOW']}",
        f"CRITICAL с исправлением: {fix_crit}; ошибок конфигурации: {misconf}; секретов: {sec}",
        fix_crit > 0)
    metrics.update(image_critical=sev["CRITICAL"], image_high=sev["HIGH"],
                   image_fixable_critical=fix_crit)

# 5. IaC (Checkov) ----------------------------------------------------------
ck = load_json("results_json.json")
if ck is None:
    add("iac", "Checkov", False)
else:
    runs = ck if isinstance(ck, list) else [ck]
    failed, passed, ids = 0, 0, Counter()
    for run in runs:
        summ = run.get("summary", {})
        failed += summ.get("failed", 0)
        passed += summ.get("passed", 0)
        for chk in run.get("results", {}).get("failed_checks", []):
            ids[chk["check_id"]] += 1
    add("iac", "Checkov", True, f"failed={failed} passed={passed}",
        ", ".join(f"{k}×{v}" for k, v in ids.most_common(8)), failed > 0)
    metrics.update(iac_failed=failed, iac_passed=passed)

# 6. DAST (ZAP) -------------------------------------------------------------
zap = load_json("zap-report.json")
if zap is None:
    add("dast", "OWASP ZAP", False)
else:
    risk = Counter()
    names = Counter()
    for site in zap.get("site", []):
        for a in site.get("alerts", []):
            risk[a.get("riskcode")] += 1
            if a.get("riskcode") in ("3", "2"):
                names[a.get("name")] += 1
    add("dast", "OWASP ZAP", True,
        f"High={risk['3']} Medium={risk['2']} Low={risk['1']} Info={risk['0']}",
        "; ".join(names), risk["3"] > 0)
    metrics.update(dast_high=risk["3"], dast_medium=risk["2"])

# 7. Fuzzing (Schemathesis) -------------------------------------------------
st = junit_counts("schemathesis.xml")
if st is None:
    add("fuzzing", "Schemathesis", False)
else:
    add("fuzzing", "Schemathesis", True, f"{st[1]} из {st[0]} операций",
        "операции, на которых получен ответ 5xx", st[1] > 0)
    metrics.update(fuzz_operations=st[0], fuzz_failed=st[1])

# 8a. Functional tests (a fix must not break the application)
fn = junit_counts("junit-functional.xml")
if fn is None:
    add("functional", "pytest (функциональные)", False)
else:
    add("functional", "pytest (функциональные)", True, f"{fn[1]} из {fn[0]} упали",
        "регрессия функциональности", fn[1] > 0)
    metrics.update(functional_total=fn[0], functional_failed=fn[1])

# 8. Security regression tests ---------------------------------------------
sec = junit_counts("junit-security.xml")
if sec is None:
    add("security_tests", "pytest -m security", False)
else:
    add("security_tests", "pytest -m security", True, f"{sec[1]} из {sec[0]} упали",
        "тесты описывают безопасное поведение (A1, A2, A4, A6, A8, A9)", sec[1] > 0)
    metrics.update(sectests_total=sec[0], sectests_failed=sec[1])

# 9. Runtime (Falco) --------------------------------------------------------
events = []
for line in open(path("falco-events.json"), encoding="utf-8") if os.path.exists(path("falco-events.json")) else []:
    line = line.strip()
    if line.startswith("{"):
        try:
            events.append(json.loads(line))
        except ValueError:
            pass
if not os.path.exists(path("falco-events.json")):
    add("runtime", "Falco", False)
else:
    pri = Counter(e.get("priority") for e in events)
    shop = Counter(e.get("rule") for e in events if "shop" in (e.get("tags") or []))
    add("runtime", "Falco", True,
        f"{len(events)} событий (Critical={pri.get('Critical', 0)}, Error={pri.get('Error', 0)}, "
        f"Warning={pri.get('Warning', 0)})",
        "; ".join(f"{k}×{v}" for k, v in shop.most_common()),
        pri.get("Critical", 0) > 0)
    metrics.update(falco_events=len(events), falco_critical=pri.get("Critical", 0))

# 10. Host audit (Lynis) - informational -----------------------------------
hi = None
if os.path.exists(path("lynis-report.dat")):
    for line in open(path("lynis-report.dat"), encoding="utf-8", errors="replace"):
        if line.startswith("hardening_index="):
            hi = int(line.split("=", 1)[1])
add("host_audit", "Lynis", hi is not None,
    f"hardening index {hi}" if hi is not None else "—",
    "информационно: оценка защищённости VM после Ansible-ролей", False)
if hi is not None:
    metrics["lynis_hardening_index"] = hi

# --------------------------------------------------------------------------
# Pipeline Security Coverage: share of planned security stages that ran and
# produced a report.
# --------------------------------------------------------------------------
planned = [r for r in results]
executed = [r for r in results if r["executed"]]
psc = round(100 * len(executed) / len(planned), 1)
metrics["pipeline_security_coverage"] = psc
blocking = [r for r in results if r["blocking"]]
verdict = "FAILED" if blocking else "PASSED"
metrics["verdict"] = verdict
metrics["commit"] = os.getenv("GITHUB_SHA", "local")
metrics["run_id"] = os.getenv("GITHUB_RUN_ID", "local")
metrics["timestamp"] = datetime.now(timezone.utc).isoformat()

# --------------------------------------------------------------------------
# Markdown summary
# --------------------------------------------------------------------------
STAGE_RU = {"secrets": "Секреты", "sast": "SAST", "sca": "SCA", "container": "Контейнер",
            "iac": "IaC", "dast": "DAST", "fuzzing": "Фаззинг",
            "functional": "Функциональные тесты", "security_tests": "Тесты безопасности", "runtime": "Runtime",
            "host_audit": "Аудит ОС"}
lines = [
    f"## Security Gate: {'❌ ' if blocking else '✅ '}{verdict}",
    "",
    f"Pipeline Security Coverage: **{psc}%** ({len(executed)} из {len(planned)} этапов дали отчёт)",
    "",
    "| Этап | Инструмент | Найдено | Детали | Блокирует |",
    "|---|---|---|---|---|",
]
for r in results:
    mark = "❌ да" if r["blocking"] else ("—" if not r["executed"] else "✅ нет")
    lines.append(f"| {STAGE_RU[r['stage']]} | {r['tool']} | {r['found'] if r['executed'] else 'нет отчёта'} "
                 f"| {r['detail']} | {mark} |")
lines += ["", "### Политика (критерии блокировки)", ""]
lines += [f"- **{STAGE_RU[k]}**: {v}" for k, v in POLICY.items()]
lines += ["- **Любой обязательный этап**: отсутствие отчёта (fail-closed)"]
summary = "\n".join(lines) + "\n"

print(summary)
with open(path("security-summary.md"), "w", encoding="utf-8") as fh:
    fh.write(summary)
if os.getenv("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
        fh.write(summary)
with open(path("gate-result.json"), "w", encoding="utf-8") as fh:
    json.dump({"metrics": metrics, "stages": results}, fh, ensure_ascii=False, indent=2)

# --------------------------------------------------------------------------
# SonarQube -> SARIF (GitHub code scanning, DefectDojo "SARIF" parser)
# --------------------------------------------------------------------------
if qg is not None:
    level = {"BLOCKER": "error", "CRITICAL": "error", "MAJOR": "warning",
             "MINOR": "note", "INFO": "note", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules, sarif_results = {}, []
    for i in (iss or {}).get("issues", []):
        rules[i["rule"]] = {"id": i["rule"], "shortDescription": {"text": i["rule"]}}
        sarif_results.append({
            "ruleId": i["rule"], "level": level.get(i.get("severity"), "warning"),
            "message": {"text": i["message"]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": i["component"].split(":", 1)[-1]},
                "region": {"startLine": i.get("line", 1)}}}]})
    for h in (hs or {}).get("hotspots", []):
        rid = h.get("ruleKey", "hotspot")
        rules[rid] = {"id": rid, "shortDescription": {"text": f"Security hotspot {rid}"}}
        sarif_results.append({
            "ruleId": rid, "level": level.get(h["vulnerabilityProbability"], "warning"),
            "message": {"text": f"[hotspot, {h['vulnerabilityProbability']}] {h['message']}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": h["component"].split(":", 1)[-1]},
                "region": {"startLine": h.get("line", 1)}}}]})
    sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
             "runs": [{"tool": {"driver": {"name": "SonarQube", "rules": list(rules.values())}},
                       "results": sarif_results}]}
    with open(path("sonarqube.sarif"), "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=1)

if os.getenv("GATE_MODE") == "report":
    sys.exit(0)
sys.exit(1 if blocking else 0)
