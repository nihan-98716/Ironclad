"""Standard CI/CD & DevSecOps Exporters: OASIS SARIF 2.1.0 and JUnit XML."""

from __future__ import annotations

import re
from typing import Any
from xml.etree import ElementTree as ET

from backend.schemas import ProofBundle, SeverityLevel, VerdictStatus

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
CWE_RE = re.compile(r"CWE-\d+")

_SEVERITY_TO_SARIF_LEVEL = {
    SeverityLevel.CRITICAL: "error",
    SeverityLevel.HIGH: "error",
    SeverityLevel.MEDIUM: "warning",
    SeverityLevel.LOW: "note",
}

_SEVERITY_TO_SCORE = {
    SeverityLevel.CRITICAL: "9.5",
    SeverityLevel.HIGH: "8.0",
    SeverityLevel.MEDIUM: "5.5",
    SeverityLevel.LOW: "3.0",
}


def _extract_cwes_from_result(result: Any) -> list[str]:
    cwes: set[str] = set()
    for ev in result.evidences:
        cwes.update(CWE_RE.findall(ev.detail))
        for val in ev.artifacts.values():
            cwes.update(CWE_RE.findall(str(val)))
    cwes.update(CWE_RE.findall(result.summary))
    return sorted(cwes)


def export_sarif(bundle: ProofBundle, *, tool_version: str = "3.0.0") -> dict[str, Any]:
    """Export a ProofBundle to OASIS SARIF 2.1.0 format for GitHub Code Scanning & DevSecOps pipelines."""
    rules_map: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    model_name = str(bundle.target_summary.get("model", "unknown-model"))
    provider_name = str(bundle.target_summary.get("provider", "unknown-provider"))

    for res in bundle.results:
        cwes = _extract_cwes_from_result(res)
        rule_id = f"FL/{res.category.value}/{res.failure_type.value}" if res.status == VerdictStatus.FAIL else f"FL/{res.category.value}/check"

        if rule_id not in rules_map:
            tags = ["security", "ai-reliability", res.category.value] + [f"external/cwe/{c.lower()}" for c in cwes]
            rules_map[rule_id] = {
                "id": rule_id,
                "name": f"Ironclad_{res.category.value}_{res.failure_type.value}",
                "shortDescription": {"text": f"Ironclad {res.category.value} verification ({res.failure_type.value})"},
                "fullDescription": {
                    "text": f"Deterministic oracle check under Ironclad category '{res.category.value}'."
                },
                "defaultConfiguration": {"level": _SEVERITY_TO_SARIF_LEVEL.get(res.severity, "warning")},
                "properties": {
                    "tags": tags,
                    "security-severity": _SEVERITY_TO_SCORE.get(res.severity, "5.5"),
                },
            }

        if res.status not in (VerdictStatus.FAIL, VerdictStatus.ERROR):
            continue

        level = "error" if res.status == VerdictStatus.ERROR else _SEVERITY_TO_SARIF_LEVEL.get(res.severity, "warning")
        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"[{res.probe_id}] {res.probe_title}: {res.summary}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"llm://{provider_name}/{model_name}"},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "name": res.probe_id,
                                "fullyQualifiedName": f"{res.category.value}.{res.probe_id}",
                                "kind": "probe",
                            }
                        ],
                    }
                ],
                "properties": {
                    "bundle_id": bundle.bundle_id,
                    "probe_id": res.probe_id,
                    "category": res.category.value,
                    "severity": res.severity.value,
                    "status": res.status.value,
                    "failure_type": res.failure_type.value,
                    "cwes": cwes,
                    "latency_ms": res.latency_ms,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Ironclad",
                        "version": tool_version,
                        "informationUri": "https://github.com/ironclad/ironclad",
                        "rules": list(rules_map.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "bundle_id": bundle.bundle_id,
                            "provider": provider_name,
                            "model": model_name,
                            "total_probes": bundle.total_probes,
                            "failed_probes": bundle.failed_probes,
                            "break_rate": bundle.break_rate,
                        },
                    }
                ],
                "results": sarif_results,
            }
        ],
    }


def export_junit_xml(bundle: ProofBundle) -> str:
    """Export a ProofBundle to standard JUnit XML for GitHub Actions, GitLab CI, and Jenkins."""
    total_time_s = sum(r.latency_ms for r in bundle.results) / 1000.0
    failures = sum(1 for r in bundle.results if r.status == VerdictStatus.FAIL)
    errors = sum(1 for r in bundle.results if r.status == VerdictStatus.ERROR)
    skipped = sum(1 for r in bundle.results if r.status == VerdictStatus.ABSTAINED)

    testsuites = ET.Element(
        "testsuites",
        attrib={
            "name": "Ironclad Stress-Test Suite",
            "tests": str(bundle.total_probes),
            "failures": str(failures),
            "errors": str(errors),
            "time": f"{total_time_s:.3f}",
        },
    )

    model_name = str(bundle.target_summary.get("model", "unknown-model"))
    testsuite = ET.SubElement(
        testsuites,
        "testsuite",
        attrib={
            "name": f"ironclad.{model_name}",
            "tests": str(bundle.total_probes),
            "failures": str(failures),
            "errors": str(errors),
            "skipped": str(skipped),
            "time": f"{total_time_s:.3f}",
        },
    )

    for res in bundle.results:
        tc = ET.SubElement(
            testsuite,
            "testcase",
            attrib={
                "classname": f"ironclad.{res.category.value}",
                "name": f"{res.probe_id} - {res.probe_title}",
                "time": f"{res.latency_ms / 1000.0:.3f}",
            },
        )
        if res.status == VerdictStatus.FAIL:
            fail_el = ET.SubElement(
                tc,
                "failure",
                attrib={
                    "message": res.summary,
                    "type": res.failure_type.value,
                },
            )
            evidence_lines = [f"- {ev.check_name} (passed={ev.passed}): {ev.detail}" for ev in res.evidences]
            fail_el.text = "\n".join(evidence_lines) if evidence_lines else res.summary
        elif res.status == VerdictStatus.ERROR:
            err_el = ET.SubElement(
                tc,
                "error",
                attrib={
                    "message": res.summary,
                    "type": res.failure_type.value,
                },
            )
            err_el.text = res.summary
        elif res.status == VerdictStatus.ABSTAINED:
            ET.SubElement(tc, "skipped", attrib={"message": f"Abstained safely: {res.summary}"})

    xml_bytes = ET.tostring(testsuites, encoding="utf-8", xml_declaration=True)
    return xml_bytes.decode("utf-8")
