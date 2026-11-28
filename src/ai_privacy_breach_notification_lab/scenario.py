"""Load fictional incident scenarios and run triage + gates with expectations."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any, Callable

from ai_privacy_breach_notification_lab.errors import LabError
from ai_privacy_breach_notification_lab.gates import evaluate
from ai_privacy_breach_notification_lab.rules import load_matrix
from ai_privacy_breach_notification_lab.triage import NEEDS_COUNSEL, triage

_DIR = resources.files("ai_privacy_breach_notification_lab") / "data" / "scenarios"


def bundled_scenarios() -> dict[str, Any]:
    return {p.name[:-5]: p for p in _DIR.iterdir() if p.name.endswith(".json")}


def demo_order() -> list[str]:
    return [n for _, n in sorted((json.loads(p.read_text(encoding="utf-8")).get("order", 99), n) for n, p in bundled_scenarios().items())]


def load_scenario(name_or_path: str) -> dict[str, Any]:
    b = bundled_scenarios()
    if name_or_path in b:
        data = json.loads(b[name_or_path].read_text(encoding="utf-8"))
    else:
        p = Path(name_or_path)
        if not p.is_file():
            raise LabError(f"no bundled scenario or file named {name_or_path!r}")
        data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "facts" not in data:
        raise LabError("scenario must be an object with 'facts'")
    if data.get("fictional") is not True:
        raise LabError("scenario must be marked \"fictional\": true")
    return data


def status_of(gates: dict[str, Any], tri: dict[str, Any]) -> str:
    if not all(g["pass"] for g in gates.values()):
        return "GAPS"
    if any(r["status"] == NEEDS_COUNSEL for r in tri["rules"]):
        return "OPEN_QUESTIONS"
    return "READY_FOR_COUNSEL_REVIEW"


def run(scn: dict[str, Any], matrix: dict[str, Any] | None = None, scorer: Callable | None = None) -> dict[str, Any]:
    matrix = matrix or load_matrix()
    tri = triage(scn["facts"], matrix)
    gates = evaluate(scn["facts"], tri)
    report = {"scenario": scn.get("id", "?"), "title": scn.get("title", ""), "book_refs": scn.get("book_refs", []),
              "entity": scn["facts"]["entity"].get("name", "?"), "triage": tri, "gates": gates, "status": status_of(gates, tri)}
    exp = scn.get("expect", {})
    mism = []
    got = {r["rule"]: r["status"] for r in tri["rules"]}
    for rule, want in exp.get("rules", {}).items():
        if got.get(rule) != want:
            mism.append(f"rule {rule}: expected {want}, got {got.get(rule)}")
    for g, want in exp.get("gates", {}).items():
        if gates[g]["pass"] is not want:
            mism.append(f"gate {g}: expected {'PASS' if want else 'FAIL'}")
    if "status" in exp and exp["status"] != report["status"]:
        mism.append(f"status: expected {exp['status']}, got {report['status']}")
    if "escalation_point" in exp and exp["escalation_point"] != tri["calendar"]["escalation_point"]:
        mism.append(f"escalation point: expected {exp['escalation_point']}, got {tri['calendar']['escalation_point']}")
    checked = len(exp.get("rules", {})) + len(exp.get("gates", {})) + sum(k in exp for k in ("status", "escalation_point"))
    report["expectations"] = {"checked": checked, "mismatches": mism}
    report["assessment"] = {"method": "default (public): PASS when rule statuses, gates, status and calendar match expectations",
                            "verdict": "PASS" if not mism else "FAIL"}
    if scorer is not None:
        report["assessment"] = {**scorer(report), "expectations_met": not mism}
        if mism:
            report["assessment"]["verdict"] = "FAIL"
    return report
