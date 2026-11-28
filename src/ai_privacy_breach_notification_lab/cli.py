"""Command-line interface: ``breachlab demo | run | record | scenarios | rules | gates | references | checklist``."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path
from typing import Any

from ai_privacy_breach_notification_lab import DISCLAIMER, __version__
from ai_privacy_breach_notification_lab.errors import LabError
from ai_privacy_breach_notification_lab.gates import GATES
from ai_privacy_breach_notification_lab.plugins import core_status, load_core
from ai_privacy_breach_notification_lab.record import incident_record
from ai_privacy_breach_notification_lab.rules import load_book_references, load_matrix
from ai_privacy_breach_notification_lab.scenario import demo_order, load_scenario, run

MARK = {True: "PASS", False: "FAIL"}
CHECKLIST_15_14 = {
    "Before an incident": ["Maintain a current state breach matrix and identify an owner for updates.",
                           "Keep data inventories mapped to residents, data elements, systems, vendors, and sectors.",
                           "Set contractual incident-notification deadlines that are shorter than likely external deadlines.",
                           "Test a 24/7 escalation route and a decision-making process for after-hours events.",
                           "Maintain state and federal notice templates, regulator contacts, and approved communication channels."],
    "After an incident is suspected": ["Preserve evidence and contain access without destroying relevant records.",
                                       "Determine discovery time, affected systems, data types, affected people, and states.",
                                       "Identify owners, licensees, processors, covered entities, and any regulated partners.",
                                       "Assess each statute's breach definition, harm standard, encryption rule, and exceptions.",
                                       "Calendar consumer, regulator, credit-bureau, sector, contractual, and federal notice deadlines.",
                                       "Prepare accurate notices, deliver them through permitted methods, and retain proof.",
                                       "Document the decision even if the organization concludes that notice is not required.",
                                       "Track corrective actions to completion and test whether they worked."],
}


def _scorer(spec: str | None):
    if spec is None:
        core = load_core()
        return getattr(core, "score", None) if core else None
    if spec == "none":
        return None
    if ":" not in spec:
        raise LabError("--scorer must look like 'module:function' or 'none'")
    mod, fn = spec.split(":", 1)
    try:
        return getattr(importlib.import_module(mod), fn)
    except (ImportError, AttributeError) as exc:
        raise LabError(f"cannot load scorer {spec!r}: {exc}") from exc


def render(r: dict[str, Any]) -> str:
    lines = [f"== {r['scenario']}: {r['title']}", f"   entity: {r['entity']}   book: {', '.join(r['book_refs'])}", "",
             "Rule-by-rule triage (fictional matrix):"]
    for x in r["triage"]["rules"]:
        extra = ""
        if x["status"] == "TRIGGERED":
            d = x["deadline"]
            when = d.get("due") or f"no fixed date; internal target {d.get('internal_target')}"
            extra = f" -> {', '.join(x['recipients'])}; due {when} ({d['clock_start']})"
            if d.get("law_enforcement_delay"):
                extra += f" [LE delay: {d['law_enforcement_delay']}]"
        lines.append(f"  {x['status']:<14} {x['rule']:<14} affected {x['affected']:>5}  {x['reasons'][-1] if x['reasons'] else ''}{extra}")
    cal = r["triage"]["calendar"]
    lines += ["", f"Escalation point (earliest fixed deadline): {cal['escalation_point']}", "", "Gates:"]
    for g, res in r["gates"].items():
        lines.append(f"  [{MARK[res['pass']]}] {g:<24} {GATES[g][0]:<18} {GATES[g][1]}")
        for f in res["findings"][:3]:
            lines.append(f"         - {f}")
    exp = r["expectations"]
    lines += ["", f"Analysis status: {r['status']}", f"Expectations: {exp['checked'] - len(exp['mismatches'])}/{exp['checked']} met"]
    lines += [f"  MISMATCH {m}" for m in exp["mismatches"]]
    a = r["assessment"]
    lines.append(f"Assessment: {a['verdict']}  ({a['method']})")
    if "readiness_score" in a:
        lines.append(f"Core readiness: {a['readiness_score']} ({a.get('band')}); {a.get('next_step', '')}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="breachlab", description="Multi-jurisdiction notification triage for fictional AI/privacy incidents (book Ch. 15, 29, 39). Not legal advice.")
    ap.add_argument("--version", action="version", version=f"breachlab {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    demo = sub.add_parser("demo")
    runp = sub.add_parser("run")
    runp.add_argument("scenario")
    rec = sub.add_parser("record", help="write the 29.13 incident record (Markdown) for a scenario")
    rec.add_argument("scenario")
    rec.add_argument("--out", type=Path)
    for p in (demo, runp):
        p.add_argument("--json", action="store_true")
        p.add_argument("--out", type=Path)
        p.add_argument("--scorer")
    for name in ("scenarios", "rules", "gates", "references", "checklist"):
        sub.add_parser(name)
    args = ap.parse_args(argv)
    if args.cmd == "scenarios":
        print("\n".join(demo_order()))
        return 0
    if args.cmd == "rules":
        print("FICTIONAL rule matrix (not real law):")
        for r in load_matrix()["rules"]:
            print(f"  {r['id']:<14} {r['event_test']:<22} {r['deadline'].get('text', '')}  [{r['name']}]")
        return 0
    if args.cmd == "gates":
        for g, (ref, text) in GATES.items():
            print(f"{g:<24} {ref:<18} {text}")
        return 0
    if args.cmd == "references":
        print("Reference cards: what the book states (verify current law; not legal advice; not executed by the engine)\n")
        for c in load_book_references():
            print(f"[{c['id']}] (book {c['book']})\n  {c['summary']}\n")
        return 0
    if args.cmd == "checklist":
        for phase, items in CHECKLIST_15_14.items():
            print(phase + ":")
            print("\n".join(f"  [ ] {i}" for i in items))
        return 0
    try:
        if args.cmd == "record":
            r = run(load_scenario(args.scenario))
            text = incident_record(load_scenario(args.scenario), r) + f"\n> {DISCLAIMER}\n"
            if args.out:
                args.out.write_text(text, encoding="utf-8")
            print(text)
            return 0
        scorer = _scorer(args.scorer)
        names = demo_order() if args.cmd == "demo" else [args.scenario]
        reports = [run(load_scenario(n), scorer=scorer) for n in names]
    except (LabError, OSError, KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    payload: Any = reports[0] if args.cmd == "run" else {"reports": reports}
    payload = {**payload, "disclaimer": DISCLAIMER}
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"breachlab {__version__} | private core: {core_status() if args.scorer is None else 'not used'}")
        print(f"NOTE: {DISCLAIMER}\n")
        print("\n\n".join(render(r) for r in reports))
        ok = sum(r["assessment"]["verdict"] == "PASS" for r in reports)
        print(f"\nSummary: {ok}/{len(reports)} scenarios behaved as expected. Fictional incidents and fictional rules. Not legal advice.")
    return 0 if all(r["assessment"]["verdict"] == "PASS" for r in reports) else 1


if __name__ == "__main__":
    raise SystemExit(main())
