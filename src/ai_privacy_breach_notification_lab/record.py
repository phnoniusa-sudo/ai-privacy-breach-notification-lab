"""The single controlled incident record from book 29.13, filled from a scenario and its triage."""

from __future__ import annotations

from typing import Any


def incident_record(scn: dict[str, Any], report: dict[str, Any]) -> str:
    f = scn["facts"]
    rec = f.get("record", {})
    tl = f["timeline"]
    lines = [f"# Incident record: {scn.get('id')}", "", "_Fictional exercise record. Not legal advice._", "",
             f"- Incident ID: {scn.get('id')}", f"- Date/time reported and time zone: {tl.get('discovered')} (scenario local time)",
             f"- Entity: {f['entity'].get('name')} (roles: {', '.join(f['entity'].get('roles', []))})",
             f"- Record as of: {rec.get('as_of', 'NOT SET')}", "", "## Known facts", ""]
    lines += [f"- {x}" for x in rec.get("known_facts", [])] or ["- (none recorded)"]
    lines += ["", "## Hypotheses and confidence", ""]
    lines += [f"- {x}" for x in rec.get("hypotheses", [])] or ["- (none recorded: facts and hypotheses are not separated)"]
    lines += ["", "## Timeline", ""] + [f"- {k}: {v}" for k, v in tl.items()]
    lines += ["", "## Legal/contractual notification analyses and owners", "", "| Rule | Status | Affected | Recipients | Due | Owner |", "|---|---|---|---|---|---|"]
    owners = rec.get("owners", {})
    for r in report["triage"]["rules"]:
        due = r.get("deadline", {}).get("due") or r.get("deadline", {}).get("internal_target") or "-"
        lines.append(f"| {r['rule']} | {r['status']} | {r['affected']} | {', '.join(r['recipients']) or '-'} | {due} | {owners.get(r['rule'], '-')} |")
    lines += ["", f"Escalation point: {report['triage']['calendar']['escalation_point']}", "", "## Open gaps", ""]
    gaps = [f"- {g}: {res['findings'][0]}" for g, res in report["gates"].items() if not res["pass"]]
    lines += gaps or ["- none"]
    lines += ["", "## Notifications made or pending", "", "- (record recipients, dates and proof of delivery here)",
              "", "## Remediation, recovery, root cause, lessons learned, closure", "", "- (to be completed; corrections dated and attributed)", ""]
    return "\n".join(lines)
