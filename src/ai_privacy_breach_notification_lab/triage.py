"""Notification triage: apply each (fictional) rule to the incident facts separately.

Book 39.5: "A single event may trigger multiple requirements with different recipients and
clocks." The engine never merges rules into one deadline. It reports, per rule, TRIGGERED,
NOT_TRIGGERED or NEEDS_COUNSEL with reasons, and builds a calendar that keeps each clock.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any

from ai_privacy_breach_notification_lab.errors import LabError

TRIGGERED, NOT_TRIGGERED, NEEDS_COUNSEL = "TRIGGERED", "NOT_TRIGGERED", "NEEDS_COUNSEL"
CONTENT_ITEMS = ("what_happened", "dates", "information_types", "steps_taken", "steps_individuals_can_take",
                 "contact", "assistance_offered")
# 39.7 / 29.8: avoid speculation, minimizing language, unsupported claims of no misuse, premature attribution,
# promises that the event cannot recur.
MINIMIZING = [
    (r"\bno evidence (?:of|that)\b[^.]{0,40}\b(?:misuse|misused|accessed|harm)\b", "unsupported 'no evidence of misuse' claim"),
    (r"\b(?:highly\s+)?sophisticated\s+(?:cyber)?attack", "minimizing or speculative framing"),
    (r"\b(?:nation[- ]state|state[- ]sponsored)\b", "premature attribution to a threat actor"),
    (r"\b(?:will|can)\s*(?:not|n't)\s+happen\s+again\b|\bnever\s+happen\s+again\b", "promise that the event cannot recur"),
    (r"\bout\s+of\s+an\s+abundance\s+of\s+caution\b", "minimizing framing"),
    (r"\bminor\b[^.]{0,20}\bincident\b", "minimizing the incident"),
]


def _dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _covered(group: dict[str, Any], combos: list[list[str]]) -> list[str] | None:
    have = set(group.get("elements", []))
    for combo in combos:
        if set(combo) <= have:
            return combo
    return None


def _event_result(rule: dict[str, Any], event: dict[str, Any]) -> tuple[str, str]:
    acq = event.get("acquisition", "unknown")
    test = rule["event_test"]
    if test == "acquisition":
        if acq in ("confirmed", "likely"):
            return TRIGGERED, f"acquisition {acq}"
        if rule.get("access_presumes_acquisition") and event.get("access") and acq != "ruled_out_with_evidence":
            return TRIGGERED, "access treated as acquisition unless reliable evidence shows otherwise"
        if acq == "unknown":
            return NEEDS_COUNSEL, "acquisition not yet established; rule requires acquisition"
        return NOT_TRIGGERED, f"acquisition {acq}; rule requires acquisition"
    if test == "access_or_acquisition":
        if event.get("access") or acq in ("confirmed", "likely"):
            return TRIGGERED, "unauthorized access or acquisition"
        if acq == "unknown":
            return NEEDS_COUNSEL, "access and acquisition not yet established"
        return NOT_TRIGGERED, "no unauthorized access or acquisition"
    if event.get("disclosure") or acq in ("confirmed", "likely"):
        return TRIGGERED, "unauthorized disclosure"
    return (NEEDS_COUNSEL, "disclosure not yet established") if acq == "unknown" else (NOT_TRIGGERED, "no unauthorized disclosure")


def _add_business_days(start: datetime, days: int) -> datetime:
    cur, left = start, days
    while left > 0:
        cur += timedelta(days=1)
        if cur.weekday() < 5:
            left -= 1
    return cur


def _deadline(rule: dict[str, Any], timeline: dict[str, Any], default_target_days: int) -> dict[str, Any]:
    d = rule["deadline"]
    start_key = {"discovery": "discovered", "vendor_awareness": "vendor_awareness",
                 "materiality_determination": "materiality_determined"}[d.get("clock_start", "discovery")]
    start = _dt(timeline.get(start_key))
    out = {"clock_start": d.get("clock_start", "discovery"), "start": start.isoformat() if start else None, "due": None,
           "kind": d["type"], "rule_text": d.get("text", "")}
    if start is None:
        out["note"] = f"clock has not started ({start_key} not recorded)"
        return out
    if d["type"] == "fixed_days":
        out["due"] = (start + timedelta(days=d["days"])).isoformat()
    elif d["type"] == "fixed_hours":
        out["due"] = (start + timedelta(hours=d["hours"])).isoformat()
    elif d["type"] == "business_days":
        out["due"] = _add_business_days(start, d["days"]).isoformat()
    else:
        if d.get("outer_days"):
            out["due"] = (start + timedelta(days=d["outer_days"])).isoformat()
        out["internal_target"] = (start + timedelta(days=d.get("internal_target_days", default_target_days))).isoformat()
    return out


def triage(facts: dict[str, Any], matrix: dict[str, Any]) -> dict[str, Any]:
    for key in ("entity", "timeline", "event", "groups"):
        if key not in facts:
            raise LabError(f"incident facts missing '{key}'")
    roles = set(facts["entity"].get("roles", []))
    target_days = int(matrix.get("default_internal_target_days", 10))
    le = facts.get("law_enforcement_delay", {})
    le_documented = bool(le.get("requested") and le.get("written") and all(le.get(k) for k in ("official", "legal_basis", "scope", "duration_days")))
    results = []
    for rule in matrix["rules"]:
        res: dict[str, Any] = {"rule": rule["id"], "name": rule["name"], "kind": rule["kind"], "status": NOT_TRIGGERED,
                               "reasons": [], "recipients": [], "affected": 0, "groups": []}
        if not roles & set(rule["covered_roles"]):
            res["reasons"].append(f"entity role {sorted(roles)} outside rule scope {rule['covered_roles']}")
            results.append(res)
            continue
        groups = []
        for g in facts["groups"]:
            if rule.get("jurisdiction", "*") not in ("*", g.get("jurisdiction")):
                continue
            if rule.get("populations") and g.get("population") not in rule["populations"]:
                continue
            combo = _covered(g, rule["covered_data"])
            if combo is None:
                res["reasons"].append(f"{g.get('jurisdiction')}/{g.get('population')}: elements {sorted(g.get('elements', []))} not covered")
                continue
            if rule.get("encryption_exception") and g.get("encrypted") and not g.get("key_compromised") and not g.get("readable_copies"):
                res["reasons"].append(f"{g.get('jurisdiction')}/{g.get('population')}: encrypted, key not compromised, no readable copies (exception applies)")
                continue
            groups.append({"jurisdiction": g.get("jurisdiction"), "population": g.get("population"), "count": int(g.get("count", 0)), "matched": combo})
        if not groups:
            if not res["reasons"]:
                res["reasons"].append("no affected group in this rule's population")
            results.append(res)
            continue
        status, why = _event_result(rule, facts["event"])
        res["reasons"].append(why)
        if status == TRIGGERED and rule.get("harm_threshold"):
            ha = facts.get("harm_assessments", {}).get(rule["id"])
            if ha is None or ha.get("likely_harm") is None:
                status = NEEDS_COUNSEL
                res["reasons"].append("risk-of-harm determination required and not yet made")
            elif ha["likely_harm"] is False:
                status = NOT_TRIGGERED
                res["reasons"].append("documented determination: harm not reasonably likely" if ha.get("documented")
                                      else "harm judged unlikely but the determination is NOT documented")
                res["undocumented_no_notice"] = not ha.get("documented")
        res["status"] = status
        res["groups"] = groups
        res["affected"] = sum(g["count"] for g in groups)
        if status == TRIGGERED:
            recips = list(rule["recipients"])
            if rule.get("regulator_threshold") is not None and res["affected"] >= rule["regulator_threshold"]:
                recips += rule.get("threshold_recipients", ["regulator"])
            if rule.get("cra_threshold") is not None and res["affected"] >= rule["cra_threshold"]:
                recips.append("consumer reporting agencies")
            res["recipients"] = recips
            res["deadline"] = _deadline(rule, facts["timeline"], target_days)
            if rule.get("allows_le_delay") and le.get("requested"):
                res["deadline"]["law_enforcement_delay"] = "documented; counsel to confirm tolling" if le_documented \
                    else "requested but NOT documented; deadline not tolled"
            res["content_required"] = rule["content"]
        results.append(res)
    return {"rules": results, "calendar": calendar(results), "le_delay_documented": le_documented}


def calendar(results: list[dict[str, Any]]) -> dict[str, Any]:
    entries = []
    for r in results:
        if r["status"] != TRIGGERED:
            continue
        d = r["deadline"]
        for who in r["recipients"]:
            entries.append({"rule": r["rule"], "recipient": who, "due": d.get("due"), "internal_target": d.get("internal_target"),
                            "basis": d["kind"], "clock_start": d["clock_start"]})
    fixed = sorted(e["due"] for e in entries if e["due"])
    entries.sort(key=lambda e: (e["due"] or e["internal_target"] or "9999", e["rule"]))
    return {"entries": entries, "escalation_point": fixed[0] if fixed else None,
            "note": "Earliest fixed deadline is an operational escalation point; each rule keeps its own trigger, clock and recipients (15.3 phase 5)."}


def lint_notice(text: str) -> list[str]:
    hits = []
    for pattern, why in MINIMIZING:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            hits.append(f"{why}: '{m.group(0)}'")
    return hits
