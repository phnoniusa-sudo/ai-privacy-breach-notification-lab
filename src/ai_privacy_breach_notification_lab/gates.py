"""Process gates for a notification analysis (book 15.3, 15.14, 15.15, 29.7, 29.13, 39.5, 39.7)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from ai_privacy_breach_notification_lab.triage import NEEDS_COUNSEL, TRIGGERED, lint_notice

GATES: dict[str, tuple[str, str]] = {
    "every_rule_analyzed": ("29.7, 39.5", "Every rule has a status, and every open question has a named owner"),
    "clock_from_discovery": ("15.2, 15.15, 39.5", "Clocks run from each rule's trigger, not a generic incident date or forensics"),
    "encryption_not_assumed": ("15.2, 15.15", "Encryption is not treated as a safe harbor when keys or readable copies were exposed"),
    "no_notice_documented": ("15.3, 15.14, 39.5", "Every no-notice conclusion based on a harm standard is documented"),
    "contract_clocks": ("15.12, 29.7, 39.6", "Contractual notice clocks are tracked and met separately from statutes"),
    "law_enforcement_delay": ("39.6", "A law-enforcement delay has an official, legal basis, scope and duration in writing"),
    "decision_owners": ("39.5", "Each triggered notice has a person authorized to approve it"),
    "notice_content": ("39.7, 29.8", "The draft individual notice covers the content the triggered rules list"),
    "plain_language": ("39.7, 29.8", "No minimizing language, speculation, attribution or no-recurrence promises"),
    "facts_vs_hypotheses": ("15.3, 29.13", "The record separates known facts from hypotheses and is dated"),
}


def evaluate(facts: dict[str, Any], tri: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rec = facts.get("record", {})
    owners = rec.get("owners", {})
    out: dict[str, dict[str, Any]] = {}

    def put(name, findings):
        out[name] = {"pass": not findings, "findings": findings}

    put("every_rule_analyzed", [f"{r['rule']}: NEEDS_COUNSEL without an owner" for r in tri["rules"]
                                if r["status"] == NEEDS_COUNSEL and not owners.get(r["rule"])])
    f = []
    if not facts["timeline"].get("discovered"):
        f.append("discovery time not recorded")
    basis = rec.get("clock_basis", "rule_trigger")
    if basis != "rule_trigger":
        f.append(f"team planned clocks from '{basis}' instead of each rule's trigger")
    put("clock_from_discovery", f)

    f = []
    for g in facts["groups"]:
        if g.get("assumed_safe_harbor") and (g.get("key_compromised") or g.get("readable_copies") or not g.get("encrypted")):
            f.append(f"{g.get('jurisdiction')}/{g.get('population')}: safe harbor assumed although "
                     f"{'key compromised' if g.get('key_compromised') else 'readable copies existed' if g.get('readable_copies') else 'data was not encrypted'}")
    put("encryption_not_assumed", f)

    put("no_notice_documented", [f"{r['rule']}: no-notice conclusion is not documented" for r in tri["rules"] if r.get("undocumented_no_notice")])

    f = []
    sent = {c["rule"]: c.get("sent_at") for c in facts.get("contract_notices", [])}
    for r in tri["rules"]:
        if r["kind"] == "contract" and r["status"] == TRIGGERED:
            due = r["deadline"].get("due")
            if r["rule"] not in sent or not sent[r["rule"]]:
                f.append(f"{r['rule']}: contractual notice not sent (due {due})")
            elif due and datetime.fromisoformat(sent[r["rule"]]) > datetime.fromisoformat(due):
                f.append(f"{r['rule']}: contractual notice sent {sent[r['rule']]}, after {due}")
    put("contract_clocks", f)

    le = facts.get("law_enforcement_delay", {})
    put("law_enforcement_delay", [] if not le.get("requested") or tri["le_delay_documented"]
        else ["delay requested but official, legal basis, scope or duration not recorded in writing"])

    put("decision_owners", [f"{r['rule']}: no decision owner" for r in tri["rules"] if r["status"] == TRIGGERED and not owners.get(r["rule"])])

    draft = facts.get("notice_draft")
    needed = sorted({c for r in tri["rules"] if r["status"] == TRIGGERED and "individuals" in r["recipients"] for c in r["content_required"]})
    f = []
    if needed and not draft:
        f.append("individual notice required by at least one rule but no draft exists")
    elif draft:
        missing = [c for c in needed if c not in draft.get("includes", [])]
        if missing:
            f.append(f"draft lacks: {', '.join(missing)}")
    put("notice_content", f)

    put("plain_language", lint_notice(draft.get("text", "")) if draft else [])

    f = []
    if "known_facts" not in rec or "hypotheses" not in rec:
        f.append("record does not separate known facts and hypotheses")
    if not rec.get("as_of"):
        f.append("record has no as-of time")
    put("facts_vs_hypotheses", f)
    return out
