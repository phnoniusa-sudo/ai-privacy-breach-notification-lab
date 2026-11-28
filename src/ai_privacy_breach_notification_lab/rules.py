"""Rule matrix model and loader.

Each rule records the fields book 29.7 and 39.5 say a notification matrix should hold:
covered entity, covered data, event test, discovery trigger, risk threshold and exceptions,
deadline, recipients, required content, method and responsible party.
"""

from __future__ import annotations

import json
from importlib import resources
from typing import Any

from ai_privacy_breach_notification_lab.errors import LabError

EVENT_TESTS = ("acquisition", "access_or_acquisition", "unauthorized_disclosure")
CLOCK_STARTS = ("discovery", "vendor_awareness", "materiality_determination")
DEADLINE_TYPES = ("fixed_days", "fixed_hours", "without_unreasonable_delay", "business_days")
REQUIRED = ("id", "name", "kind", "covered_roles", "covered_data", "event_test", "deadline", "recipients", "content")


def validate_rule(rule: dict[str, Any]) -> dict[str, Any]:
    missing = [f for f in REQUIRED if f not in rule]
    if missing:
        raise LabError(f"rule {rule.get('id', '?')}: missing {', '.join(missing)}")
    if rule["event_test"] not in EVENT_TESTS:
        raise LabError(f"rule {rule['id']}: unknown event_test {rule['event_test']!r}")
    d = rule["deadline"]
    if d.get("type") not in DEADLINE_TYPES or d.get("clock_start", "discovery") not in CLOCK_STARTS:
        raise LabError(f"rule {rule['id']}: bad deadline {d!r}")
    if rule["kind"] != "contract" and not rule.get("fictional"):
        raise LabError(f"rule {rule['id']}: executable statutory rules must be marked fictional in this lab")
    return rule


def load_matrix(data: dict[str, Any] | None = None) -> dict[str, Any]:
    if data is None:
        text = (resources.files("ai_privacy_breach_notification_lab") / "data" / "matrix.json").read_text(encoding="utf-8")
        data = json.loads(text)
    rules = [validate_rule(r) for r in data["rules"]]
    return {**data, "rules": rules}


def load_book_references() -> list[dict[str, Any]]:
    text = (resources.files("ai_privacy_breach_notification_lab") / "data" / "book_references.json").read_text(encoding="utf-8")
    return json.loads(text)["references"]
