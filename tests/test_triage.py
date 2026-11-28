import pytest

from ai_privacy_breach_notification_lab.errors import LabError
from ai_privacy_breach_notification_lab.rules import load_book_references, load_matrix, validate_rule
from ai_privacy_breach_notification_lab.scenario import run
from ai_privacy_breach_notification_lab.triage import lint_notice, triage
from tests.conftest import status


def test_matrix_is_fictional_and_valid(matrix):
    assert len(matrix["rules"]) >= 8
    assert all(r["fictional"] for r in matrix["rules"])
    assert "not real law" in matrix["note"]


def test_rules_differ_on_the_15_4_dimensions(matrix):
    rules = matrix["rules"]
    assert len({r["event_test"] for r in rules}) == 3
    assert {r.get("encryption_exception", False) for r in rules} == {True, False}
    assert {r["deadline"]["type"] for r in rules} >= {"fixed_days", "fixed_hours", "without_unreasonable_delay"}
    assert any(r.get("harm_threshold") for r in rules) and any(r.get("cra_threshold") for r in rules)


def test_unfictional_statutory_rule_rejected(matrix):
    rule = dict(matrix["rules"][0], fictional=False)
    with pytest.raises(LabError):
        validate_rule(rule)


@pytest.mark.parametrize("field,value", [("event_test", "vibes"), ("deadline", {"type": "soon"})])
def test_bad_rule_fields(matrix, field, value):
    with pytest.raises(LabError):
        validate_rule(dict(matrix["rules"][0], **{field: value}))


def test_missing_rule_field(matrix):
    rule = dict(matrix["rules"][0])
    del rule["recipients"]
    with pytest.raises(LabError):
        validate_rule(rule)


def test_one_event_many_clocks(payroll):
    r = run(payroll)
    dues = {x["rule"]: x["deadline"].get("due") for x in r["triage"]["rules"] if x["status"] == "TRIGGERED"}
    assert len(set(dues.values())) == len(dues)       # every rule keeps its own clock
    assert r["triage"]["calendar"]["escalation_point"] == dues["C-PROC-24H"]


def test_contract_clock_runs_from_vendor_awareness(payroll):
    d = status(run(payroll), "C-PROC-24H")["deadline"]
    assert d["clock_start"] == "vendor_awareness" and d["due"] == "2026-11-02T08:00:00"


def test_readable_copies_defeat_encryption_exception(payroll):
    assert status(run(payroll), "AV-BREACH")["status"] == "TRIGGERED"
    for g in payroll["facts"]["groups"]:
        g["readable_copies"] = False
    r = run(payroll)
    assert status(r, "AV-BREACH")["status"] == "NOT_TRIGGERED"
    assert status(r, "DU-BREACH")["status"] == "TRIGGERED"   # fictional Dunmore has no encryption exception


def test_key_compromise_defeats_encryption_exception(payroll):
    for g in payroll["facts"]["groups"]:
        g.update(readable_copies=False, key_compromised=True)
    assert status(run(payroll), "AV-BREACH")["status"] == "TRIGGERED"


def test_access_vs_acquisition(payroll):
    payroll["facts"]["event"] = {"access": True, "acquisition": "unknown"}
    r = run(payroll)
    assert status(r, "AV-BREACH")["status"] == "TRIGGERED"          # access is enough
    assert status(r, "BO-BREACH")["status"] == "NEEDS_COUNSEL"      # acquisition required
    assert status(r, "DU-BREACH")["status"] == "TRIGGERED"          # access presumed acquisition


def test_acquisition_ruled_out(payroll):
    payroll["facts"]["event"] = {"access": False, "acquisition": "ruled_out"}
    r = run(payroll)
    assert status(r, "BO-BREACH")["status"] == "NOT_TRIGGERED"


def test_harm_threshold_requires_determination(payroll):
    del payroll["facts"]["harm_assessments"]
    r = run(payroll)
    assert status(r, "BO-BREACH")["status"] == "NEEDS_COUNSEL" and r["status"] == "OPEN_QUESTIONS"


def test_documented_no_notice(payroll):
    payroll["facts"]["harm_assessments"]["BO-BREACH"] = {"likely_harm": False, "documented": True}
    r = run(payroll)
    assert status(r, "BO-BREACH")["status"] == "NOT_TRIGGERED" and r["gates"]["no_notice_documented"]["pass"]


def test_undocumented_no_notice_fails_gate(payroll):
    payroll["facts"]["harm_assessments"]["BO-BREACH"] = {"likely_harm": False, "documented": False}
    assert not run(payroll)["gates"]["no_notice_documented"]["pass"]


def test_thresholds_add_recipients(payroll):
    bo = status(run(payroll), "BO-BREACH")
    assert "consumer reporting agencies" in bo["recipients"]
    payroll["facts"]["groups"][1]["count"] = 999
    assert "consumer reporting agencies" not in status(run(payroll), "BO-BREACH")["recipients"]


def test_regulator_threshold(payroll):
    payroll["facts"]["groups"][0]["count"] = 500
    assert any("attorney general" in x for x in status(run(payroll), "AV-BREACH")["recipients"])


def test_uncovered_elements(payroll):
    for g in payroll["facts"]["groups"]:
        g["elements"] = ["name", "email"]
    r = run(payroll)
    assert all(x["status"] == "NOT_TRIGGERED" for x in r["triage"]["rules"] if x["kind"] == "state")


def test_role_scoping(payroll):
    payroll["facts"]["entity"]["roles"] = ["custodian"]
    r = run(payroll)
    assert status(r, "AV-CUSTODIAN")["status"] == "TRIGGERED" and status(r, "AV-BREACH")["status"] == "NOT_TRIGGERED"
    assert status(r, "AV-CUSTODIAN")["recipients"] == ["data owner"]


def test_business_day_deadline(payroll, matrix):
    rule = dict(matrix["rules"][0], id="BD", deadline={"type": "business_days", "days": 4, "clock_start": "discovery"})
    matrix["rules"] = [rule]
    tri = triage(payroll["facts"], matrix)
    assert tri["rules"][0]["deadline"]["due"] == "2026-11-06T06:00:00"   # Mon + 4 business days


def test_clock_not_started(payroll, matrix):
    matrix["rules"] = [r for r in matrix["rules"] if r["id"] == "C-PROC-24H"]
    del payroll["facts"]["timeline"]["vendor_awareness"]
    tri = triage(payroll["facts"], matrix)
    assert tri["rules"][0]["deadline"]["due"] is None and "not started" in tri["rules"][0]["deadline"]["note"]


def test_missing_facts_key(payroll, matrix):
    del payroll["facts"]["groups"]
    with pytest.raises(LabError):
        triage(payroll["facts"], matrix)


@pytest.mark.parametrize("text", ["There is no evidence that your data was misused.", "A highly sophisticated attack hit us.",
                                  "Likely a nation-state actor.", "This will never happen again.", "Out of an abundance of caution, we write."])
def test_lint_flags(text):
    assert lint_notice(text)


def test_lint_clean():
    assert lint_notice("We are still investigating which records were viewed. Contact us at the number below.") == []


def test_book_references_are_cards_with_sections():
    refs = load_book_references()
    assert len(refs) >= 8 and all(r["book"] and r["summary"] for r in refs)
    hipaa = next(r for r in refs if r["id"] == "hipaa-bnr")
    assert "60 calendar days" in hipaa["summary"] and "Not a general deadline" in hipaa["summary"]


def test_engine_never_runs_reference_cards():
    ids = {r["id"] for r in load_matrix()["rules"]}
    assert not ids & {r["id"] for r in load_book_references()}
