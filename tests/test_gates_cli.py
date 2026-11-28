import json

import pytest

from ai_privacy_breach_notification_lab import DISCLAIMER
from ai_privacy_breach_notification_lab.cli import main
from ai_privacy_breach_notification_lab.errors import LabError
from ai_privacy_breach_notification_lab.gates import GATES
from ai_privacy_breach_notification_lab.scenario import demo_order, load_scenario, run


def failed(scn):
    return {g for g, v in run(scn)["gates"].items() if not v["pass"]}


def test_payroll_all_gates_pass(payroll):
    r = run(payroll)
    assert failed(payroll) == set() and r["status"] == "READY_FOR_COUNSEL_REVIEW" and set(r["gates"]) == set(GATES)


def test_needs_counsel_without_owner(payroll):
    payroll["facts"]["event"]["acquisition"] = "unknown"
    payroll["facts"]["event"]["access"] = True
    del payroll["facts"]["record"]["owners"]["BO-BREACH"]
    assert "every_rule_analyzed" in failed(payroll)


def test_open_questions_status(payroll):
    payroll["facts"]["event"] = {"access": True, "acquisition": "unknown"}
    assert run(payroll)["status"] == "OPEN_QUESTIONS"


@pytest.mark.parametrize("basis", ["incident_date", "forensics_complete"])
def test_clock_basis(payroll, basis):
    payroll["facts"]["record"]["clock_basis"] = basis
    assert failed(payroll) == {"clock_from_discovery"}


def test_missing_discovery(payroll):
    del payroll["facts"]["timeline"]["discovered"]
    assert "clock_from_discovery" in failed(payroll)


def test_assumed_safe_harbor_with_readable_copies(payroll):
    payroll["facts"]["groups"][0]["assumed_safe_harbor"] = True
    assert failed(payroll) == {"encryption_not_assumed"}


def test_contract_notice_late(payroll):
    payroll["facts"]["contract_notices"][0]["sent_at"] = "2026-11-02T09:30:00"
    assert failed(payroll) == {"contract_clocks"}


def test_contract_notice_missing(payroll):
    payroll["facts"]["contract_notices"] = []
    assert failed(payroll) == {"contract_clocks"}


def test_le_delay_documented_passes(payroll):
    payroll["facts"]["law_enforcement_delay"] = {"requested": True, "written": True, "official": "agency liaison (fictional)",
                                                 "legal_basis": "written request citing statute (fictional)", "scope": "CA residents", "duration_days": 14}
    r = run(payroll)
    assert r["gates"]["law_enforcement_delay"]["pass"]
    ca = next(x for x in r["triage"]["rules"] if x["rule"] == "CA-BREACH")
    assert "documented" in ca["deadline"]["law_enforcement_delay"]


def test_le_delay_verbal_fails(payroll):
    payroll["facts"]["law_enforcement_delay"] = {"requested": True, "written": False}
    assert failed(payroll) == {"law_enforcement_delay"}


def test_decision_owner_missing(payroll):
    del payroll["facts"]["record"]["owners"]["AV-BREACH"]
    assert failed(payroll) == {"decision_owners"}


def test_notice_content_missing(payroll):
    payroll["facts"]["notice_draft"]["includes"].remove("contact")
    assert failed(payroll) == {"notice_content"}


def test_no_draft_when_needed(payroll):
    del payroll["facts"]["notice_draft"]
    assert "notice_content" in failed(payroll)


def test_minimizing_language(payroll):
    payroll["facts"]["notice_draft"]["text"] += " Out of an abundance of caution we are writing."
    assert failed(payroll) == {"plain_language"}


def test_facts_vs_hypotheses(payroll):
    del payroll["facts"]["record"]["hypotheses"]
    assert failed(payroll) == {"facts_vs_hypotheses"}


@pytest.mark.parametrize("name", demo_order())
def test_bundled_scenarios(name):
    assert run(load_scenario(name))["assessment"]["verdict"] == "PASS"


def test_demo(capsys):
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "not legal advice" in out and "Summary: 4/4" in out and "fictional" in out


def test_run_json(tmp_path, capsys):
    p = tmp_path / "r.json"
    assert main(["run", "support_account_ai_queries", "--json", "--out", str(p)]) == 0
    d = json.loads(p.read_text())
    assert d["status"] == "GAPS" and d["disclaimer"] == DISCLAIMER


def test_record(tmp_path, capsys):
    p = tmp_path / "rec.md"
    assert main(["record", "genai_case_file_exposure", "--out", str(p)]) == 0
    text = p.read_text()
    assert "Known facts" in text and "not separated" in text and "SECTOR-HEALTH" in text


def test_listing(capsys):
    for c in ("scenarios", "rules", "gates", "references", "checklist"):
        assert main([c]) == 0
    out = capsys.readouterr().out
    assert "FICTIONAL" in out and "hipaa-bnr" in out and "Maintain a current state breach matrix" in out


def test_wrong_expectation(tmp_path, payroll):
    payroll["expect"]["status"] = "GAPS"
    p = tmp_path / "s.json"
    p.write_text(json.dumps(payroll))
    assert main(["run", str(p)]) == 1


def test_non_fictional_rejected(tmp_path, payroll):
    payroll["fictional"] = False
    p = tmp_path / "s.json"
    p.write_text(json.dumps(payroll))
    with pytest.raises(LabError):
        load_scenario(str(p))
    assert main(["run", str(p)]) == 2


def test_scorer_options(capsys):
    assert main(["run", "payroll_vendor_ransomware", "--scorer", "tests.plugin_scorer:score"]) == 0
    assert main(["run", "payroll_vendor_ransomware", "--scorer", "bad"]) == 2
