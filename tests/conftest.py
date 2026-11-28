import copy

import pytest

from ai_privacy_breach_notification_lab.rules import load_matrix
from ai_privacy_breach_notification_lab.scenario import load_scenario


@pytest.fixture(autouse=True)
def _public_only(monkeypatch):
    monkeypatch.setenv("BREACHLAB_NO_CORE", "1")


@pytest.fixture
def payroll():
    return copy.deepcopy(load_scenario("payroll_vendor_ransomware"))


@pytest.fixture
def matrix():
    return copy.deepcopy(load_matrix())


def status(report, rule):
    return next(r for r in report["triage"]["rules"] if r["rule"] == rule)
