# Design outline

## Purpose

Teach multi-jurisdiction and sectoral breach-notification triage for AI and privacy incidents (book Ch. 15, 29, 39; App. I) with a deterministic engine that runs only fictional rules.

## Pipeline

1. `rules.py` loads `data/matrix.json` and rejects any statutory rule not marked fictional.
2. `triage.py` evaluates each rule against the scenario facts: role scope, population, covered elements, event test, encryption exception, harm threshold, recipients and thresholds, then the deadline from the rule's own clock start. It builds a calendar and finds the escalation point (earliest fixed deadline).
3. `gates.py` applies ten readiness gates (analysis completeness, clock basis, encryption assumptions, documented no-notice decisions, contract clocks, law-enforcement delay, decision owners, notice content, plain language, facts vs hypotheses).
4. `scenario.py` sets the analysis status (GAPS, OPEN_QUESTIONS, READY_FOR_COUNSEL_REVIEW) and compares results with the scenario's `expect` block.
5. `record.py` writes the 29.13 single incident record.
6. `plugins.py` loads the private core when installed (set `BREACHLAB_NO_CORE=1` to disable).

## Public / private split

Public: engine, fictional matrix, four scenarios, reference cards, tests. Private core: larger answer-keyed incident pack, readiness scoring rubric, tuned notice lint and tabletop injects.

## Disclaimer

Educational material only. Not legal advice. Not affiliated with IAPP. Consult current primary authority and qualified counsel before use in a real organization.
