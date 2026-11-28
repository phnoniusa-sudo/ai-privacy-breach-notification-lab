# ai-privacy-breach-notification-lab

[![ci](https://github.com/phnoniusa-sudo/ai-privacy-breach-notification-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/phnoniusa-sudo/ai-privacy-breach-notification-lab/actions/workflows/ci.yml)

**One incident, many clocks.** A teaching lab for multi-jurisdiction breach-notification triage on fictional AI and privacy incidents. For each incident it runs every rule in a *fictional* notification matrix (does the event qualify, are the data elements covered, does an encryption exception survive exposed keys or readable copies, is there a harm threshold, which regulator and credit-bureau thresholds apply), computes each rule's own deadline from its own trigger, builds a notification calendar with the earliest escalation point, applies ten notification-readiness gates, lints the draft notice for the language the book warns against, and writes the 29.13 single incident record.

Companion code for **"AI Governance, Privacy, and U.S. Data Protection: A Practitioner's Guide to Responsible AI, Privacy Operations, and CIPP/US Readiness"** by G. Phnoni (Chapters 15, 29 and 39; Appendix I).

> **Not legal advice.** This is an independent educational lab, not affiliated with or endorsed by IAPP or any government agency. **The jurisdictions the engine runs (Avalon, Borealis, Cascadia, Dunmore) and their rules are fictional.** They exist to show *how* real notification rules differ (book 15.4), not what any real law requires. The book's own summaries of real regimes are included only as non-executable reference cards. Legal analysis must be done by qualified counsel using current law and the facts (book 29.7).

## Why fictional rules?

Breach laws change and differ in details that matter (book 15.1, 15.15). A tool that encoded real statutes would go stale and could be mistaken for legal advice. The engine therefore teaches the *decision structure* the book describes: definitions of breach and personal information, access-versus-acquisition, encryption exceptions and key compromise, harm thresholds, regulator and consumer-reporting-agency thresholds, timing, law-enforcement delay, contract clocks and sector overlays. `breachlab references` prints what the book itself says about real regimes (all-state laws, New York SHIELD, Washington, Massachusetts, HIPAA breach notification, the FTC Health Breach Notification Rule, the FTC Safeguards Rule, SEC Form 8-K Item 1.05, contracts), labeled with book sections and a reminder to verify current law.

| Book reference | What this repo implements |
|---|---|
| 15.2, 15.4 How breach laws work and differ | Access vs acquisition vs presumed acquisition; covered data elements; encryption exception defeated by key compromise or readable copies; harm thresholds; regulator and CRA thresholds; timing |
| 15.3, 15.13 Risk-of-harm and multi-state triage | Harm determinations per rule; a no-notice conclusion must be documented |
| 15.12 Contracts and sector layers | Contractual processor/customer clocks run separately from statutes; a fictional sector overlay with its own outer deadline |
| 15.14 Readiness checklist | `breachlab checklist` |
| 15.15 Common mistakes | Waiting for forensics, assuming encryption, forgetting contracts: each is a failing gate |
| 29.7, 29.8 Legal analysis and notices | Every rule gets a status and an owner; notice content and plain-language checks |
| 29.13 Single incident record | `breachlab record` writes it from the scenario and triage |
| 39.5-39.7 Notification analysis, timing, content | Rule-by-rule analysis, calendar, documented law-enforcement delay, notice lint (minimizing language, speculation, attribution, no-recurrence promises) |
| 39.9, 39.10, App. I Exercises | GenAI case-summary exposure and a compromised support account querying an internal AI assistant |

> Larger answer-keyed incident packs, the notification-readiness scoring rubric, tuned notice-language rules and tabletop injects with expected decisions live in a private companion repository, available on request. This public repo runs completely without them.

## Quickstart

```bash
git clone https://github.com/phnoniusa-sudo/ai-privacy-breach-notification-lab
cd ai-privacy-breach-notification-lab
python -m pip install -e ".[dev]"          # stdlib-only at runtime; pytest for tests
breachlab demo                              # four fictional incidents end to end
breachlab run support_account_ai_queries --json --out report.json
breachlab record genai_case_file_exposure --out record.md   # 29.13 incident record
breachlab rules | breachlab references | breachlab gates | breachlab checklist
python -m pytest
```

Requires Python 3.10+. No network, no third-party runtime dependencies, deterministic output. Scenario times are local wall-clock times without time zones (a simplification).

## Bundled scenarios (all fictional)

| Scenario | What it shows | Status |
|---|---|---|
| `payroll_vendor_ransomware` | Ransomware at a payroll processor affects residents of four fictional states. Five rules trigger with five different clocks; the 24-hour contractual clock from vendor awareness is the escalation point. Encryption doesn't help where readable copies were taken | READY_FOR_COUNSEL_REVIEW |
| `genai_case_file_exposure` | Appendix I: an AI assistant sends a case summary with health information to an external address. A state rule and a fictional sector overlay trigger; the draft notice says "no evidence of misuse" and the record mixes facts and hypotheses | GAPS |
| `stolen_encrypted_laptop` | Encrypted laptop stolen, key not compromised. Encryption exceptions apply in three fictional states (documented), but fictional Dunmore has none | READY_FOR_COUNSEL_REVIEW |
| `support_account_ai_queries` | 39.10: a compromised support account searches customer histories through an internal AI assistant. Acquisition is unknown (one rule needs counsel), the team plans clocks from "forensics complete", and a verbal law-enforcement delay isn't documented | GAPS |

## Demo output (first scenario)

```
breachlab 0.1.0 | private core: not installed (public defaults)
NOTE: Educational lab output, not legal advice. The jurisdictions and rules the engine runs are fictional and illustrate how notification rules vary; they are not real law. Legal analysis must be performed by qualified counsel using current law and the facts (book 29.7).

== payroll_vendor_ransomware: Ransomware at a payroll provider: four fictional states, a 24-hour contract clock
   entity: Ridgeway Manufacturing (fictional)   book: 15.13, 15.3, 15.12, 39.5

Rule-by-rule triage (fictional matrix):
  TRIGGERED      AV-BREACH      affected   340  unauthorized access or acquisition -> individuals; due 2026-12-02T06:00:00 (discovery)
  NOT_TRIGGERED  AV-CUSTODIAN   affected     0  entity role ['customer_of_processor', 'owner'] outside rule scope ['custodian']
  TRIGGERED      BO-BREACH      affected  1200  acquisition likely -> individuals, consumer reporting agencies; due no fixed date; internal target 2026-11-12T06:00:00 (discovery)
  TRIGGERED      CA-BREACH      affected    90  unauthorized access or acquisition -> individuals; due 2026-12-17T06:00:00 (discovery)
  TRIGGERED      DU-BREACH      affected    40  acquisition likely -> individuals, Dunmore consumer protection office (fictional); due 2027-01-01T06:00:00 (discovery)
  NOT_TRIGGERED  SECTOR-HEALTH  affected     0  entity role ['customer_of_processor', 'owner'] outside rule scope ['covered_entity', 'phr_vendor']
  TRIGGERED      C-PROC-24H     affected  1670  unauthorized access or acquisition -> customer (from processor); due 2026-11-02T08:00:00 (vendor_awareness)
  NOT_TRIGGERED  C-CUST-48H     affected     0  entity role ['customer_of_processor', 'owner'] outside rule scope ['service_provider_to_customers']

Escalation point (earliest fixed deadline): 2026-11-02T08:00:00

Gates:
  [PASS] every_rule_analyzed      29.7, 39.5         Every rule has a status, and every open question has a named owner
  [PASS] clock_from_discovery     15.2, 15.15, 39.5  Clocks run from each rule's trigger, not a generic incident date or forensics
  [PASS] encryption_not_assumed   15.2, 15.15        Encryption is not treated as a safe harbor when keys or readable copies were exposed
  [PASS] no_notice_documented     15.3, 15.14, 39.5  Every no-notice conclusion based on a harm standard is documented
  [PASS] contract_clocks          15.12, 29.7, 39.6  Contractual notice clocks are tracked and met separately from statutes
  [PASS] law_enforcement_delay    39.6               A law-enforcement delay has an official, legal basis, scope and duration in writing
  [PASS] decision_owners          39.5               Each triggered notice has a person authorized to approve it
  [PASS] notice_content           39.7, 29.8         The draft individual notice covers the content the triggered rules list
  [PASS] plain_language           39.7, 29.8         No minimizing language, speculation, attribution or no-recurrence promises
  [PASS] facts_vs_hypotheses      15.3, 29.13        The record separates known facts from hypotheses and is dated

Analysis status: READY_FOR_COUNSEL_REVIEW
Expectations: 20/20 met
Assessment: PASS  (default (public): PASS when rule statuses, gates, status and calendar match expectations)
```

The demo exits non-zero if any scenario's observed rule statuses, gates, status or escalation point differ from its expectations.

## Limits

- Fictional rules only; nothing here states what a real law requires. Reference cards repeat the book's summaries and may be out of date.
- No time zones, holidays or tolling beyond a documented law-enforcement delay; business days skip weekends only.
- The gates check structure and documentation, not the quality of a legal judgment.
- Not a substitute for counsel, insurers, forensic firms or regulators' own guidance.

## License

MIT. See [LICENSE](LICENSE).
