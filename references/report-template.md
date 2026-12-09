# DNS Security Audit — {{domain}}

**Date:** {{YYYY-MM-DD}} (data collected {{start}}–{{finish}} UTC)  ·  **Sector:** {{standard | sensitive — basis}}
**Overall rating: {{grade}}.** {{one-sentence justification taken from rate.py, in plain words}}

**Hosting context:** {{DNS provider (ASN) · mailbox provider + sending services · web host · app platforms ·
registrant organisation / privacy service. No personal data.}}

{{If this run used --compare: one short paragraph "Since the previous run on {{date}}: …" summarising 10-diff.txt.}}

---

## Findings

Ranked most severe first. The severities come from `rate.py`. Note every analyst override and compounding step in the
Finding cell, and give its reason.

| # | Severity | Finding | Evidence |
|---|---|---|---|
| 1 | **High** | **{{bold one-line claim.}}** {{1–3 sentences: impact, the concrete condition, what to do}} | `{{file}}`: {{quoted line}}; follow-up `dig …` → {{result}} |
| … | Medium / Low / Info | … | … |

---

## What's configured correctly

- **{{Area}}:** {{the checks that passed}}. Take these from the `ok [ID]` lines and the `pass` records in `findings.json`.

---

## Questions for the domain owner

Include this section when the domain belongs to a third party. Ask one concrete question per High/Medium finding, and give its finding number.

1. **{{topic}} (finding {{n}}):** {{question}}

---

## At-a-glance summary

- 7–8 bullets saying what is missing, absent or broken, most severe first.

---

## Method & limitations

- **Tools:** dig/delv {{ver}}, whois/RDAP, curl, OpenSSL {{ver}}, {{crt.sh | certspotter}} for certificate logs, Team Cymru. Resolvers {{R1}} / {{R2}}. Every test was a single, ordinary query: no scanning and no exploitation.
- **Preflight warnings:** {{IPv6 egress, CT availability, port 25}}.
- **Not assessable from this host:** {{MAIL-STARTTLS-UNTESTED, SUB-CT-UNAVAILABLE, IPv6 targets}}.
- **Wildcard caveat:** names that match the wildcard answer were not treated as real services. An explicit record that shares the wildcard's IP cannot be told apart from a wildcard match without the zone file or DNSSEC NSEC proofs.
- **Severity adjustments:** {{copy the "Adjustments (in order)" list from rate.py: overrides with reasons, sector escalation, compounding}}.
- **Evidence:** `{{run dir}}` (`00`–`09`, `findings.json`, `rating.json`, `summary.json`{{, `10-diff.txt`}}, `raw/`). Contact data is redacted in the evidence files.
