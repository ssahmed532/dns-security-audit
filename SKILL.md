---
name: dns-security-audit
description: Exhaustive, non-intrusive DNS configuration and DNS security assessment of ONE domain — registration/registrar locks, delegation and glue consistency, nameserver hygiene and diversity, open recursion, AXFR, version disclosure, DNSSEC, CAA, SPF/DKIM/DMARC/MTA-STS/TLS-RPT/BIMI/DANE, subdomain discovery and takeover risk (dangling CNAME / NS / SPF include) — producing a severity-ranked, reproducibly rated report. Use when the user asks to scan, audit, check or assess the DNS / DNS security / email-authentication posture of a domain (e.g. a vendor's or third party's). Requires a WSL2 Ubuntu instance with bind9-dnsutils (dig, delv), whois, curl, jq, openssl and python3 installed.
argument-hint: <domain>
---

# DNS Security Audit

**Single parameter:** the DNS domain to assess → `$ARGUMENTS`

Skill directory (scripts and references): `~/.claude/skills/dns-security-audit/`

## Step 0 — Validate the parameter

- `$ARGUMENTS` must be exactly **one** domain name (e.g. `example.com`). If it is empty, contains
  more than one token, or is not a hostname, ask the user for a single domain and stop.
- A URL or trailing dot is fine — `collect.sh` normalizes it (`https://Example.com/x` → `example.com`).

## Step 1 — Preflight (hard requirement)

```bash
bash ~/.claude/skills/dns-security-audit/scripts/preflight.sh
```

It verifies: **WSL2** kernel, **Ubuntu** distro, required CLI tools (`dig`, `delv`, `whois`, `curl`,
`jq`, `openssl`, `python3`, `timeout`), outbound DNS (resolvers + UDP/TCP 53 to root servers), HTTPS, and
Certificate Transparency availability (crt.sh, certspotter fallback).

**If it exits non-zero, STOP.** Report each `[FAIL]` line and the install command it prints, and ask the
user to fix the environment (e.g. `! sudo apt update && sudo apt install -y bind9-dnsutils whois curl jq openssl python3`).
Do **not** work around a failed preflight: no installing packages yourself, no `sudo`, no downloading
Python libraries, no substituting DNS-over-HTTPS or hand-written DNS clients. `[WARN]` lines (e.g. no IPv6
egress, crt.sh down, outbound port 25 blocked) do not block — carry them into the report's "Limitations".

If the network blocks public resolvers, the user can set `DNSAUDIT_R1` / `DNSAUDIT_R2` (IP addresses) for
both preflight and collection, e.g. `DNSAUDIT_R1=9.9.9.9 DNSAUDIT_R2=208.67.222.222 bash …`.

## Step 2 — Collect evidence

```bash
OUT="./dns-audit/<domain>-$(date +%Y%m%d-%H%M)"
bash ~/.claude/skills/dns-security-audit/scripts/collect.sh "<domain>" "$OUT" [--compare <previous-run-dir>]
```

Use a 600000 ms Bash timeout (or run it in the background and wait for the notification). Use `--compare` when an
earlier run of the same domain exists under `./dns-audit/` (it must contain `summary.json`). It writes:

| File | Contents |
|---|---|
| `00-meta.txt` | Run time, tool versions, resolvers, IPv6 egress, compare target |
| `01-registration.txt` | RDAP + WHOIS (**contact fields redacted**), days to expiry, locks, registry lock, registrar-vs-DNS-operator |
| `02-delegation.txt` | Parent NS + glue from every parent server, child NS, glue/NS-set/count/IPv6//24 checks, `+trace` |
| `03-records.txt` | Core records via two resolvers, SOA timer / apex CNAME / HINFO-RP-LOC checks, TXT verification-token inventory |
| `04-authoritative.txt` | Per-NS-IP: AA, serial, TCP, EDNS/BADVERS, NSID, recursion, CHAOS, AXFR, ANY, NXDOMAIN, unrelated zone — with aggregated checks |
| `05-dnssec.txt` | DS/DNSKEY/CDS, delv, AD flag; for signed zones: algorithms, DS digest types, RRSIG days to expiry, NSEC vs NSEC3 parameters |
| `06-email.txt` | MX (CNAME, dangling, wildcard-only, FCrDNS, IPv6), SPF tree with lookup **and void-lookup** counts and **dangling include** classification, SPF coverage of the mailbox provider, DMARC (parsed, report authorization + deliverability), DKIM (+ key size), MTA-STS, TLS-RPT, BIMI (+ logo/VMC), DANE, SMTP STARTTLS |
| `07-subdomains.txt` | Wildcards (apex and below), CT names + issuers (crt.sh → certspotter fallback), **explicit vs wildcard-matched** names, internal-IP / staging / admin exposure, CNAME classification, **takeover HTTP fingerprints**, **delegated-subdomain (NS) dangling / lame check** |
| `08-ip-intel.txt` | Role map, PTR / FCrDNS / ASN per IP, shared-IP and NS-ASN diversity checks |
| `09-web-tls.txt` | TCP 80/443 reachability (stale-IP detection), certificate, redirect, HSTS, banners, HSTS preload, CAA (+ consistency with CT issuers) |
| `findings.json` | Every flagged condition and key pass, as `{id, status, severity, message, file}` — IDs match `references/checklist.md` |
| `summary.json` | Key values (NS, MX, SPF, DMARC, CAA, explicit names, CT names/issuers, expiry, finding IDs) used by `--compare` |
| `10-diff.txt` | Only with `--compare`: what changed since the previous run |
| `raw/` | Machine-readable intermediates (RDAP JSON — redacted, CT data, NS targets, IP/ASN lists, AXFR dumps, delegations) |

Evidence lines tagged `!! [ID|HIGH]`, `!! [ID|MEDIUM]`, `!  [ID|LOW]`, `info: [ID|INFO]` and `ok [ID]` are the
collector's pre-classification.

## Step 3 — Analyze

1. Read `findings.json` first (the pre-classified list), then read **every** evidence file in full —
   the collector does not catch everything (e.g. registrant org vs. assessed company, geography, odd TXT content).
2. **Trust the labels but confirm them.** For every High / Medium finding and anything surprising (delegation
   mismatch, inconsistent serials, open recursion, AXFR, dangling CNAME/NS/SPF include, takeover fingerprint,
   unreachable origin), run one targeted follow-up `dig` / `curl -sI` and cite that output.
3. Evaluate the remaining items in `references/checklist.md`. To change any collector severity, add a dropped or
   manual finding, or record a pass the collector could not see, write `$OUT/overrides.json` (format in
   `scripts/rate.py --help`); **every entry needs a reason**.
4. Decide the sector (`standard` or `sensitive`, checklist §0) and state the basis.
5. Compute the grade — do not hand-calculate it:
   ```bash
   python3 -I ~/.claude/skills/dns-security-audit/scripts/rate.py "$OUT" --sector standard|sensitive
   ```
   It applies overrides → sector escalation → compounding → grade, prints every adjustment, and writes `rating.json`.
6. Correlate: shared IPs/hostnames between NS, web and MX; shared-hosting relays in SPF; registrant organization vs.
   the company being assessed.

**Wildcard caveat.** When the zone has a wildcard, names returning exactly the wildcard answer are listed as
"wildcard matches" and are not evidence of real services. An explicit record that happens to share the wildcard's
IP cannot be told apart from a wildcard match without the zone file or DNSSEC NSEC proofs; names marked `[CT]`
(seen in certificate logs) are the likeliest real ones. Say so in Limitations when it matters.

Scope rules: single, ordinary queries only — DNS lookups, one TCP connect per port, one TLS handshake, one HTTP
GET per takeover-prone name. No port scanning, no subdomain brute-forcing beyond the bundled wordlist, no
load/fuzz testing, no attempt to claim or exploit anything found.

## Step 4 — Report

Write `$OUT/report.md` following `references/report-template.md`, and give the same content in the reply:

1. **Header** — domain, date, sector, overall rating from `rate.py` with a plain-words justification, hosting
   context; with `--compare`, a short "since the previous run" paragraph from `10-diff.txt`.
2. **Findings table** — `# | Severity | Finding | Evidence`, most severe first; note overrides / compounding.
3. **What's configured correctly** — the passed checks, briefly.
4. **Questions for the domain owner** — when the domain belongs to a third party (vendor), concrete asks
   tied to findings.
5. **At-a-glance summary** — 7–8 bullets of what is missing / absent / broken.
6. **Method & limitations** — tools, preflight warnings, anything untested or unavailable, the wildcard caveat,
   and the `rate.py` adjustment list.

Privacy: do **not** reproduce registrant personal data (person names, street addresses, phone numbers,
emails) in the report or reply. Refer to the registrant **organization** and to whether WHOIS is
privacy-redacted. The evidence files are already redacted.

## Step 5 — Offer to share (optional)

The report is often meant for someone else (a vendor-risk reviewer, the domain owner). After writing
`report.md`, offer in one line to publish it as a private shareable page; if the user names a recipient or
says it will be shared, publish it. Follow the publishing tool's own rules (load its design guidance first).

## Maintenance

`bash ~/.claude/skills/dns-security-audit/scripts/selftest.sh [--offline]` checks syntax, the public-suffix
logic, redaction, the findings format, provider/CA maps, `rate.py` and `diff.py`, and (online) the dangling-target
classifier. Run it after editing any script or reference list. `references/public_suffix_list.txt` is a static
copy of the Public Suffix List — refresh it occasionally from publicsuffix.org.
