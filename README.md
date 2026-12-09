# dns-security-audit

A [Claude Code](https://claude.com/claude-code) skill that runs a thorough, **non-intrusive** DNS configuration and
DNS security assessment of a single domain. It writes a severity-ranked report with an A–F grade, and running it
twice on the same evidence gives the same grade.

It is built for vendor and third-party risk reviews ("how good is this supplier's DNS and email-authentication
setup?"). It works just as well on your own domains.

## What it checks

| Area | Checks |
|---|---|
| **Registration** | RDAP/WHOIS, days to expiry, registrar locks (transfer / update / delete), registry lock, whether the registrar and the DNS operator are the same company |
| **Delegation** | Parent vs. child NS sets, glue consistency across every parent server, NS count, IPv6, /24 and ASN diversity, lame delegation |
| **Authoritative servers** | Authoritative-answer (AA) flag, serial consistency, TCP, EDNS, NSID, open recursion, CHAOS version disclosure, zone transfer (AXFR), ANY handling, answers for zones they shouldn't serve |
| **Zone content** | SOA timers, apex CNAME, HINFO/RP/LOC leakage, TXT verification-token inventory, wildcards |
| **DNSSEC** | DS/DNSKEY/CDS, `delv` validation, algorithms, DS digest types, RRSIG expiry, NSEC vs. NSEC3 parameters |
| **Email** | MX hygiene (CNAME targets, dangling names, forward-confirmed reverse DNS (FCrDNS), IPv6), the full SPF include tree with lookup and void-lookup counts, dangling SPF includes, DMARC policy and reporting, DKIM (selector discovery and key size), MTA-STS, TLS-RPT, BIMI (with logo and VMC), DANE, SMTP STARTTLS |
| **Subdomains & takeover** | Certificate Transparency names (crt.sh, with certspotter as fallback), a small bundled wordlist, real records vs. wildcard matches, dangling CNAMEs, takeover HTTP fingerprints, dangling or lame delegated subdomains, exposed internal IPs, staging hosts and admin pages |
| **Infrastructure** | IP role map, PTR/FCrDNS, ASN per IP, IPs shared between roles, NS network diversity |
| **Web / TLS** | Reachability on ports 80/443 (catches stale IPs), certificate, redirects, HSTS and HSTS preload, server banners, CAA and whether it matches the CAs actually seen in CT logs |

Every check has an ID, a severity and a rationale in [`references/checklist.md`](references/checklist.md).

### Scope: non-intrusive only

Every test is a single, ordinary request: DNS lookups, RDAP/WHOIS, CT-log queries, one TCP connect per port, one
TLS handshake, and one HTTP GET per name that a subdomain-takeover could target. There is no port scanning, no
brute-forcing beyond the bundled wordlist, no load or fuzz testing, and no attempt to claim or exploit anything it
finds. Contact details from WHOIS are redacted from all evidence files.

## Requirements

- **WSL2** with **Ubuntu** (22.04 or later recommended). The preflight check enforces this.
- These packages:
  ```bash
  sudo apt update && sudo apt install -y bind9-dnsutils whois curl jq openssl python3
  ```
  Optional, for the self-test: `shellcheck`.
- Outbound DNS (UDP/TCP 53) and HTTPS.

## Installation

Clone the repo into your Claude Code skills directory:

```bash
git clone https://github.com/ssahmed532/dns-security-audit.git ~/.claude/skills/dns-security-audit
```

Claude Code loads the skill automatically the next time it starts.

## Usage

### From Claude Code

Ask in plain language:

```
Audit the DNS security of example.com
```

or invoke the skill directly:

```
/dns-security-audit example.com
```

Claude runs the preflight check, collects evidence, double-checks every High/Medium finding with a targeted
follow-up query, computes the grade, and writes `report.md`. The report contains:

1. A header with the overall grade, its justification and the hosting context
2. A findings table ranked by severity, with evidence for each finding
3. What's configured correctly
4. Questions for the domain owner (for third-party domains)
5. An at-a-glance summary
6. Method and limitations

### Running the scripts by hand

The scripts also work without Claude:

```bash
SKILL=~/.claude/skills/dns-security-audit

# 1. Check the environment (exit code 0 = ready)
bash $SKILL/scripts/preflight.sh

# 2. Collect evidence (takes a few minutes)
OUT="./dns-audit/example.com-$(date +%Y%m%d-%H%M)"
bash $SKILL/scripts/collect.sh example.com "$OUT"

# 3. Compute the grade
python3 -I $SKILL/scripts/rate.py "$OUT" --sector standard     # or --sector sensitive
```

**Re-runs and change tracking.** To compare against an earlier run, pass that run's directory:

```bash
bash $SKILL/scripts/collect.sh example.com "$OUT" --compare ./dns-audit/example.com-20261101-0900
```

This writes `10-diff.txt`, which lists changes to nameservers, MX, SPF, DMARC, CAA, web IPs, explicit names,
CT names and CA issuers.

**Custom resolvers.** If your network blocks public resolvers (the defaults are `1.1.1.1` and `8.8.8.8`), set
your own for both preflight and collection:

```bash
DNSAUDIT_R1=9.9.9.9 DNSAUDIT_R2=208.67.222.222 bash $SKILL/scripts/collect.sh example.com "$OUT"
```

### Output

Each run directory contains:

| File | Contents |
|---|---|
| `00-meta.txt` … `09-web-tls.txt` | Evidence for each area: metadata, registration, delegation, records, authoritative servers, DNSSEC, email, subdomains, IP intelligence, web/TLS |
| `findings.json` | Every condition the collector flagged, plus key passes: `{id, status, severity, message, file}` |
| `summary.json` | Key values used by `--compare` |
| `rating.json` | Grade and the list of adjustments (written by `rate.py`) |
| `10-diff.txt` | Changes since the previous run (only with `--compare`) |
| `report.md` | The final report (when run through Claude) |
| `raw/` | Intermediate files: redacted RDAP, CT data, IP/ASN lists, AXFR dumps |

## Rating

`rate.py` applies these steps in order: collector findings → analyst overrides (each needs a reason) → sector
escalation → compounding rules → grade.

| Grade | Meaning |
|---|---|
| **A** | No High or Medium findings, and all of these: DNSSEC validates, DMARC `p=reject` at 100%, CAA consistent with the CAs in use, MTA-STS in `enforce` mode |
| **B** | No High; at most 3 Medium (or no High/Medium but an A requirement missing) |
| **C** | 1 High, or more than 3 Medium |
| **D** | 2–3 High |
| **F** | 4 or more High, or any automatic-F finding: open resolver, open AXFR, claimable dangling CNAME, dangling NS delegation, broken DNSSEC, all nameservers lame, dangling SPF include |

`--sector sensitive` (finance, healthcare, government, identity providers and the like) raises trust-critical
controls such as DNSSEC, CAA, MTA-STS, DMARC strictness and registrar locks by one severity level. To change a
severity, drop a false positive or add a manual finding, write `overrides.json` in the run directory; see
`python3 scripts/rate.py --help` for the format.

## Repository layout

```
SKILL.md                     Skill definition: the workflow Claude follows
scripts/
  preflight.sh               Checks the environment and tools
  collect.sh                 Evidence collector (sections 00–09)
  lib.sh                     Shared helpers (PSL lookup, target classification, provider maps, redaction)
  rate.py                    Computes the grade
  diff.py                    Compares two runs
  psl.py                     Public Suffix List lookup
  selftest.sh                Self-test (use --offline to skip network tests)
references/
  checklist.md               Every check ID, its severity, and the compounding and rating rules
  report-template.md         Report structure
  takeover-fingerprints.txt  CNAME targets that can be taken over
  takeover-http-fingerprints.txt  HTTP bodies that indicate an unclaimed resource
  dkim-selectors.txt         Common DKIM selectors to probe
  subdomains.txt             Bundled subdomain wordlist
  public_suffix_list.txt     Static copy of the Public Suffix List
```

## Maintenance

Run the self-test after editing any script or reference list:

```bash
bash scripts/selftest.sh            # full test (makes a few DNS queries)
bash scripts/selftest.sh --offline  # no network
```

`references/public_suffix_list.txt` is a static copy. Refresh it from
[publicsuffix.org](https://publicsuffix.org/list/public_suffix_list.dat) from time to time.

## Responsible use

Only ordinary, public queries are made, but some organisations still watch for and object to automated
assessments. Assess domains you own, or ones where you have a legitimate reason to (for example, a vendor-risk
review). Don't publish third-party findings without considering disclosure first.

## License

[MIT](LICENSE)
