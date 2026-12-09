# DNS Security Audit — Checklist & Severity Guide

Severity scale: **High** (exploitable or materially weakens trust in the domain), **Medium** (fragility,
missing defence-in-depth, likely future incident), **Low** (hygiene / information disclosure),
**Info** (context, no action required).

Every row has a **check ID**. `collect.sh` emits the same IDs (as `[ID|SEVERITY]` lines in the evidence files and
in `findings.json`), and `scripts/rate.py` computes the grade from them. Collector severities are the defaults
below; the analyst may change any of them **only with a stated reason** (recorded in `overrides.json`).

**Wildcard rule (A11).** A name that resolves only through a wildcard record is **never** evidence of a real
service. Admin-surface, exposure and takeover findings apply to **explicit** records only (see `07-subdomains.txt`,
"Explicit records" vs "Wildcard matches").

## 0. Sector escalation (A10)
Run `rate.py --sector sensitive` when the domain owner **processes payments or financial-account data, issues or
verifies identities/credentials, sells security products, or handles regulated personal data at scale**
(e.g. lending, mortgage/appraisal management, insurance, healthcare, payroll, KYC). Otherwise `standard`.
`sensitive` raises these anti-impersonation / trust checks one level (availability findings are not escalated):
`DNSSEC-UNSIGNED`, `ZONE-CAA-MISSING`, `MAIL-MTASTS-MISSING`, `MAIL-DMARC-PCT`, `MAIL-DMARC-SP`,
`REG-SAME-OPERATOR`, `REG-LOCK-UPDATE`, `REG-LOCK-DELETE`, `MAIL-TLSRPT-MISSING`, `WEB-HSTS`.
State the sector decision and its basis in the report.

## 1. Registration (01-registration.txt)
| ID | Check | Pass | Fail → severity |
|---|---|---|---|
| REG-LOCK-TRANSFER | Transfer lock | `clientTransferProhibited` (or server*) | Missing → **High** |
| REG-LOCK-UPDATE / -DELETE | Update / delete locks | present | Missing → Medium |
| REG-EXPIRY | Expiry (A2) | > 90 days | **≤ 30 days → High**; 30–35 days → Medium, flagged *borderline* (analyst may raise to High with a reason, e.g. no auto-renew evidence); ≤ 90 days → Medium |
| REG-NS-MISMATCH | Registry NS == zone NS | match | Mismatch → Medium |
| REG-PRIVACY | WHOIS privacy | Redacted / privacy service | Personal data published → Low (evidence files are redacted regardless) |
| REG-SAME-OPERATOR | Registrar and DNS host same company, no registry lock (A9) | different companies, or registry lock | Info (Low with `--sector sensitive`) |
| REG-RECENT-CHANGE | Registration changed ≤ 30 days ago | — | Info |
| — | Registrant org ≠ assessed company | — | Info (ask the owner who controls the domain) |

## 2. Delegation & nameservers (02, 04, 08)
| ID | Check | Pass | Fail → severity |
|---|---|---|---|
| DEL-PARENT-INCONSISTENT | Parent NS set consistent across all parent servers | 1 distinct set | >1 → Medium |
| DEL-PARENT-CHILD | Parent NS set == child NS set | identical | Mismatch → Medium |
| DEL-GLUE-MISMATCH | Glue == NS hostname's real A/AAAA | identical | Mismatch → Medium |
| NS-COUNT | NS count | ≥ 2 | 1 → **High** |
| NS-DIVERSITY-24 | NS IPv4s in ≥ 2 /24s | yes | One /24 → Medium |
| NS-DIVERSITY-ASN | NS IPs in ≥ 2 ASNs | yes | One ASN → Medium |
| NS-SAME-IDENTITY | NSID differs per NS | differs | Identical on all → Medium |
| NS-IPV6 | ≥ 1 NS with AAAA | yes | None → Low |
| NS-AA / NS-LAME / **NS-ALL-LAME** | `aa` + NOERROR on every NS | yes | Some lame → Medium; **all lame → High (automatic F)** |
| NS-SERIAL | Same SOA serial everywhere | yes | Different → Medium |
| NS-TCP | Answers over TCP | yes | Fails → Medium |
| NS-EDNS | EDNS0 + BADVERS for version 1 | yes | Non-compliant → Low |
| **NS-OPEN-RESOLVER** | Recursion refused | REFUSED / no `ra` | Recursive answer → **High (automatic F)** |
| **NS-AXFR-OPEN** | AXFR refused on every NS | refused | Succeeds anywhere → **High (automatic F)** |
| NS-VERSION | `version.bind` refused / generic | — | Version disclosed → Low (Medium if the version has known CVEs) |
| NS-HOSTNAME | `id.server`/`hostname.bind` refused | — | Revealed → Low |
| NS-ANY | Minimal ANY (RFC 8482) | — | Full ANY → Low |
| NS-NXDOMAIN | NXDOMAIN + SOA for nonexistent names | — | Anything else → Medium (*not* raised when a wildcard exists) |
| NS-UNRELATED-ZONE | REFUSED for example.com | — | Authoritative answer → Low (provider hygiene) |

## 3. Zone content (03, 07, 09)
| ID | Check | Pass | Fail → severity |
|---|---|---|---|
| ZONE-SOA | SOA refresh / retry / expire / minimum | 1200–43200 / < refresh / 1209600–2419200 / 300–10800 | Out of range → Low |
| ZONE-SOA-MNAME | MNAME is a listed NS | — | Info |
| ZONE-APEX-CNAME | No CNAME at apex | — | Present → Medium |
| ZONE-WILDCARD | No wildcard, or intentional | — | Wildcard → Medium (masks typos, helps phishing) |
| ZONE-WILDCARD-SUB | No wildcards below the apex | — | Present → Medium |
| ZONE-CAA-MISSING | CAA present | — | Absent → Medium |
| ZONE-CAA-MISMATCH | CAA authorizes every CA seen in CT in the last 365 days (D5) | consistent | Unauthorized recent issuer → Medium |
| ZONE-CAA-IODEF | `iodef` set | — | Info |
| ZONE-LEAK | No HINFO/RP/LOC at apex | — | Present → Low |
| ZONE-TXT-TOKENS | Few, current verification tokens (D8) | — | Duplicates / > 10 TXT → Info |

## 4. DNSSEC (05)
| ID | Check | Pass | Fail → severity |
|---|---|---|---|
| DNSSEC-UNSIGNED | Signed + DS at parent | DS + DNSKEY | Unsigned → Medium (High with `--sector sensitive`; raised one level when DMARC is not enforcing, §9) |
| **DNSSEC-BROKEN** | Chain validates (`delv` "fully validated") | yes | DS without DNSKEY / validation failure → **High (automatic F)** |
| DNSSEC-NO-DS | DNSKEY anchored by DS | — | Signed but no DS → Medium |
| DNSSEC-ALG | Algorithm 8, 13, 14, 15 or 16 | — | 1/3/5/6/7/12 → Medium |
| DNSSEC-DS-SHA1 | DS digest 2 or 4 | — | Only type 1 → Low |
| DNSSEC-RRSIG-EXPIRY | SOA RRSIG not about to lapse | — | Expired, or < 3 days left **and** < 20% of its validity window left → **High** (online signers such as Cloudflare use ~2-day windows; that alone is not a finding) |
| DNSSEC-NSEC-WALKABLE / DNSSEC-NSEC3-PARAMS | NSEC3 with 0 iterations and empty salt (RFC 9276), or compact denial (RFC 9824) | — | Plain, walkable NSEC → Low; iterations > 0 / salt → Low |
| DNSSEC-CDS | CDS/CDNSKEY | — | Info |

## 5. Email (06)
| ID | Check | Pass | Fail → severity |
|---|---|---|---|
| MAIL-MX-CNAME | MX target is not a CNAME | — | CNAME → Medium |
| MAIL-MX-DANGLING | MX targets resolve (D4) | — | Claimable (unregistered / unclaimed platform) → **High**; otherwise Medium |
| MAIL-MX-WILDCARD | MX in the zone is an explicit record (D4) | — | Resolves only via wildcard → Medium |
| MAIL-MX-FCRDNS | MX IPs have FCrDNS | — | Missing → Low |
| MAIL-MX-NO-IPV6 | MX has AAAA (D9) | — | Info |
| MAIL-PARKED | Non-mail domain: null MX + `-all` + DMARC reject | — | Not locked down → Medium |
| MAIL-SPF-MISSING / MAIL-SPF-MULTIPLE | Exactly one `v=spf1` | — | None / multiple → **High** |
| MAIL-SPF-ALL | `-all` (or `~all` while DMARC enforces) | — | `+all`/`?all` → **High**; no `all` and no redirect → Medium |
| MAIL-SPF-SOFTFAIL | `~all` | — | Info (part of the DMARC finding when DMARC does not enforce) |
| MAIL-SPF-LOOKUPS | ≤ 10 DNS mechanisms | — | > 10 → Medium |
| MAIL-SPF-VOID | ≤ 2 void lookups (D2) | — | > 2 → Medium |
| **MAIL-SPF-DANGLING-INCLUDE** | Every include/redirect domain is registered (D2) | — | Unregistered → **High (automatic F)** |
| MAIL-SPF-INCLUDE-BROKEN | Include targets publish SPF | — | Missing / NXDOMAIN (registered domain) → Medium |
| MAIL-SPF-PTR | No `ptr` | — | Low |
| MAIL-SPF-COVERAGE | SPF covers the mailbox provider found in MX (A6) | covered | Info; **Medium once DMARC enforces** (legitimate mail would be rejected) |
| MAIL-DMARC-MISSING / -MULTIPLE | One DMARC record | — | **High** |
| MAIL-DMARC-NONE | `p=quarantine` or `reject` | — | `p=none` → **High** |
| MAIL-DMARC-SP | `sp` not weaker than `p` (A5) | — | No `sp` while `p=none` → Info (part of MAIL-DMARC-NONE); `sp=none` with stronger `p` → Medium |
| MAIL-DMARC-PCT | `pct=100` | — | < 100 → Medium |
| MAIL-DMARC-RUA | `rua` set | — | Missing → Low |
| MAIL-DMARC-RUA-AUTH | External report domains publish `<domain>._report._dmarc.<dest>` (A7) | authorized | Not authorized → Low (reports silently lost) |
| MAIL-DMARC-RUA-MX | Report domains can receive mail (D7) | MX/A present | Low |
| MAIL-DKIM / MAIL-DKIM-WEAK | RSA ≥ 2048 or Ed25519 | — | 1024 → Medium; < 1024 → **High** |
| MAIL-DKIM-NONE | ≥ 1 selector found | — | Info (selectors are not enumerable) |
| MAIL-MTASTS-MISSING / -BROKEN / -MODE | `_mta-sts` + policy `mode: enforce` | — | Absent → Medium; TXT without retrievable policy → Medium; `testing`/`none` → Low |
| MAIL-TLSRPT-MISSING | `_smtp._tls` with `rua` | — | Low |
| MAIL-DANE | TLSA on MX (requires DNSSEC) | — | Absent → Info; TLSA on an unsigned zone → Medium; broken TLSA → **High** |
| MAIL-STARTTLS | STARTTLS offered | — | Not advertised → **High** |
| MAIL-STARTTLS-CERT / -PROTO | Valid cert for MX name; TLS ≥ 1.2 | — | Invalid cert → Low (Medium with MTA-STS enforce); old TLS → Medium |
| MAIL-STARTTLS-UNTESTED | — | — | Info — a **limitation** of the test host, not a finding about the domain |
| MAIL-BIMI / MAIL-BIMI-PRESENT | Logo + VMC retrievable and valid (D10) | — | Broken → Low; presence → Info |

## 6. Subdomains & takeover (07)
| ID | Check | Pass | Fail → severity |
|---|---|---|---|
| **SUB-DANGLING-CNAME** | CNAME target is claimable (A1): registrable domain **unregistered**, or **unclaimed name on a shared platform** (PSL private suffix / takeover-prone service) | — | **High (automatic F)** |
| SUB-STALE-CNAME | CNAME target NXDOMAIN inside a **live provider-controlled zone** (not claimable via DNS) (A1) | — | Low |
| SUB-CNAME-UNRESOLVABLE | Target SERVFAIL / timeout (A1) | — | Medium (verify the target domain's delegation) |
| SUB-TAKEOVER-FINGERPRINT | Takeover-prone CNAME returns an "unclaimed resource" page (D3) | — | **High** (candidate — verify manually; treat as F only once confirmed via override) |
| **SUB-DANGLING-NS** | Delegated subdomain: NS in an unregistered/unclaimed domain, or every NS lame on a self-service DNS provider (D1) | — | **High (automatic F)** |
| SUB-LAME-DELEGATION | Delegated subdomain NS answer authoritatively | — | All lame (other providers) → Medium; some lame → Low |
| SUB-CT-EXPOSURE | Staging / observability / internal-service names public in CT + DNS (A8) | — | Low |
| SUB-ADMIN-SURFACE | Admin / remote-access names (explicit records only, A11) | — | Low |
| SUB-INTERNAL-IP | No RFC 1918 / loopback / CGNAT / ULA in public DNS | — | Low |
| SUB-CT-UNAVAILABLE | CT sources reachable | — | Info (limitation) |
| — | CT history: unexpected CA / surprising names | — | Medium (see ZONE-CAA-MISMATCH) |

## 7. Infrastructure & concentration (08)
| ID | Check | Pass | Fail → severity |
|---|---|---|---|
| INFRA-SPOF | NS, web, MX on different hosts | — | Shared IPs → Medium |
| WEB-NO-IPV6 | Web has AAAA (D9) | — | Info |
| — | Geography / provider vs stated hosting & data residency | — | Info (raise with owner) |

## 8. Web / TLS (09)
| ID | Check | Pass | Fail → severity |
|---|---|---|---|
| WEB-UNREACHABLE | Web origin answers on 80 or 443 (A3) | — | Unreachable (possible stale IP) → Medium; **High** when combined with a wildcard and no CAA (§9), or when the owner confirms the server is decommissioned (override) |
| WEB-CERT | Valid chain, matches host, > 14 days left; HTTPS offered | — | Medium |
| WEB-REDIRECT | HTTP → HTTPS redirect | — | Low |
| WEB-HSTS | `max-age` ≥ 15552000 | — | Absent / short → Low |
| WEB-BANNER | No version-revealing `Server`/`X-Powered-By` | — | Low |

## 9. Compounding rules (A4)
Applied by `rate.py` after overrides and sector escalation, only to findings the analyst has not overridden:
1. `DNSSEC-UNSIGNED` + (`MAIL-DMARC-NONE` or `MAIL-DMARC-MISSING`) → `DNSSEC-UNSIGNED` +1 level.
2. `WEB-UNREACHABLE` + `ZONE-WILDCARD` + `ZONE-CAA-MISSING` → `WEB-UNREACHABLE` = **High** (an attacker who
   receives the released IP can obtain valid certificates for every name in the zone).
3. `ZONE-WILDCARD` + `ZONE-CAA-MISSING` without an unreachable origin → noted in the report, no severity change.
No other combination changes severities; "more than 3 Medium → C" in the grade covers accumulated fragility.

## Overall rating (A12)
**Order of operations:** (1) collector findings → (2) analyst overrides, each with a reason; overridden findings
are *locked* → (3) sector escalation → (4) compounding rules (§9) → (5) grade. `rate.py` prints every adjustment.
- **A** — no High/Medium; DNSSEC validated, DMARC `p=reject` at 100%, CAA consistent and MTA-STS enforce.
- **B** — no High; ≤ 3 Medium (or no High/Medium but an A requirement missing).
- **C** — 1 High, or > 3 Medium.
- **D** — 2–3 High.
- **F** — ≥ 4 High, or any **automatic-F** check: `NS-OPEN-RESOLVER`, `NS-AXFR-OPEN`, `SUB-DANGLING-CNAME`
  (claimable), `SUB-DANGLING-NS`, `DNSSEC-BROKEN`, `NS-ALL-LAME`, `MAIL-SPF-DANGLING-INCLUDE`.
