#!/usr/bin/env python3
"""Compare two dns-security-audit runs (summary.json in each run directory).

Usage: python3 -I diff.py <previous-run-dir> <current-run-dir>
"""
import json
import os
import sys

SCALARS = [("expiry", "Registration expiry"), ("dmarc", "DMARC record"), ("spf", "SPF record (apex)"),
           ("wildcard", "Wildcard answer"), ("caa", "CAA records")]
SETS = [("ns", "Nameservers"), ("mx", "MX hosts"), ("web_ips", "Web IPs (apex + www)"),
        ("explicit_names", "Explicit (non-wildcard) names"), ("ct_names", "Certificate-log names"),
        ("ct_issuers_recent", "CT issuer CA families (last 365 days)")]


FAMILIES = [("let's encrypt", "Let's Encrypt"), ("letsencrypt", "Let's Encrypt"), ("digicert", "DigiCert"),
            ("geotrust", "DigiCert"), ("rapidssl", "DigiCert"), ("thawte", "DigiCert"), ("go daddy", "GoDaddy"),
            ("godaddy", "GoDaddy"), ("starfield", "GoDaddy"), ("sectigo", "Sectigo"), ("comodo", "Sectigo"),
            ("zerossl", "Sectigo"), ("google trust", "Google Trust Services"), ("amazon", "Amazon"),
            ("microsoft", "Microsoft"), ("globalsign", "GlobalSign"), ("entrust", "Entrust")]


def ca_family(issuer):
    low = issuer.lower()
    for needle, fam in FAMILIES:
        if needle in low:
            return fam
    return issuer


def load(d):
    with open(os.path.join(d, "summary.json"), encoding="utf-8") as fh:
        return json.load(fh)


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    old, new = load(argv[1]), load(argv[2])
    print(f"===== Changes since previous run =====")
    print(f"Previous: {old.get('run')}  ({argv[1]})")
    print(f"Current : {new.get('run')}  ({argv[2]})")
    if old.get("domain") != new.get("domain"):
        print(f"!! different domains: {old.get('domain')} vs {new.get('domain')}")
    ct_old, ct_new = old.get("ct_source", "?"), new.get("ct_source", "?")
    ct_differs = ct_old != ct_new
    if ct_differs:
        print(f"\n!! Certificate-log source differs ({ct_old} → {ct_new}): differences in CT names, CT issuers and"
              f" explicit names may reflect the source, not real changes. Re-run when both use the same source.")
    for run in (old, new):  # compare issuers by CA family, not by exact issuer string
        run["ct_issuers_recent"] = sorted({ca_family(i) for i in run.get("ct_issuers_recent", [])})
    changed = 0
    for key, label in SCALARS:
        a, b = old.get(key, ""), new.get(key, "")
        if a != b:
            changed += 1
            print(f"\n-- {label} changed\n   was: {a or '(none)'}\n   now: {b or '(none)'}")
    for key, label in SETS:
        a, b = set(old.get(key, [])), set(new.get(key, []))
        if a != b:
            changed += 1
            src_note = " (CT source differs — see warning above)" if ct_differs and key in ("ct_names", "ct_issuers_recent", "explicit_names") else ""
            print(f"\n-- {label}{src_note}")
            for x in sorted(b - a):
                print(f"   + {x}")
            for x in sorted(a - b):
                print(f"   - {x}")
    fo = {(f["id"], f["message"]): f["severity"] for f in old.get("findings", [])}
    fn = {(f["id"], f["message"]): f["severity"] for f in new.get("findings", [])}
    ido = {i for i, _ in fo}; idn = {i for i, _ in fn}
    new_ids, gone_ids = idn - ido, ido - idn
    if new_ids or gone_ids:
        changed += 1
        print("\n-- Findings")
        for (i, m), s in sorted(fn.items()):
            if i in new_ids:
                print(f"   NEW      [{s.upper()}] {i}: {m}")
        for (i, m), s in sorted(fo.items()):
            if i in gone_ids:
                print(f"   RESOLVED [{s.upper()}] {i}: {m}")
    sev_changes = []
    for i in ido & idn:
        so = {s for (k, _), s in fo.items() if k == i}; sn = {s for (k, _), s in fn.items() if k == i}
        if so != sn:
            sev_changes.append(f"   {i}: {'/'.join(sorted(so))} → {'/'.join(sorted(sn))}")
    if sev_changes:
        changed += 1
        print("\n-- Severity changes\n" + "\n".join(sev_changes))
    if not changed:
        print("\nNo changes.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
