#!/usr/bin/env python3
"""Compute the A–F rating for a dns-security-audit run from findings.json (checklist "Overall rating").

Usage:
  python3 -I rate.py <run-dir> [--sector standard|sensitive] [--overrides FILE] [--json]

Order of operations (checklist A12):
  1. load collector findings (status "fail")
  2. apply analyst overrides (overrides.json in the run dir, or --overrides FILE); overridden findings are LOCKED
  3. sector escalation (--sector sensitive): listed trust-critical checks go up one level (unlocked findings only)
  4. compounding rules (unlocked findings only)
  5. grade

overrides.json — a list of objects, each with a mandatory "reason":
  {"match": {"id": "REG-EXPIRY"}, "severity": "high", "reason": "..."}             change severity
  {"match": {"id": "SUB-STALE-CNAME", "contains": "webmail"}, "drop": true, "reason": "..."}   remove
  {"add": {"id": "MANUAL-X", "severity": "medium", "message": "..."}, "reason": "..."}        add
  {"pass": "MAIL-MTASTS-ENFORCE", "reason": "..."}                                             record a pass
"""
import json
import os
import sys

LEVELS = ["info", "low", "medium", "high"]
# Anti-impersonation / trust controls only (availability findings such as NS diversity are not escalated)
SENSITIVE_ESCALATE = {
    "DNSSEC-UNSIGNED", "ZONE-CAA-MISSING", "MAIL-MTASTS-MISSING", "MAIL-DMARC-PCT", "MAIL-DMARC-SP",
    "REG-SAME-OPERATOR", "REG-LOCK-UPDATE", "REG-LOCK-DELETE", "MAIL-TLSRPT-MISSING", "WEB-HSTS",
}
F_TRIGGERS = {
    "NS-OPEN-RESOLVER": "open resolver", "NS-AXFR-OPEN": "zone transfer allowed",
    "SUB-DANGLING-CNAME": "claimable dangling CNAME", "SUB-DANGLING-NS": "dangling NS delegation",
    "DNSSEC-BROKEN": "broken DNSSEC chain", "NS-ALL-LAME": "all nameservers lame",
    "MAIL-SPF-DANGLING-INCLUDE": "SPF include on an unregistered domain",
}
A_REQUIRES = {
    "DNSSEC-VALID": "DNSSEC validated", "MAIL-DMARC-REJECT": "DMARC p=reject",
    "ZONE-CAA": "CAA consistent", "MAIL-MTASTS-ENFORCE": "MTA-STS enforce",
}


def bump(sev, n=1):
    return LEVELS[min(LEVELS.index(sev) + n, len(LEVELS) - 1)]


def main(argv):
    args = argv[1:]
    if not args or args[0].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    run = args[0]
    sector, ovr_path, as_json = "standard", None, False
    i = 1
    while i < len(args):
        if args[i] == "--sector":
            sector = args[i + 1]; i += 2
        elif args[i] == "--overrides":
            ovr_path = args[i + 1]; i += 2
        elif args[i] == "--json":
            as_json = True; i += 1
        else:
            print(f"unknown option {args[i]}", file=sys.stderr); return 2
    if sector not in ("standard", "sensitive"):
        print("--sector must be standard or sensitive", file=sys.stderr); return 2

    with open(os.path.join(run, "findings.json"), encoding="utf-8") as fh:
        data = json.load(fh)
    findings = [dict(f, locked=False, trail=[]) for f in data["findings"] if f["status"] == "fail"]
    passes = {f["id"] for f in data["findings"] if f["status"] == "pass"}
    trace = []

    # 2. overrides
    ovr_path = ovr_path or os.path.join(run, "overrides.json")
    if os.path.exists(ovr_path):
        with open(ovr_path, encoding="utf-8") as fh:
            overrides = json.load(fh)
        for o in overrides:
            reason = o.get("reason")
            if not reason:
                print(f"override without a reason rejected: {o}", file=sys.stderr); return 2
            if "add" in o:
                a = o["add"]
                findings.append({"id": a["id"], "severity": a["severity"], "message": a["message"],
                                 "evidence": a.get("evidence", ""), "file": "analyst", "locked": True,
                                 "trail": [f"added by analyst: {reason}"]})
                trace.append(f"override: added {a['id']} ({a['severity']}) — {reason}")
                continue
            if "pass" in o:
                passes.add(o["pass"]); trace.append(f"override: pass {o['pass']} — {reason}"); continue
            m = o["match"]
            hit = [f for f in findings if f["id"] == m["id"] and m.get("contains", "") in f["message"]]
            if not hit:
                trace.append(f"override: no finding matched {m} (ignored)"); continue
            for f in hit:
                if o.get("drop"):
                    f["dropped"] = True; trace.append(f"override: dropped {f['id']} — {reason}")
                else:
                    old = f["severity"]; f["severity"] = o["severity"]; f["locked"] = True
                    f["trail"].append(f"{old}→{o['severity']} by analyst: {reason}")
                    trace.append(f"override: {f['id']} {old}→{o['severity']} — {reason}")
        findings = [f for f in findings if not f.get("dropped")]

    # 3. sector escalation
    if sector == "sensitive":
        for f in findings:
            if f["id"] in SENSITIVE_ESCALATE and not f["locked"]:
                old = f["severity"]; f["severity"] = bump(old)
                if old != f["severity"]:
                    f["trail"].append(f"{old}→{f['severity']} sector escalation")
                    trace.append(f"sector: {f['id']} {old}→{f['severity']}")

    ids = {f["id"] for f in findings}

    # 4. compounding
    def compound(target_id, new_sev, why, relative=False):
        for f in findings:
            if f["id"] == target_id and not f["locked"]:
                old = f["severity"]
                nsev = bump(old) if relative else new_sev
                if LEVELS.index(nsev) > LEVELS.index(old):
                    f["severity"] = nsev
                    f["trail"].append(f"{old}→{nsev} compounding: {why}")
                    trace.append(f"compound: {target_id} {old}→{nsev} — {why}")

    if "DNSSEC-UNSIGNED" in ids and ({"MAIL-DMARC-NONE", "MAIL-DMARC-MISSING"} & ids):
        compound("DNSSEC-UNSIGNED", None, "unsigned zone + DMARC not enforcing", relative=True)
    if {"WEB-UNREACHABLE", "ZONE-WILDCARD", "ZONE-CAA-MISSING"} <= ids:
        compound("WEB-UNREACHABLE", "high", "unreachable origin + wildcard + no CAA (IP reuse → valid certs for every name)")
    elif {"ZONE-WILDCARD", "ZONE-CAA-MISSING"} <= ids:
        trace.append("compound: wildcard + no CAA noted (no severity change without an unreachable/stale origin)")

    # 5. grade
    sev = lambda s: [f for f in findings if f["severity"] == s]
    highs, meds = sev("high"), sev("medium")
    f_hits = sorted({F_TRIGGERS[f["id"]] for f in highs if f["id"] in F_TRIGGERS})
    if f_hits or len(highs) >= 4:
        grade, why = "F", ("automatic F: " + ", ".join(f_hits)) if f_hits else f"{len(highs)} High findings (≥ 4)"
    elif len(highs) >= 2:
        grade, why = "D", f"{len(highs)} High findings"
    elif len(highs) == 1 or len(meds) > 3:
        grade, why = "C", f"{len(highs)} High, {len(meds)} Medium"
    elif not highs and not meds and all(k in passes for k in A_REQUIRES):
        grade, why = "A", "no High/Medium; DNSSEC, DMARC reject, CAA and MTA-STS in place"
    else:
        missing = [v for k, v in A_REQUIRES.items() if k not in passes]
        grade, why = "B", f"{len(meds)} Medium, no High" + (f"; A requires: {', '.join(missing)}" if not meds and missing else "")

    order = {s: i for i, s in enumerate(reversed(LEVELS))}
    findings.sort(key=lambda f: (order[f["severity"]], f["id"]))
    result = {"domain": data["domain"], "sector": sector, "grade": grade, "justification": why,
              "counts": {s: len(sev(s)) for s in reversed(LEVELS)}, "trace": trace,
              "findings": [{k: f[k] for k in ("id", "severity", "message", "file", "trail")} for f in findings]}
    with open(os.path.join(run, "rating.json"), "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    if as_json:
        print(json.dumps(result, indent=2)); return 0

    c = result["counts"]
    print(f"# Rating for {data['domain']}: **{grade}** — {why}")
    print(f"Sector: {sector}; High {c['high']} · Medium {c['medium']} · Low {c['low']} · Info {c['info']}\n")
    if trace:
        print("Adjustments (in order):")
        for t in trace:
            print(f"- {t}")
        print()
    print("| # | Severity | ID | Finding | Evidence |")
    print("|---|---|---|---|---|")
    for n, f in enumerate(result["findings"], 1):
        note = f" *({'; '.join(f['trail'])})*" if f["trail"] else ""
        msg = f["message"].replace("|", "\\|")
        print(f"| {n} | {f['severity'].capitalize()} | `{f['id']}` | {msg}{note} | `{f['file']}` |")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
