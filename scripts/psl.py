#!/usr/bin/env python3
"""Public-suffix lookups for dns-security-audit (no third-party libraries).

Usage:
  psl.py reg NAME [NAME ...]   -> one line per name: "<registrable-domain> <public-suffix> <section>"
                                  section: I = ICANN suffix, P = PRIVATE (shared platform) suffix, - = default rule
  psl.py is-suffix NAME        -> exit 0 if NAME itself is a public suffix (prints its section)
Run with python3 -I.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LIST = os.path.join(HERE, "..", "references", "public_suffix_list.txt")


def load():
    rules = {}
    with open(LIST, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("#") or not line.strip():
                continue
            sec, rule = line.split()
            rules[rule.lower()] = sec
    return rules


def suffix_of(name, rules):
    """Return (public_suffix, section) for name per the PSL algorithm."""
    labels = name.lower().strip(".").split(".")
    best, best_sec = None, "-"
    for i in range(len(labels)):
        cand = ".".join(labels[i:])
        if "!" + cand in rules:                     # exception rule: suffix is cand minus its first label
            return ".".join(labels[i + 1:]), rules["!" + cand]
        if cand in rules and (best is None or len(cand.split(".")) > len(best.split("."))):
            best, best_sec = cand, rules[cand]
        if i + 1 < len(labels):
            wild = "*." + ".".join(labels[i + 1:])
            if wild in rules and (best is None or len(cand.split(".")) > len(best.split("."))):
                best, best_sec = cand, rules[wild]
    if best is None:                                # default rule "*"
        best = labels[-1]
    return best, best_sec


def registrable(name, rules):
    sfx, sec = suffix_of(name, rules)
    labels = name.lower().strip(".").split(".")
    n = len(sfx.split("."))
    reg = ".".join(labels[-(n + 1):]) if len(labels) > n else ""
    return reg, sfx, sec


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    rules = load()
    if argv[1] == "reg":
        for name in argv[2:]:
            reg, sfx, sec = registrable(name, rules)
            print(reg or "-", sfx, sec)
        return 0
    if argv[1] == "is-suffix":
        name = argv[2].lower().strip(".")
        sfx, sec = suffix_of(name, rules)
        if sfx == name:
            print(sec)
            return 0
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
