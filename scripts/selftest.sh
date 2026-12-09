#!/usr/bin/env bash
# Self-test for dns-security-audit. Usage: selftest.sh [--offline]
# Offline: syntax, shellcheck (if installed), PSL, redaction, findings JSON, provider/CA maps, rate.py, diff.py.
# Online (default): also classify_target against synthetic names (ordinary DNS queries only).
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OFFLINE=0; [[ "${1:-}" == --offline ]] && OFFLINE=1
PASS=0; FAIL=0
t() { if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; else FAIL=$((FAIL+1)); printf '  FAIL %s\n       expected: %s\n       got:      %s\n' "$1" "$3" "$2"; fi; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

echo "== Syntax"
for f in "$HERE"/*.sh; do bash -n "$f" 2>&1 && t "bash -n $(basename "$f")" ok ok || t "bash -n $(basename "$f")" fail ok; done
for f in "$HERE"/*.py; do r=$(python3 -I -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$f" 2>&1 && echo ok); t "python parse $(basename "$f")" "$r" ok; done
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning -x "$HERE"/*.sh && t "shellcheck (warnings)" ok ok || t "shellcheck (warnings)" fail ok
else echo "  skip shellcheck (not installed — optional: sudo apt install shellcheck)"; fi

# shellcheck source=lib.sh
source "$HERE/lib.sh"

echo "== Public suffix list"
t "psl secureserver"   "$(psl_reg webmail.secureserver.net.)"     "secureserver.net net I"
t "psl co.uk"          "$(psl_reg a.b.example.co.uk)"              "example.co.uk co.uk I"
t "psl private suffix" "$(psl_reg x.foo.azurewebsites.net)"        "foo.azurewebsites.net azurewebsites.net P"
t "psl wildcard rule"  "$(psl_reg a.b.c.ck)"                       "b.c.ck c.ck I"
t "psl exception rule" "$(psl_reg a.www.ck)"                       "www.ck ck I"

echo "== Redaction"
r=$(printf 'Registrant Name: Jane Doe\nRegistrant Organization: Example Ltd\nTech Email: jane@example.com\nRegistrant Country: GB\n' | redact_whois)
t "whois name redacted"  "$(grep -c 'Jane Doe' <<<"$r")" 0
t "whois email redacted" "$(grep -c 'jane@' <<<"$r")" 0
t "whois org kept"       "$(grep -c 'Example Ltd' <<<"$r")" 1
cat > "$TMP/rdap.json" <<'EOF'
{"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Jane Doe"],["org",{},"text","Example Ltd"],["email",{},"text","jane@example.com"],["adr",{},"text",["","","1 High St","Town","","N1","GB"]]]]},
              {"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Registrar Inc"]]]}]}
EOF
redact_rdap "$TMP/rdap.json"
t "rdap fn removed"        "$(grep -c 'Jane Doe' "$TMP/rdap.json")" 0
t "rdap street removed"    "$(grep -c 'High St' "$TMP/rdap.json")" 0
t "rdap org kept"          "$(jq -r '.entities[0].vcardArray[1][]|select(.[0]=="org")|.[3]' "$TMP/rdap.json")" "Example Ltd"
t "rdap country kept"      "$(jq -r '.entities[0].vcardArray[1][]|select(.[0]=="adr")|.[3][-1]' "$TMP/rdap.json")" "GB"
t "rdap registrar intact"  "$(jq -r '.entities[1].vcardArray[1][0][3]' "$TMP/rdap.json")" "Registrar Inc"

echo "== Findings emitter"
FINDINGS="$TMP/f.jsonl"; SECT=test.txt
fnd TEST-ID high 'quote " and backslash \ survive' > /dev/null; pass TEST-OK "fine" > /dev/null
t "findings are valid JSON" "$(jq -s length "$FINDINGS")" 2
t "message preserved"       "$(jq -rs '.[0].message' "$FINDINGS")" 'quote " and backslash \ survive'

echo "== Provider / CA maps"
t "mx godaddy"     "$(mx_provider smtp.secureserver.net)" "GoDaddy email|secureserver.net"
t "mx m365"        "$(mx_provider x-com.mail.protection.outlook.com)" "Microsoft 365|spf.protection.outlook.com"
t "caa le"         "$(ca_caa "Let's Encrypt | R13")" "letsencrypt.org"
t "caa geotrust"   "$(ca_caa '"DigiCert Inc" | GeoTrust TLS RSA CA G1')" "digicert.com"
t "caa gts"        "$(ca_caa 'Google Trust Services | WE1')" "pki.goog"
t "selfservice aws" "$(selfservice_dns ns-1.awsdns-01.org && echo y || echo n)" y
t "selfservice gd"  "$(selfservice_dns pdns03.domaincontrol.com && echo y || echo n)" n

echo "== rate.py"
fx() { jq -nc --arg i "$1" --arg s "$2" '{id:$i, status:"fail", severity:$s, message:("msg " + $i), file:"x", evidence:""}'; }
px() { jq -nc --arg i "$1" '{id:$i, status:"pass", severity:"none", message:"ok", file:"x", evidence:""}'; }
mk() { local d="$1"; shift; mkdir -p "$d"; printf '%s\n' "$@" | jq -s '{domain:"example.com", findings:.}' > "$d/findings.json"; }
mk "$TMP/r1" "$(fx MAIL-DMARC-NONE high)" "$(fx DNSSEC-UNSIGNED medium)" "$(fx WEB-UNREACHABLE medium)" "$(fx ZONE-WILDCARD medium)" "$(fx ZONE-CAA-MISSING medium)" "$(fx REG-EXPIRY medium)"
t "compounding → D (3 High)" "$(python3 -I "$HERE/rate.py" "$TMP/r1" --json | jq -r '.grade + " " + (.counts.high|tostring)')" "D 3"
echo '[{"match":{"id":"REG-EXPIRY"},"severity":"high","reason":"borderline, no auto-renew evidence"}]' > "$TMP/r1/overrides.json"
t "override raises → F (4 High)" "$(python3 -I "$HERE/rate.py" "$TMP/r1" --json | jq -r '.grade')" F
echo '[{"match":{"id":"DNSSEC-UNSIGNED"},"severity":"medium","reason":"analyst keeps Medium"}]' > "$TMP/r1/overrides.json"
t "locked finding not compounded" "$(python3 -I "$HERE/rate.py" "$TMP/r1" --json | jq -r '.findings[]|select(.id=="DNSSEC-UNSIGNED").severity')" medium
echo '[{"match":{"id":"X"},"severity":"high"}]' > "$TMP/r1/overrides.json"
python3 -I "$HERE/rate.py" "$TMP/r1" --json >/dev/null 2>&1; t "override without reason rejected" "$?" 2
rm -f "$TMP/r1/overrides.json"
mk "$TMP/r2" "$(fx SUB-DANGLING-NS high)"
t "F trigger" "$(python3 -I "$HERE/rate.py" "$TMP/r2" --json | jq -r '.grade')" F
mk "$TMP/r3" "$(px DNSSEC-VALID)" "$(px MAIL-DMARC-REJECT)" "$(px ZONE-CAA)" "$(px MAIL-MTASTS-ENFORCE)" "$(fx MAIL-TLSRPT-MISSING low)"
t "grade A" "$(python3 -I "$HERE/rate.py" "$TMP/r3" --json | jq -r '.grade')" A
t "sensitive sector escalates" "$(python3 -I "$HERE/rate.py" "$TMP/r3" --sector sensitive --json | jq -r '.grade')" B

echo "== diff.py"
mkdir -p "$TMP/d1" "$TMP/d2"
echo '{"domain":"example.com","run":"t1","dmarc":"v=DMARC1; p=none","ns":["a."],"explicit_names":["x.example.com"],"findings":[{"id":"MAIL-DMARC-NONE","severity":"high","message":"p=none"}]}' > "$TMP/d1/summary.json"
echo '{"domain":"example.com","run":"t2","dmarc":"v=DMARC1; p=reject","ns":["a."],"explicit_names":["x.example.com","y.example.com"],"findings":[]}' > "$TMP/d2/summary.json"
o=$(python3 -I "$HERE/diff.py" "$TMP/d1" "$TMP/d2")
t "diff shows DMARC change"   "$(grep -c 'DMARC record changed' <<<"$o")" 1
t "diff shows new name"       "$(grep -c '+ y.example.com' <<<"$o")" 1
t "diff shows resolved"       "$(grep -c 'RESOLVED \[HIGH\] MAIL-DMARC-NONE' <<<"$o")" 1

if (( OFFLINE )); then echo "== Online classifier tests skipped (--offline)"
else
  echo "== classify_target (online, synthetic names)"
  t "unregistered .com"     "$(classify_target zz-unregistered-q7x9k2-audit.com. | cut -d'|' -f1)" UNREGISTERED
  t "unclaimed azure"       "$(classify_target zz-unclaimed-q7x9k2.azurewebsites.net. | cut -d'|' -f1)" PLATFORM_UNCLAIMED
  t "stale in provider zone" "$(classify_target zz-q7x9k2-gone.secureserver.net. | cut -d'|' -f1)" STALE
  t "unregistered co.uk"    "$(classify_target zz-q7x9k2-none.co.uk. | cut -d'|' -f1)" UNREGISTERED
  t "resolving target"      "$(classify_target example.com. | cut -d'|' -f1)" OK
fi

echo; echo "Self-test: $PASS passed, $FAIL failed"
(( FAIL == 0 ))
