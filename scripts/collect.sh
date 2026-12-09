#!/usr/bin/env bash
# dns-security-audit evidence collector.
# Usage: collect.sh <domain> <output-dir> [--compare <previous-run-dir>]
# Env:   DNSAUDIT_R1 / DNSAUDIT_R2 override the public resolvers (default 1.1.1.1 / 8.8.8.8)
# Non-intrusive: ordinary DNS queries, RDAP/WHOIS, CT logs, single TCP connects / TLS handshakes / HTTP GETs.
set -uo pipefail

# shellcheck source=lib.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

# ---------- parameters ----------
RAW_IN="${1:-}"; OUT="${2:-}"; COMPARE=""
shift 2 2>/dev/null || true
while (( $# )); do
  case "$1" in
    --compare) COMPARE="${2:-}"; shift 2;;
    *) echo "Unknown option: $1" >&2; exit 2;;
  esac
done
if [[ -z "$RAW_IN" || -z "$OUT" ]]; then echo "Usage: $0 <domain> <output-dir> [--compare <previous-run-dir>]" >&2; exit 2; fi
D=$(printf '%s' "$RAW_IN" | tr 'A-Z' 'a-z' | sed -E 's#^[a-z][a-z0-9+.-]*://##; s#[/?#].*$##; s#:[0-9]+$##; s/\.$//')
if ! [[ "$D" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$ ]]; then
  echo "Invalid domain: '$RAW_IN'" >&2; exit 2
fi
if [[ -n "$COMPARE" ]]; then
  COMPARE=$(cd "$COMPARE" 2>/dev/null && pwd) || { echo "--compare: directory not found" >&2; exit 2; }
  [[ -s "$COMPARE/summary.json" ]] || { echo "--compare: $COMPARE has no summary.json (run predates diff support)" >&2; exit 2; }
fi

mkdir -p "$OUT/raw" || exit 2
cd "$OUT" || exit 2
: > raw/findings.jsonl

HAVE_V6=0
dig -6 +time=3 +tries=1 +norec @2001:503:ba3e::2:30 . SOA 2>/dev/null | grep -q 'status: NOERROR' && HAVE_V6=1
STARTED=$(date -u +%FT%TZ)

# ---------- 00 meta ----------
SECT=00-meta.txt
{
  sec "Run metadata"
  echo "Domain:      $D"
  echo "Started:     $STARTED"
  echo "Host:        $(uname -r) / $(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-?}")"
  echo "dig:         $(dig -v 2>&1 | head -1)"
  echo "delv:        $(delv -v 2>&1 | head -1)"
  echo "openssl:     $(openssl version)"
  echo "curl:        $(curl --version | head -1)"
  echo "Resolvers:   $R1 (primary), $R2 (cross-check / retry); system: $(grep -m1 '^nameserver' /etc/resolv.conf 2>/dev/null)"
  echo "IPv6 egress: $( ((HAVE_V6)) && echo yes || echo 'NO — IPv6 nameserver/web addresses are listed but not queried')"
  echo "Compare to:  ${COMPARE:-(none)}"
  echo "Privacy:     registrant/admin/tech contact fields are redacted in 01-registration.txt and raw/rdap-*.json"
} > 00-meta.txt

# ---------- 01 registration ----------
log "Registration (RDAP/WHOIS)"
SECT=01-registration.txt
EXP=""; DAYS=""; RDAP_NS=""
{
  sec "RDAP — registry (via rdap.org bootstrap)"
  curl -sSL --max-time 30 "https://rdap.org/domain/$D" -o raw/rdap-registry.json
  if jq -e . raw/rdap-registry.json >/dev/null 2>&1; then
    redact_rdap raw/rdap-registry.json
    jq '{ldhName, status, events:[.events[]?|{(.eventAction):.eventDate}],
         nameservers:[.nameservers[]?.ldhName], secureDNS,
         registrar:[.entities[]?|select(.roles|index("registrar"))|.vcardArray[1][]?|select(.[0]=="fn")|.[3]],
         related:[.links[]?|select(.rel=="related")|.href]}' raw/rdap-registry.json
    REG_URL=$(jq -r '[.links[]?|select(.rel=="related")|.href][0] // empty' raw/rdap-registry.json)
    REGISTRANT_ORG=""
    if [[ -n "$REG_URL" ]]; then
      sec "RDAP — registrar ($REG_URL)"
      curl -sSL --max-time 30 "$REG_URL" -o raw/rdap-registrar.json
      redact_rdap raw/rdap-registrar.json
      jq '{status, events:[.events[]?|{(.eventAction):.eventDate}],
           registrant_org:[.entities[]?|select(.roles|index("registrant"))|.vcardArray[1][]?|select(.[0]=="org")|.[3]],
           registrant_country:[.entities[]?|select(.roles|index("registrant"))|.vcardArray[1][]?|select(.[0]=="adr")|.[3][-1]],
           remarks:[.remarks[]?.title]}' raw/rdap-registrar.json 2>&1
      REGISTRANT_ORG=$(jq -r '[.entities[]?|select(.roles|index("registrant"))|.vcardArray[1][]?|select(.[0]=="org")|.[3]][0] // empty' raw/rdap-registrar.json 2>/dev/null)
    fi

    sec "Expiry, locks & operator summary (derived from registry RDAP)"
    EXP=$(jq -r '[.events[]?|select(.eventAction=="expiration")|.eventDate][0] // empty' raw/rdap-registry.json)
    if [[ -n "$EXP" ]]; then
      DAYS=$(python3 -I -c 'import sys,datetime as d
e=d.datetime.fromisoformat(sys.argv[1].replace("Z","+00:00"))
print(f"{(e-d.datetime.now(d.timezone.utc)).total_seconds()/86400:.1f}")' "$EXP")
      echo "Registry expiration : $EXP  →  $DAYS days from now"
      if   awk -v x="$DAYS" 'BEGIN{exit !(x<=30)}'; then fnd REG-EXPIRY high "Registration expires in $DAYS days ($EXP) — verify auto-renew / renew now" "$EXP"
      elif awk -v x="$DAYS" 'BEGIN{exit !(x<=35)}'; then fnd REG-EXPIRY medium "Registration expires in $DAYS days ($EXP) — BORDERLINE (30–35 days): analyst may raise to High with a stated reason" "$EXP"
      elif awk -v x="$DAYS" 'BEGIN{exit !(x<=90)}'; then fnd REG-EXPIRY medium "Registration expires in $DAYS days ($EXP)" "$EXP"
      else pass REG-EXPIRY "More than 90 days to expiry ($DAYS days)"; fi
    else echo "No expiration event in registry RDAP"; fi
    LAST=$(jq -r '[.events[]?|select(.eventAction=="last changed")|.eventDate][0] // empty' raw/rdap-registry.json)
    if [[ -n "$LAST" ]] && python3 -I -c 'import sys,datetime as d
e=d.datetime.fromisoformat(sys.argv[1].replace("Z","+00:00")); sys.exit(0 if (d.datetime.now(d.timezone.utc)-e).days<=30 else 1)' "$LAST"; then
      fnd REG-RECENT-CHANGE info "Registration record changed within the last 30 days ($LAST)" "$LAST"
    fi
    ST=$(jq -r '.status[]?' raw/rdap-registry.json | tr 'A-Z' 'a-z')
    grep -q "client transfer prohibited" <<<"$ST" || grep -q "server transfer prohibited" <<<"$ST" \
      && pass REG-LOCK-TRANSFER "Transfer lock present" || fnd REG-LOCK-TRANSFER high "No transfer lock (clientTransferProhibited) — domain can be transferred away"
    for l in update delete; do
      if grep -qE "(client|server) $l prohibited" <<<"$ST"; then pass "REG-LOCK-${l^^}" "${l^} lock present"
      else fnd "REG-LOCK-${l^^}" medium "No ${l} lock (client${l^}Prohibited)"; fi
    done
    REGLOCK=0; grep -q '^server .* prohibited' <<<"$ST" && REGLOCK=1
    if ((REGLOCK)); then echo "ok: registry lock present (server* statuses: $(grep '^server' <<<"$ST" | tr '\n' ',' | sed 's/,$//'))"
    else echo "info: no registry lock (server*Prohibited) — recommended for high-value domains"; fi
    grep -q 'client renew prohibited' <<<"$ST" && \
      echo "info: clientRenewProhibited is set — a common registrar default (e.g. GoDaddy); it blocks renewals via other channels but does not by itself prove auto-renew is off"
    REGISTRAR=$(jq -r '[.entities[]?|select(.roles|index("registrar"))|.vcardArray[1][]?|select(.[0]=="fn")|.[3]][0] // empty' raw/rdap-registry.json)
    RDAP_NS=$(jq -r '.nameservers[]?.ldhName' raw/rdap-registry.json | tr 'A-Z' 'a-z' | sed 's/$/./' | sort -u)
    OPR=$(op_of_registrar "$REGISTRAR"); OPN=$(op_of_ns "$(head -1 <<<"$RDAP_NS")")
    echo "Registrar           : ${REGISTRAR:-?}${OPR:+ ($OPR)}"
    echo "DNS operator (NS)   : $(head -1 <<<"$RDAP_NS")${OPN:+ ($OPN)}"
    if [[ -n "$OPR" && "$OPR" == "$OPN" ]] && ! ((REGLOCK)); then
      fnd REG-SAME-OPERATOR info "Registrar and DNS hosting are the same company ($OPR) and there is no registry lock — one account compromise controls registration and zone content"
    fi
  else
    echo "RDAP unavailable for this TLD (or request failed)"
    REGISTRANT_ORG=""
  fi
  sec "WHOIS (personal contact fields redacted)"
  WHOIS_RAW=$(timeout 40 whois "$D" 2>&1 | grep -vE '^(%|#|>>>|$)' | grep -viE 'terms of use|by submitting|notice:' | head -150)
  redact_whois <<<"$WHOIS_RAW"
  if grep -qiE '^[[:space:]]*Registrant (Name|Organization):.*(redact|privacy|proxy|private|withheld|not disclosed|data protected|gdpr)' <<<"$WHOIS_RAW" \
     || [[ "${REGISTRANT_ORG,,}" =~ (proxy|privacy|redact|private) ]] \
     || ! grep -qiE '^[[:space:]]*Registrant Name:' <<<"$WHOIS_RAW"; then
    pass REG-PRIVACY "Registrant contact data is privacy-protected / redacted at source"
  else
    fnd REG-PRIVACY low "Registrant contact fields appear to be published in WHOIS (values redacted from this evidence)"
  fi
  unset WHOIS_RAW
  [[ -n "$REGISTRANT_ORG" ]] && echo "Registrant organization (RDAP): $REGISTRANT_ORG"
} > 01-registration.txt

# ---------- 02 delegation ----------
log "Delegation"
SECT=02-delegation.txt
APEX=$($DIG +noall +answer +authority SOA "$D" @"$R1" | awk '$4=="SOA"{print $1; exit}')
PARENT=$($DIG +noall +answer +authority SOA "${D#*.}" @"$R1" | awk '$4=="SOA"{print $1; exit}')
[[ -z "$PARENT" ]] && PARENT="${D#*.}."
{
  sec "Zone cut"
  echo "Queried domain : $D."
  echo "Zone apex (SOA owner): ${APEX:-<none>}"
  [[ "$APEX" != "$D." ]] && echo "!! NOTE: $D is not itself a zone apex (or SOA lookup failed)"
  echo "Parent zone    : $PARENT"

  sec "Parent-side delegation (each parent nameserver, +norec)"
  : > raw/parent_ns_sets.txt; : > raw/glue.txt
  for pns in $($DIG +short NS "$PARENT" @"$R1" | sort); do
    pip=$($DIG +short A "$pns" @"$R1" | grep -E '^[0-9.]+$' | head -1)
    [[ -z "$pip" ]] && { echo "$pns: no IPv4"; continue; }
    resp=$($DIG +norec +noall +answer +authority +additional "$D" NS @"$pip")
    set_=$(awk '$4=="NS"{print tolower($5)}' <<<"$resp" | sort | tr '\n' ' ')
    printf '%-28s %-16s NS: %s\n' "$pns" "$pip" "$set_"
    echo "$set_" >> raw/parent_ns_sets.txt
    awk '$4=="A"||$4=="AAAA"{print tolower($1), $5}' <<<"$resp" >> raw/glue.txt
  done
  NPSETS=$(sort -u raw/parent_ns_sets.txt | grep -c .)
  echo; echo "Distinct parent NS sets: $NPSETS"
  sort -u raw/glue.txt -o raw/glue.txt
  echo; echo "Glue records (from parent additional section):"; sed 's/^/  /' raw/glue.txt

  FIRST_PIP=$($DIG +short A "$($DIG +short NS "$PARENT" @"$R1" | head -1)" @"$R1" | head -1)
  sec "DS at parent ($FIRST_PIP)"
  $DIG +norec +noall +answer +comments DS "$D" @"$FIRST_PIP" | grep -E 'status|DS'

  sec "Child-side NS set (resolver $R1)"
  $DIG +short NS "$D" @"$R1" | tr 'A-Z' 'a-z' | sort | tee raw/child_ns.txt
  PSET=$(sort -u raw/parent_ns_sets.txt | head -1 | xargs -n1 2>/dev/null | sort -u)
  CSET=$(sort -u raw/child_ns.txt)
  echo; echo "Parent NS set: $(tr '\n' ' ' <<<"$PSET")"
  echo "Child  NS set: $(tr '\n' ' ' <<<"$CSET")"

  sec "NS hostname resolution (A/AAAA via $R1) vs glue"
  : > raw/ns_targets.txt; GLUE_BAD=""
  for n in $( (tr ' ' '\n' < raw/parent_ns_sets.txt; cat raw/child_ns.txt) | grep . | sort -u); do
    a=$($DIG +short A "$n" @"$R1" | grep -E '^[0-9.]+$' | tr '\n' ' ')
    aaaa=$($DIG +short AAAA "$n" @"$R1" | grep ':' | tr '\n' ' ')
    g=$(awk -v n="$n" '$1==n{print $2}' raw/glue.txt | tr '\n' ' ')
    printf '%-32s A: %-34s AAAA: %-30s glue: %s\n' "$n" "${a:--}" "${aaaa:--}" "${g:--}"
    if [[ -n "${g// /}" ]] && [[ "$(xargs -n1 <<<"$g" | sort -u)" != "$(xargs -n1 <<<"$a $aaaa" | sort -u)" ]]; then GLUE_BAD+="$n "; fi
    for ip in $a $aaaa $g; do echo "$n $ip" >> raw/ns_targets.txt; done
  done
  sort -u raw/ns_targets.txt -o raw/ns_targets.txt

  sec "Delegation checks"
  (( NPSETS > 1 )) && fnd DEL-PARENT-INCONSISTENT medium "Parent servers return $NPSETS different NS sets" || pass DEL-PARENT-INCONSISTENT "All parent servers return the same NS set"
  if [[ "$PSET" == "$CSET" ]]; then pass DEL-PARENT-CHILD "Parent and child NS sets match"
  else fnd DEL-PARENT-CHILD medium "Parent NS set ($(tr '\n' ' ' <<<"$PSET")) differs from child NS set ($(tr '\n' ' ' <<<"$CSET")) — stale delegation"; fi
  [[ -n "$GLUE_BAD" ]] && fnd DEL-GLUE-MISMATCH medium "Glue differs from the nameserver's real addresses: $GLUE_BAD" || pass DEL-GLUE-MISMATCH "Glue matches real NS addresses (or no glue needed)"
  if [[ -n "$RDAP_NS" && "$RDAP_NS" != "$CSET" ]]; then fnd REG-NS-MISMATCH medium "Registry RDAP nameservers ($(tr '\n' ' ' <<<"$RDAP_NS")) differ from the zone's NS set"; fi
  NSN=$(grep -c . <<<"$CSET")
  if (( NSN < 2 )); then fnd NS-COUNT high "Only $NSN nameserver(s) — RFC 1034 requires at least 2"; else pass NS-COUNT "$NSN nameservers"; fi
  grep -q ':' <(awk '{print $2}' raw/ns_targets.txt) && pass NS-IPV6 "At least one nameserver has IPv6" || fnd NS-IPV6 low "No nameserver has an IPv6 address"
  N24=$(awk '$2!~/:/{split($2,o,"."); print o[1]"."o[2]"."o[3]}' raw/ns_targets.txt | sort -u | grep -c .)
  (( N24 < 2 )) && fnd NS-DIVERSITY-24 medium "All nameserver IPv4 addresses are in a single /24" || pass NS-DIVERSITY-24 "Nameserver IPv4 addresses span $N24 different /24s"

  sec "dig +trace (from root$( ((HAVE_V6)) || echo ', IPv4 only — no IPv6 egress'))"
  TRACE_FAM=""; ((HAVE_V6)) || TRACE_FAM="-4"
  $DIG $TRACE_FAM +trace +nodnssec "$D" SOA 2>&1 | grep -vE '^;; Received|^$' | head -60
} > 02-delegation.txt

# ---------- 03 records ----------
log "Core records"
SECT=03-records.txt
{
  for t in SOA NS A AAAA MX TXT CAA HTTPS SVCB DNAME CNAME NAPTR LOC HINFO RP; do
    sec "$t ($R1)"
    $DIG +nocmd +nostats +noquestion "$D" "$t" @"$R1" | grep -vE '^;; (Got answer|global options)|^$'
    printf -- '-- cross-check %s: %s\n' "$R2" "$($DIG +short "$D" "$t" @"$R2" | tr '\n' ' ')"
  done
  for h in "www.$D"; do sec "$h A/AAAA/CNAME"; $DIG +noall +answer "$h" A @"$R1"; $DIG +noall +answer "$h" AAAA @"$R1"; done

  sec "Zone content checks"
  read -r S_MNAME S_RNAME S_SERIAL S_REF S_RET S_EXP S_MIN < <(qs SOA "$D" | head -1)
  SOA_ISSUES=""
  if [[ -n "${S_REF:-}" ]]; then
    (( S_REF < 1200 || S_REF > 43200 )) && SOA_ISSUES+="refresh=$S_REF (1200–43200); "
    (( S_RET >= S_REF ))                && SOA_ISSUES+="retry=$S_RET (must be < refresh); "
    (( S_EXP < 1209600 || S_EXP > 2419200 )) && SOA_ISSUES+="expire=$S_EXP (1209600–2419200); "
    (( S_MIN < 300 || S_MIN > 10800 ))  && SOA_ISSUES+="minimum=$S_MIN (300–10800); "
    [[ -n "$SOA_ISSUES" ]] && fnd ZONE-SOA low "SOA timers out of recommended range: ${SOA_ISSUES%; }" || pass ZONE-SOA "SOA timers within recommended ranges"
    grep -qxF "${S_MNAME,,}" raw/child_ns.txt || fnd ZONE-SOA-MNAME info "SOA MNAME $S_MNAME is not in the NS set (normal for hidden-primary setups)"
  fi
  [[ -n "$(qs CNAME "$D")" ]] && fnd ZONE-APEX-CNAME medium "CNAME at the zone apex (RFC violation)"
  LEAK=""; for t in HINFO RP LOC; do [[ -n "$(qs "$t" "$D")" ]] && LEAK+="$t "; done
  [[ -n "$LEAK" ]] && fnd ZONE-LEAK low "Apex publishes $LEAK records (information disclosure)"

  sec "TXT verification-token inventory"
  qs TXT "$D" | txt_join > raw/apex_txt.txt
  TOK=$(grep -oiE '^(google-site-verification|ms|facebook-domain-verification|atlassian-domain-verification|adobe-idp-site-verification|apple-domain-verification|docusign|zoom-domain-verification|stripe-verification|globalsign-domain-verification|amazonses|hubspot-developer-verification|have-i-been-pwned-verification|onetrust-domain-verification|miro-verification|dropbox-domain-verification|status-page-domain-verification|cisco-ci-domain-verification|teamviewer-sso-verification|knowbe4-site-verification|mongodb-site-verification|slack-domain-verification|_?github-challenge|openai-domain-verification|anthropic-domain-verification|wiz-domain-verification|smartsheet-site-validation|webexdomainverification|citrix-verification-code|yandex-verification|bing|pinterest-site-verification|brave-ledger-verification|keybase-site-verification|dynatrace-site-verification|zapier-domain-verification|asv|logmein-verification-code|sophos-domain-verification|liveramp-site-verification|duo_sso_verification|1password-site-verification|canva-site-verification|loom-site-verification)[=:-]' raw/apex_txt.txt \
        | sed -E 's/[=:-]$//' | tr 'A-Z' 'a-z' | sort | uniq -c | sort -rn)
  NTXT=$(grep -c . raw/apex_txt.txt)
  echo "Apex TXT records: $NTXT"; [[ -n "$TOK" ]] && echo "$TOK" | sed 's/^/  /' || echo "  (no recognised verification tokens)"
  DUP=$(awk '$1>1{print $2" ×"$1}' <<<"$TOK" | tr '\n' ' ')
  [[ -n "$DUP" ]] && fnd ZONE-TXT-TOKENS info "Duplicate verification tokens (likely stale): $DUP"
  (( NTXT > 10 )) && fnd ZONE-TXT-TOKENS info "$NTXT TXT records at the apex — review for stale verification tokens"
} > 03-records.txt

# ---------- wildcard detection (used by 04, 05, 06, 07, 09) ----------
WR="$(rand).$D"
WILD_ROWS=$(live_rows "$WR")
WILD_SIG=$(sig_rows "$WR." <<<"$WILD_ROWS")
[[ "$WILD_SIG" == "||" ]] && WILD_SIG=""
WILD_DESC=$(awk -v o="$WR." '$1==o{print $2, $3}' <<<"$WILD_ROWS" | tr '\n' ' ')
printf '%s\n' "${WILD_SIG:-none}" > raw/wildcard_sig.txt
is_wild() { [[ -n "$WILD_SIG" && "$1" != "$D." && "$(sig_rows "$1" <<<"$2")" == "$WILD_SIG" ]]; }   # is_wild OWNER ROWS

# ---------- 04 authoritative ----------
log "Authoritative server tests ($(wc -l < raw/ns_targets.txt) targets)"
SECT=04-authoritative.txt
{
  sec "Targets"; cat raw/ns_targets.txt
  ((HAVE_V6)) || echo "(no IPv6 egress on this host — IPv6 targets are listed but skipped)"
  TESTED=0; LAME=(); SERIALS=(); TCPFAIL=(); NOEDNS=(); OPENRES=(); AXFROK=(); VERS=(); HOSTN=(); ANYFULL=0; NXBAD=(); UNREL=0; NSIDS=()
  while read -r name ip; do
    fam=""; [[ "$ip" == *:* ]] && fam="-6"
    sec "$name ($ip)"
    if [[ -n "$fam" ]] && ! ((HAVE_V6)); then echo "SKIPPED — no IPv6 egress from this host"; continue; fi
    TESTED=$((TESTED+1))
    q() { $DIG $fam "$@" @"$ip" 2>&1; }
    echo "-- SOA (+norec, UDP): flags/serial"
    o=$(q +norec +noall +comments +answer "$D" SOA); grep -E 'status|flags|SOA' <<<"$o"
    st=$(grep -oE 'status: [A-Z]+' <<<"$o" | head -1); st=${st#status: }
    if [[ "$st" == NOERROR ]] && grep -qE 'flags:[^;]* aa' <<<"$o"; then :; else LAME+=("$name/$ip(${st:-no answer})"); fi
    s=$(awk '$4=="SOA"{print $7}' <<<"$o"); [[ -n "$s" ]] && SERIALS+=("$s")
    echo "-- NS set served"
    q +norec +short "$D" NS | sort | tr '\n' ' '; echo
    echo "-- SOA over TCP"
    o=$(q +norec +tcp +noall +comments +answer "$D" SOA); grep -E 'status|SOA|timed out|refused' <<<"$o"
    grep -qE '[[:space:]]SOA[[:space:]]' <<<"$o" || TCPFAIL+=("$name/$ip")
    echo "-- EDNS0 + DO + NSID + COOKIE"
    o=$(q +norec +edns=0 +dnssec +nsid +cookie +noall +comments "$D" SOA); grep -E 'status|flags|EDNS|NSID|COOKIE|udp' <<<"$o"
    grep -q 'EDNS: version' <<<"$o" || NOEDNS+=("$name/$ip(no OPT)")
    nsid=$(grep -oE 'NSID: .*' <<<"$o" | head -1); NSIDS+=("${nsid:-none}")
    echo "-- EDNS version 1 (expect BADVERS)"
    o=$(q +norec +edns=1 +noednsneg +noall +comments "$D" SOA); grep -E 'status|EDNS' <<<"$o"
    grep -q 'status: BADVERS' <<<"$o" || NOEDNS+=("$name/$ip(no BADVERS)")
    echo "-- Recursion test: google.com A with RD=1 (expect REFUSED / no 'ra')"
    o=$(q +rec +noall +comments +answer google.com A); grep -E 'status|flags|google' <<<"$o"
    if grep -qE 'flags:[^;]* ra' <<<"$o" || grep -qE '^google\.com\..*IN[[:space:]]+A' <<<"$o"; then OPENRES+=("$name/$ip"); fi
    echo "-- CHAOS: version.bind / version.server / hostname.bind / id.server"
    for c in version.bind version.server hostname.bind id.server; do
      v=$(q +short CH TXT "$c" | grep -v '^;;' | tr -d '"' | tr '\n' ' ' | sed 's/ *$//')
      printf '   %-15s %s\n' "$c" "$v"
      if [[ -n "$v" ]]; then case "$c" in version.*) VERS+=("$name/$ip: $v");; *) HOSTN+=("$name/$ip: $v");; esac; fi
    done
    echo "-- AXFR (expect refused / 'Transfer failed')"
    tag=$(tr ':' '_' <<<"$ip")
    timeout 25 $DIG $fam +noall +answer AXFR "$D" @"$ip" > "raw/axfr-$tag.txt" 2>&1
    n=$(grep -cE '\sIN\s' "raw/axfr-$tag.txt")
    if (( n > 0 )); then echo "   !! AXFR SUCCEEDED: $n records (raw/axfr-$tag.txt)"; head -20 "raw/axfr-$tag.txt"; AXFROK+=("$name/$ip ($n records)")
    else echo "   refused/failed: $(head -2 "raw/axfr-$tag.txt" | tr '\n' ' ')"; fi
    echo "-- ANY (RFC 8482 minimal response expected)"
    o=$(q +norec +noall +comments +answer "$D" ANY); grep -E 'status|flags|HINFO|IN' <<<"$o" | head -8
    na=$(grep -oE 'ANSWER: [0-9]+' <<<"$o" | head -1 | grep -oE '[0-9]+'); grep -q HINFO <<<"$o" || { (( ${na:-0} > 1 )) && ANYFULL=1; }
    echo "-- Nonexistent name (expect NXDOMAIN + SOA)"
    o=$(q +norec +noall +comments +answer +authority "$(rand).$D" A); grep -E 'status|SOA|[[:space:]]IN[[:space:]]+(A|AAAA|CNAME)[[:space:]]' <<<"$o"
    if [[ -n "$WILD_SIG" ]]; then echo "   (zone has a wildcard → NOERROR with a synthesized answer is expected here, not a fault)"
    else grep -q 'status: NXDOMAIN' <<<"$o" || NXBAD+=("$name/$ip"); fi
    echo "-- Authoritative for unrelated zone? (example.com, expect REFUSED/no AA)"
    o=$(q +norec +noall +comments +answer example.com SOA); grep -E 'status|flags|SOA' <<<"$o"
    grep -qE 'flags:[^;]* aa' <<<"$o" && UNREL=1
  done < raw/ns_targets.txt

  sec "Authoritative server checks ($TESTED addresses tested)"
  if (( TESTED == 0 )); then fnd NS-UNTESTED info "No nameserver address could be tested from this host"
  elif (( ${#LAME[@]} == TESTED )); then fnd NS-ALL-LAME high "ALL nameserver addresses are lame (no authoritative answer): ${LAME[*]}"
  elif (( ${#LAME[@]} > 0 )); then fnd NS-LAME medium "Lame nameserver addresses: ${LAME[*]}"
  else pass NS-AA "Every tested nameserver answers authoritatively"; fi
  NSER=$(printf '%s\n' "${SERIALS[@]:-}" | grep . | sort -u | grep -c .)
  (( NSER > 1 )) && fnd NS-SERIAL medium "SOA serial differs between nameservers: $(printf '%s\n' "${SERIALS[@]}" | sort -u | tr '\n' ' ')" || pass NS-SERIAL "Consistent SOA serial"
  (( ${#TCPFAIL[@]} )) && fnd NS-TCP medium "No answer over TCP/53 from: ${TCPFAIL[*]}" || pass NS-TCP "All tested nameservers answer over TCP"
  (( ${#NOEDNS[@]} )) && fnd NS-EDNS low "EDNS non-compliance: ${NOEDNS[*]}" || pass NS-EDNS "EDNS0 / BADVERS handled correctly"
  (( ${#OPENRES[@]} )) && fnd NS-OPEN-RESOLVER high "OPEN RECURSION on authoritative server(s): ${OPENRES[*]}" || pass NS-OPEN-RESOLVER "Recursion refused"
  (( ${#AXFROK[@]} )) && fnd NS-AXFR-OPEN high "ZONE TRANSFER (AXFR) allowed: ${AXFROK[*]}" || pass NS-AXFR-OPEN "AXFR refused everywhere"
  (( ${#VERS[@]} )) && fnd NS-VERSION low "Software version disclosed via CHAOS: ${VERS[*]}"
  (( ${#HOSTN[@]} )) && fnd NS-HOSTNAME low "Server identity disclosed via hostname.bind/id.server: ${HOSTN[*]}"
  (( ANYFULL )) && fnd NS-ANY low "Full ANY responses (no RFC 8482 minimal answer) — mild amplification vector"
  (( ${#NXBAD[@]} )) && fnd NS-NXDOMAIN medium "Nonexistent names do not return NXDOMAIN on: ${NXBAD[*]}"
  (( UNREL )) && fnd NS-UNRELATED-ZONE low "Nameservers answer authoritatively for an unrelated zone (example.com) — provider hygiene"
  NNSID=$(printf '%s\n' "${NSIDS[@]:-}" | grep -v '^none$' | grep . | sort -u | grep -c .)
  if (( TESTED > 1 && NNSID == 1 )) && (( $(printf '%s\n' "${NSIDS[@]}" | grep -vc '^none$') == TESTED )); then
    fnd NS-SAME-IDENTITY medium "Every nameserver reports the same NSID — effectively one server"
  fi
} > 04-authoritative.txt
FIRST_NS_IP=$(grep -v ':' raw/ns_targets.txt | head -1 | awk '{print $2}')

# ---------- 05 dnssec ----------
log "DNSSEC"
SECT=05-dnssec.txt
DS_NOW=$(qs DS "$D"); KEY_NOW=$(qs DNSKEY "$D")
DNSSEC_SIGNED=0
{
  sec "DS ($R1, +dnssec)";        $DIG +dnssec +noall +answer +comments DS "$D" @"$R1" | grep -E 'status|flags|DS|RRSIG'
  sec "DNSKEY ($R1)";             $DIG +dnssec +multi +noall +answer DNSKEY "$D" @"$R1"
  sec "CDS / CDNSKEY";            CDS=$(qs CDS "$D"; qs CDNSKEY "$D"); echo "${CDS:-(none)}"
  sec "AD flag via validating resolvers"
  for r in $R1 $R2; do printf '%-8s %s\n' "$r" "$($DIG +dnssec +noall +comments "$D" SOA @"$r" | grep flags | head -1)"; done
  sec "delv validation (A, SOA, MX)"
  DELV=""
  for t in A SOA MX; do echo "-- $t"; o=$(timeout 30 delv @"$R1" "$D" "$t" 2>&1 | head -6); echo "$o"; DELV+="$o"$'\n'; done

  sec "DNSSEC checks"
  if [[ -z "$DS_NOW$KEY_NOW" ]]; then
    fnd DNSSEC-UNSIGNED medium "Zone is UNSIGNED (no DS at parent, no DNSKEY) — RRSIG / NSEC / NSEC3 checks skipped"
  else
    DNSSEC_SIGNED=1
    [[ -n "$DS_NOW" && -z "$KEY_NOW" ]] && fnd DNSSEC-BROKEN high "DS present at parent but no DNSKEY served — BROKEN CHAIN (validating resolvers SERVFAIL)"
    [[ -z "$DS_NOW" && -n "$KEY_NOW" ]] && fnd DNSSEC-NO-DS medium "DNSKEY present but no DS at parent — signed but not anchored (island of security)"
    if grep -q 'fully validated' <<<"$DELV"; then pass DNSSEC-VALID "delv: fully validated"
    elif [[ -n "$DS_NOW" ]] && grep -qiE 'resolution failed|no valid|broken trust chain|insecurity proof failed' <<<"$DELV"; then
      fnd DNSSEC-BROKEN high "delv validation FAILED: $(grep -iE 'resolution failed|no valid|broken' <<<"$DELV" | head -1)"
    fi
    if [[ -n "$KEY_NOW" ]]; then
      ALGS=$(awk '{print $3}' <<<"$KEY_NOW" | sort -u | tr '\n' ' ')
      echo "DNSKEY algorithms: $ALGS"
      WEAK=$(awk '$3==1||$3==3||$3==5||$3==6||$3==7||$3==12{print $3}' <<<"$KEY_NOW" | sort -u | tr '\n' ' ')
      [[ -n "$WEAK" ]] && fnd DNSSEC-ALG medium "Deprecated DNSKEY algorithm(s) in use: $WEAK (RSA/SHA-1, DSA or GOST)" || pass DNSSEC-ALG "DNSKEY algorithm(s): $ALGS"
    fi
    if [[ -n "$DS_NOW" ]]; then
      DIGS=$(awk '{print $3}' <<<"$DS_NOW" | sort -u | tr '\n' ' ')
      echo "DS digest types: $DIGS"
      [[ "$DIGS" == "1 " ]] && fnd DNSSEC-DS-SHA1 low "Only SHA-1 (type 1) DS digests at the parent"
    fi
    sec "SOA + RRSIG from authoritative ($FIRST_NS_IP)"
    o=$(dig +time=5 +tries=3 +norec +dnssec +noall +answer "$D" SOA @"$FIRST_NS_IP" 2>&1); echo "$o"
    read -r SIGEXP SIGINC < <(awk '$4=="RRSIG" && $5=="SOA"{print $9, $10; exit}' <<<"$o")
    if [[ "${SIGEXP:-}" =~ ^[0-9]{14}$ && "${SIGINC:-}" =~ ^[0-9]{14}$ ]]; then
      read -r SIGDAYS SIGWIN SIGFRAC < <(python3 -I -c 'import sys,datetime as d
f=lambda x: d.datetime.strptime(x,"%Y%m%d%H%M%S").replace(tzinfo=d.timezone.utc)
e,i,n=f(sys.argv[1]),f(sys.argv[2]),d.datetime.now(d.timezone.utc)
left=(e-n).total_seconds()/86400; win=(e-i).total_seconds()/86400
print(f"{left:.1f} {win:.1f} {left/win if win>0 else 0:.2f}")' "$SIGEXP" "$SIGINC")
      echo "SOA RRSIG: inception $SIGINC, expiration $SIGEXP → $SIGDAYS days left of a $SIGWIN-day validity window"
      # online signers (e.g. Cloudflare) use short windows: only flag when time is short AND most of the window is used up
      if awk -v x="$SIGDAYS" 'BEGIN{exit !(x<=0)}'; then fnd DNSSEC-RRSIG-EXPIRY high "SOA RRSIG has EXPIRED ($SIGEXP) — validating resolvers will SERVFAIL"
      elif awk -v x="$SIGDAYS" -v r="$SIGFRAC" 'BEGIN{exit !(x<3 && r<0.2)}'; then fnd DNSSEC-RRSIG-EXPIRY high "SOA RRSIG expires in $SIGDAYS days with only $(awk -v r="$SIGFRAC" 'BEGIN{printf "%d", r*100}')% of its $SIGWIN-day window left — re-signing appears stalled"
      else pass DNSSEC-RRSIG-EXPIRY "SOA RRSIG valid for $SIGDAYS more days (window $SIGWIN days)"; fi
    else echo "(no RRSIG on SOA from $FIRST_NS_IP)"; fi
    sec "NSEC3PARAM"; N3=$(qs NSEC3PARAM "$D"); echo "${N3:-(none)}"
    sec "Denial of existence for nonexistent name (NSEC vs NSEC3)"
    [[ -n "$WILD_SIG" ]] && echo "(zone has a wildcard — the random name is answered by the wildcard; look for the NSEC/NSEC3 proving no closer match)"
    NXQ="$(rand).$D"
    o=$($DIG +norec +dnssec +noall +authority +answer "$NXQ" A @"$FIRST_NS_IP"); awk '{print $1,$4,$5,$6,$7,$8}' <<<"$o" | head -10
    if [[ -n "$N3" ]]; then
      read -r _ _ N3IT N3SALT <<<"$N3"
      if [[ "${N3IT:-0}" != 0 || "${N3SALT:--}" != "-" ]]; then fnd DNSSEC-NSEC3-PARAMS low "NSEC3 iterations=$N3IT salt=$N3SALT — RFC 9276 recommends iterations 0 and empty salt"
      else pass DNSSEC-NSEC3-PARAMS "NSEC3 with 0 iterations and no salt"; fi
    elif awk -v q="$NXQ." '$4=="NSEC" && tolower($1)==q{f=1} END{exit !f}' <<<"$o"; then
      pass DNSSEC-NSEC-WALKABLE "Compact denial of existence (NSEC owned by the queried name, RFC 9824) — not walkable"
    elif grep -qE '[[:space:]]NSEC[[:space:]]' <<<"$o"; then
      fnd DNSSEC-NSEC-WALKABLE low "Plain NSEC is used — the zone can be enumerated (zone walking)"
    fi
    [[ -n "$CDS" ]] && fnd DNSSEC-CDS info "CDS/CDNSKEY published (automated DS maintenance possible)"
  fi
} > 05-dnssec.txt

# ---------- 06 email ----------
log "Email authentication"
SECT=06-email.txt
SPF_LOOKUPS=0; SPF_VOID=0; SPF_ALL=""; SPF_REDIRECT=0
: > raw/spf_ip4.txt; : > raw/spf_records.txt
spf_walk() {
  local dom="$1" depth="$2" pad rec term mech qual tgt st reg sfx psec regst cnt
  pad=$(printf '%*s' $((depth*2)) '')
  (( depth > 10 )) && { echo "${pad}!! recursion depth exceeded"; return; }
  rec=$(qs TXT "$dom" | txt_join | grep -i '^v=spf1')
  cnt=$(grep -c . <<<"$rec")
  if (( cnt == 0 )); then
    if (( depth == 0 )); then echo "$dom: no SPF record"; fnd MAIL-SPF-MISSING high "No SPF record at $dom"; return; fi
    SPF_VOID=$((SPF_VOID+1))
    st=$(qstatus "$dom" TXT)
    echo "${pad}$dom: (no SPF record — $st)"
    if [[ "$st" == NXDOMAIN ]]; then
      read -r reg sfx psec < <(psl_reg "$dom"); regst=NOERROR; [[ "$reg" != "-" ]] && regst=$(qstatus "$reg" NS)
      if [[ "$regst" == NXDOMAIN ]]; then
        fnd MAIL-SPF-DANGLING-INCLUDE high "SPF references $dom whose registrable domain '$reg' is NOT registered — anyone can register it and authorize their own servers"
      else fnd MAIL-SPF-INCLUDE-BROKEN medium "SPF include/redirect target $dom does not exist (NXDOMAIN) — SPF evaluation ends in PermError"; fi
    else fnd MAIL-SPF-INCLUDE-BROKEN medium "SPF include/redirect target $dom has no SPF record — SPF evaluation ends in PermError"; fi
    return
  fi
  (( cnt > 1 )) && fnd MAIL-SPF-MULTIPLE high "$dom publishes $cnt SPF records — PermError"
  rec=$(head -1 <<<"$rec")
  echo "${pad}$dom: $rec"; echo "$dom: $rec" >> raw/spf_records.txt
  set -f
  for term in $rec; do
    qual="${term:0:1}"; [[ "$qual" =~ [-+~?] ]] || qual="+"
    mech="${term#[+~?-]}"; mech="${mech,,}"
    case "$mech" in
      include:*)  SPF_LOOKUPS=$((SPF_LOOKUPS+1)); spf_walk "${mech#include:}" $((depth+1));;
      redirect=*) SPF_LOOKUPS=$((SPF_LOOKUPS+1)); (( depth == 0 )) && SPF_REDIRECT=1; spf_walk "${mech#redirect=}" $((depth+1));;
      a:*|mx:*)   SPF_LOOKUPS=$((SPF_LOOKUPS+1)); tgt="${mech#*:}"; tgt="${tgt%%/*}"
                  if [[ "$tgt" != *%* ]]; then
                    if [[ "$mech" == mx:* ]]; then [[ -z "$(qs MX "$tgt")" ]] && SPF_VOID=$((SPF_VOID+1))
                    else [[ -z "$(qs A "$tgt")$(qs AAAA "$tgt")" ]] && SPF_VOID=$((SPF_VOID+1)); fi
                  fi;;
      a|a/*|mx|mx/*|exists:*) SPF_LOOKUPS=$((SPF_LOOKUPS+1));;
      ptr|ptr:*)  SPF_LOOKUPS=$((SPF_LOOKUPS+1)); fnd MAIL-SPF-PTR low "Deprecated 'ptr' mechanism in $dom";;
      ip4:*)      echo "${mech#ip4:}" >> raw/spf_ip4.txt;;
      all)        (( depth == 0 )) && SPF_ALL="$qual";;
    esac
  done
  set +f
}

# DMARC is parsed first because SPF-coverage severity depends on enforcement
DMARC=$(qs TXT "_dmarc.$D" | txt_join | grep -i '^v=DMARC1')
NDM=$(grep -c . <<<"$DMARC")
DREC=$(head -1 <<<"$DMARC")
dtag() { tr ';' '\n' <<<"$DREC" | sed -E 's/^[[:space:]]+|[[:space:]]+$//g' \
         | awk -v k="$1" 'BEGIN{FS="="} tolower($1)==k{sub(/^[^=]*=[[:space:]]*/,""); print; exit}'; }
DP=$(dtag p | tr 'A-Z' 'a-z'); DSP=$(dtag sp | tr 'A-Z' 'a-z'); DPCT=$(dtag pct); DRUA=$(dtag rua); DRUF=$(dtag ruf)
DADKIM=$(dtag adkim); DASPF=$(dtag aspf)
DMARC_ENFORCING=0; [[ "$DP" == quarantine || "$DP" == reject ]] && DMARC_ENFORCING=1
printf '%s\n' "$DREC" > raw/dmarc.txt

{
  sec "MX"
  $DIG +noall +answer MX "$D" @"$R1"
  qs MX "$D" | awk '{print tolower($2)}' | sed 's/\.$//' | grep -v '^$' > raw/mx_hosts.txt
  NULLMX=0; [[ "$(qs MX "$D")" == "0 ." ]] && { NULLMX=1; echo "Null MX (RFC 7505): domain accepts no mail"; }
  FCR_NO=(); MX_NO6=(); : > raw/tlsa_mx.txt
  while read -r mx; do
    [[ -z "$mx" || "$mx" == "." ]] && continue
    echo "-- $mx"
    cn=$(qs CNAME "$mx" | tr '\n' ' '); printf '   CNAME : %s\n' "$cn"
    [[ -n "${cn// /}" ]] && fnd MAIL-MX-CNAME medium "MX target $mx is a CNAME (RFC 2181 §10.3)"
    v4=$(qs A "$mx" | grep -E '^[0-9.]+$'); v6=$(qs AAAA "$mx" | grep ':')
    if [[ -z "$v4$v6" ]]; then
      cls=$(classify_target "$mx")
      case "${cls%%|*}" in
        UNREGISTERED|PLATFORM_UNCLAIMED) fnd MAIL-MX-DANGLING high "MX $mx does not resolve — $(describe_class "$cls")";;
        *) fnd MAIL-MX-DANGLING medium "MX $mx has no A/AAAA — $(describe_class "$cls")";;
      esac
    fi
    if [[ "$mx" == *".$D" ]] && is_wild "$mx." "$(live_rows "$mx")"; then
      fnd MAIL-MX-WILDCARD medium "MX $mx resolves only through the wildcard ($WILD_DESC)"
    fi
    [[ -n "$v4" && -z "$v6" ]] && MX_NO6+=("$mx")
    for ip in $v4 $v6; do
      p=$(qs PTR "$(rev_ptr "$ip")" | head -1)
      fwd=""; [[ -n "$p" ]] && fwd=$(qs A "$p"; qs AAAA "$p")
      fc=NO; grep -qxF "$ip" <<<"$fwd" && fc=YES
      [[ "$fc" == NO ]] && FCR_NO+=("$mx/$ip")
      printf '   %-40s PTR: %-45s FCrDNS: %s\n' "$ip" "${p:--}" "$fc"
    done
    tl=$(qs TLSA "_25._tcp.$mx" | tr '\n' ' '); printf '   TLSA _25._tcp: %s\n' "${tl:-(none)}"
    [[ -n "$tl" ]] && echo "$mx" >> raw/tlsa_mx.txt
  done < raw/mx_hosts.txt
  (( ${#FCR_NO[@]} )) && fnd MAIL-MX-FCRDNS low "MX addresses without forward-confirmed reverse DNS: ${FCR_NO[*]}"
  (( ${#MX_NO6[@]} )) && fnd MAIL-MX-NO-IPV6 info "MX hosts without IPv6: ${MX_NO6[*]}"

  sec "SPF (recursive walk, RFC 7208 10-lookup / 2-void-lookup limits)"
  spf_walk "$D" 0 > raw/spf_tree.txt
  cat raw/spf_tree.txt
  echo; echo "DNS-querying mechanisms: $SPF_LOOKUPS (limit 10); void lookups: $SPF_VOID (limit 2)"
  if [[ -s raw/spf_records.txt ]]; then
    case "$SPF_ALL" in
      "+"|"?") fnd MAIL-SPF-ALL high "SPF ends in '${SPF_ALL}all' — any server may send as $D";;
      "~")     fnd MAIL-SPF-SOFTFAIL info "SPF ends in '~all' (softfail) — acceptable only while DMARC enforces$( ((DMARC_ENFORCING)) || echo '; part of the DMARC finding')";;
      "-")     pass MAIL-SPF "SPF ends in '-all'";;
      "")      ((SPF_REDIRECT)) || fnd MAIL-SPF-ALL medium "SPF has no 'all' mechanism and no redirect — result defaults to neutral";;
    esac
    (( SPF_LOOKUPS > 10 )) && fnd MAIL-SPF-LOOKUPS medium "$SPF_LOOKUPS DNS-querying mechanisms (> 10) — SPF PermError"
    (( SPF_VOID > 2 )) && fnd MAIL-SPF-VOID medium "$SPF_VOID void lookups (> 2) — SPF PermError at many receivers"
  fi

  sec "SPF coverage of the mailbox provider (MX)"
  declare -A SEEN=()
  while read -r mx; do
    [[ -z "$mx" || "$mx" == "." ]] && continue
    pv=$(mx_provider "$mx"); [[ -z "$pv" ]] && { echo "   $mx: provider not recognised — check manually"; continue; }
    prov="${pv%%|*}"; tok="${pv#*|}"
    [[ -n "${SEEN[$prov]:-}" ]] && continue; SEEN[$prov]=1
    if grep -qiF "$tok" raw/spf_records.txt; then pass MAIL-SPF-COVERAGE "$prov hosts the mailboxes (MX $mx) and SPF covers it ('$tok')"
    else
      sev=info; ((DMARC_ENFORCING)) && sev=medium
      fnd MAIL-SPF-COVERAGE "$sev" "$prov hosts the mailboxes (MX $mx) but SPF does not include '$tok' — mail sent through $prov fails SPF (confirm the outbound path; inbound-only gateways excepted)"
    fi
  done < raw/mx_hosts.txt

  sec "DMARC"
  if (( NDM == 0 )); then fnd MAIL-DMARC-MISSING high "No DMARC record at _dmarc.$D"
  else
    (( NDM > 1 )) && fnd MAIL-DMARC-MULTIPLE high "$NDM DMARC records — PermError, receivers ignore DMARC entirely"
    echo "$DMARC"
    echo "-- Parsed"
    printf '   p=%s  sp=%s  pct=%s  adkim=%s  aspf=%s\n' "${DP:-?}" "${DSP:-(unset → inherits p)}" "${DPCT:-100 (default)}" "${DADKIM:-r (default)}" "${DASPF:-r (default)}"
    printf '   rua=%s\n   ruf=%s\n' "${DRUA:--}" "${DRUF:--}"
    case "$DP" in
      none|"") fnd MAIL-DMARC-NONE high "DMARC p=${DP:-?} — monitor only; spoofed mail is not blocked";;
      quarantine) pass MAIL-DMARC-ENFORCED "DMARC p=quarantine";;
      reject) pass MAIL-DMARC-ENFORCED "DMARC p=reject"; [[ -z "$DPCT" || "$DPCT" == 100 ]] && pass MAIL-DMARC-REJECT "DMARC p=reject at pct=100";;
    esac
    if [[ "$DP" == none && -z "$DSP" ]]; then fnd MAIL-DMARC-SP info "No sp= tag — subdomains inherit p=none (part of MAIL-DMARC-NONE)"
    elif [[ "$DSP" == none && "$DP" != none ]]; then fnd MAIL-DMARC-SP medium "sp=none is weaker than p=$DP — subdomains are spoofable"; fi
    [[ -n "$DPCT" && "$DPCT" != 100 ]] && fnd MAIL-DMARC-PCT medium "pct=$DPCT — policy applied to only part of failing mail"
    [[ -z "$DRUA" ]] && fnd MAIL-DMARC-RUA low "No rua= — no aggregate reports are collected"
    echo "-- External report destinations (RFC 7489 §7.1 authorization) and deliverability"
    addrs=$(tr ',' '\n' <<<"$DRUA,$DRUF" | sed -nE 's/^[[:space:]]*mailto:([^![:space:]]+).*/\1/Ip' | tr 'A-Z' 'a-z' | sort -u)
    [[ -z "$addrs" ]] && echo "   (none)"
    for addr in $addrs; do
      dom=${addr##*@}
      if [[ -z "$(qs MX "$dom")" && -z "$(qs A "$dom")" ]]; then fnd MAIL-DMARC-RUA-MX low "Report address $addr: domain $dom has no MX/A — reports cannot be delivered"; fi
      if [[ "$dom" == "$D" || "$dom" == *".$D" ]]; then echo "   $addr: same domain — no authorization needed"; continue; fi
      auth=$(qs TXT "$D._report._dmarc.$dom" | txt_join | tr '\n' ' ')
      if grep -qi 'v=DMARC1' <<<"$auth"; then echo "   ok: $addr authorized ($D._report._dmarc.$dom → $auth)"
      else fnd MAIL-DMARC-RUA-AUTH low "$addr NOT authorized — no v=DMARC1 at $D._report._dmarc.$dom; receivers will not send these reports"; fi
    done
  fi

  sec "DKIM"
  printf '_domainkey.%s %s\n' "$D" "$($DIG +noall +comments TXT "_domainkey.$D" @"$R1" | grep -oE 'status: [A-Z]+')"
  grep -vE '^\s*(#|$)' "$REF/dkim-selectors.txt" | sort -u | while read -r s; do echo "$s._domainkey.$D TXT"; done > raw/dkim_batch.txt
  DKZ="._domainkey.$D."
  $DIG +noall +answer @"$R1" -f raw/dkim_batch.txt \
    | awk -v z="$DKZ" '($4=="TXT"||$4=="CNAME") { o=tolower($1); if (substr(o, length(o)-length(z)+1)==z) print }' > raw/dkim_found.txt
  if [[ -s raw/dkim_found.txt ]]; then
    while read -r owner; do
      cn=$(awk -v o="$owner" 'tolower($1)==o && $4=="CNAME"{print $5; exit}' raw/dkim_found.txt)
      val=$(qs TXT "$owner" | grep '"' | txt_join | tr -d '\n')
      sel="${owner%%._domainkey*}"
      echo "-- $sel${cn:+ (CNAME → $cn)}: $val" | cut -c1-220
      key=$(sed -nE 's/.*p=([A-Za-z0-9+\/=]+).*/\1/p' <<<"${val// /}")
      if grep -qi 'k=ed25519' <<<"$val"; then echo "   key: ED25519"; pass MAIL-DKIM "DKIM selector $sel uses Ed25519"
      elif [[ -n "$key" ]]; then
        bits=$(printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$(fold -w64 <<<"$key")" \
               | openssl pkey -pubin -noout -text 2>/dev/null | head -1 | grep -oE '[0-9]+')
        echo "   key: ${bits:-unparseable} bit"
        if [[ -n "$bits" ]]; then
          if (( bits < 1024 )); then fnd MAIL-DKIM-WEAK high "DKIM selector $sel uses a $bits-bit RSA key"
          elif (( bits < 2048 )); then fnd MAIL-DKIM-WEAK medium "DKIM selector $sel uses a $bits-bit RSA key${cn:+ (via CNAME to $cn)}"
          else pass MAIL-DKIM "DKIM selector $sel uses a $bits-bit RSA key"; fi
        fi
      elif grep -q 'p=;' <<<"${val// /};"; then echo "   key: REVOKED (empty p=)"; fi
    done < <(awk '{print tolower($1)}' raw/dkim_found.txt | sort -u)
  else
    echo "No DKIM keys found for the $(wc -l < raw/dkim_batch.txt) common selectors tried"
    fnd MAIL-DKIM-NONE info "No DKIM key found among common selectors (selectors are not enumerable — absence is not proof)"
  fi

  sec "MTA-STS"
  MS_TXT=$(qs TXT "_mta-sts.$D" | txt_join)
  printf '_mta-sts TXT: %s\n' "${MS_TXT:-(none)}"
  MH="mta-sts.$D"; MH_ROWS=$(live_rows "$MH"); POLICY=""
  if [[ -z "$MH_ROWS" ]]; then echo "-- $MH does not resolve"
  else
    MH_WILD=0; is_wild "$MH." "$MH_ROWS" && MH_WILD=1
    ((MH_WILD)) && echo "-- $MH resolves ONLY via the wildcard ($WILD_DESC) — no dedicated policy host"
    MIP=$(awk '$2=="A"{print $3; exit}' <<<"$MH_ROWS")
    if [[ -n "$MIP" ]] && ! tcp_open "$MIP" 443; then
      echo "-- $MH ($MIP): TCP/443 not reachable — policy file cannot be fetched"
    elif [[ -n "$MS_TXT" || $MH_WILD -eq 0 ]]; then
      echo "-- policy https://$MH/.well-known/mta-sts.txt"
      POLICY=$(curl -sS --max-time 15 "https://$MH/.well-known/mta-sts.txt" 2>&1 | head -12); echo "$POLICY"
    else echo "-- policy fetch skipped (no _mta-sts record and host is only a wildcard match)"; fi
  fi
  if [[ -z "$MS_TXT" ]]; then fnd MAIL-MTASTS-MISSING medium "No MTA-STS (_mta-sts TXT absent) — inbound SMTP TLS can be downgraded"
  elif grep -qiE '^mode:[[:space:]]*enforce' <<<"$POLICY"; then pass MAIL-MTASTS-ENFORCE "MTA-STS policy mode: enforce"
  elif grep -qiE '^mode:[[:space:]]*(testing|none)' <<<"$POLICY"; then fnd MAIL-MTASTS-MODE low "MTA-STS policy mode is $(grep -ioE '^mode:[[:space:]]*[a-z]+' <<<"$POLICY" | awk '{print $NF}')"
  else fnd MAIL-MTASTS-BROKEN medium "_mta-sts TXT is published but the policy file is not retrievable/valid"; fi

  sec "TLS-RPT";  r=$(qs TXT "_smtp._tls.$D" | txt_join); echo "${r:-(none)}"
  [[ -z "$r" ]] && fnd MAIL-TLSRPT-MISSING low "No TLS-RPT (_smtp._tls) record" || pass MAIL-TLSRPT "TLS-RPT published"

  sec "BIMI"
  r=$(qs TXT "default._bimi.$D" | txt_join); echo "${r:-(none)}"
  if [[ -n "$r" ]]; then
    BL=$(sed -nE 's/.*[[:space:];]l=([^;[:space:]]+).*/\1/p' <<<";$r"); BA=$(sed -nE 's/.*[[:space:];]a=([^;[:space:]]+).*/\1/p' <<<";$r")
    if [[ -n "$BL" ]]; then
      o=$(curl -sS -o /dev/null --max-time 15 -w '%{http_code} %{content_type}' "$BL" 2>&1); echo "-- logo $BL → $o"
      [[ "$o" == 200* ]] || fnd MAIL-BIMI low "BIMI logo URL not retrievable ($o)"
    fi
    if [[ -n "$BA" ]]; then
      vmc=$(curl -sS --max-time 15 "$BA" 2>/dev/null | openssl x509 -noout -subject -issuer -enddate 2>&1); echo "-- VMC $BA"; sed 's/^/   /' <<<"$vmc"
      end=$(sed -n 's/^notAfter=//p' <<<"$vmc")
      if [[ -z "$end" ]]; then fnd MAIL-BIMI low "BIMI VMC certificate not retrievable/parseable"
      elif (( $(date -d "$end" +%s 2>/dev/null || echo 0) < $(date +%s) )); then fnd MAIL-BIMI low "BIMI VMC certificate expired ($end)"; fi
    fi
    fnd MAIL-BIMI-PRESENT info "BIMI published${BA:+ with a VMC}"
  fi

  sec "DANE (TLSA on MX)"
  if [[ -s raw/tlsa_mx.txt ]]; then
    ((DNSSEC_SIGNED)) && pass MAIL-DANE "TLSA published for: $(tr '\n' ' ' < raw/tlsa_mx.txt)" \
      || fnd MAIL-DANE medium "TLSA published but the zone is unsigned — DANE is ignored without DNSSEC"
  else fnd MAIL-DANE info "No TLSA records on MX hosts (DANE requires DNSSEC)"; fi

  sec "Mail-related SRV"
  for s in _autodiscover._tcp _submission._tcp _submissions._tcp _imap._tcp _imaps._tcp _pop3._tcp _pop3s._tcp \
           _caldav._tcp _caldavs._tcp _carddav._tcp _carddavs._tcp _sip._tls _sipfederationtls._tcp; do
    r=$(qs SRV "$s.$D" | tr '\n' ' '); [[ -n "$r" ]] && printf '%-24s %s\n' "$s" "$r"
  done

  sec "SMTP STARTTLS (port 25: one greeting read + one TLS handshake per MX)"
  UNTESTED=()
  while read -r mx; do
    [[ -z "$mx" || "$mx" == "." ]] && continue
    echo "-- $mx:25"
    banner=$(timeout 15 bash -c 'exec 3<>"/dev/tcp/$0/25" || exit 7; IFS= read -r -t 12 l <&3; printf "%s" "$l"; printf "QUIT\r\n" >&3' "$mx" 2>/dev/null | tr -d '\r')
    rc=$?
    if [[ -z "$banner" ]]; then
      if (( rc == 0 )); then echo "   connected, but no SMTP greeting (session dropped) — MX likely filters this source IP; STARTTLS not assessable from here"
      else echo "   TCP/25 connect failed or timed out (rc=$rc) — filtered from this source; STARTTLS not assessable from here"; fi
      UNTESTED+=("$mx"); continue
    fi
    echo "   greeting: ${banner:0:120}"
    if [[ "$banner" != 220* ]]; then echo "   MX refused the session with a non-220 greeting — STARTTLS not assessable from here"; UNTESTED+=("$mx"); continue; fi
    out=$(timeout 25 openssl s_client -starttls smtp -connect "$mx:25" -servername "$mx" -verify_hostname "$mx" -brief </dev/null 2>&1)
    if grep -q 'Protocol version' <<<"$out"; then
      grep -E 'CONNECTION ESTABLISHED|Protocol version|Ciphersuite|Peer certificate|Verification|verify error|Verify return code' <<<"$out" | sed 's/^/   /'
      grep -qE 'Protocol version: (TLSv1(\.1)?|SSLv3)$' <<<"$out" && fnd MAIL-STARTTLS-PROTO medium "$mx negotiates an obsolete TLS version"
      if grep -qiE 'verify error|Verification error' <<<"$out"; then
        sev=low; grep -qiE '^mode:[[:space:]]*enforce' <<<"$POLICY" && sev=medium
        fnd MAIL-STARTTLS-CERT "$sev" "$mx presents a certificate that does not verify for its name"
      else pass MAIL-STARTTLS "$mx offers STARTTLS with a valid certificate"; fi
    elif grep -q "Didn't find STARTTLS" <<<"$out"; then
      fnd MAIL-STARTTLS high "$mx does not advertise STARTTLS (or closed the session after EHLO)"
    else echo "   handshake failed:"; head -4 <<<"$out" | sed 's/^/   /'; UNTESTED+=("$mx"); fi
  done < raw/mx_hosts.txt
  (( ${#UNTESTED[@]} )) && fnd MAIL-STARTTLS-UNTESTED info "STARTTLS not assessable from this host for: ${UNTESTED[*]} (limitation, not a finding about the domain)"

  if (( NULLMX )) || [[ ! -s raw/mx_hosts.txt ]]; then
    [[ "$SPF_ALL" == "-" && "$DP" == reject ]] && pass MAIL-PARKED "Non-mail domain locked down (null MX / -all / DMARC reject)" \
      || fnd MAIL-PARKED medium "Domain $( ((NULLMX)) && echo 'has a null MX' || echo 'publishes no MX (mail falls back to the A record)') but is not locked down — publish null MX (0 .), 'v=spf1 -all' and DMARC p=reject"
  fi
} > 06-email.txt

# ---------- 07 subdomains ----------
log "Subdomain discovery"
SECT=07-subdomains.txt
ct_fetch() {  # → raw/ct_names.txt, raw/ct_issuers.tsv (not_before<TAB>issuer); echoes source used
  : > raw/ct_names.txt; : > raw/ct_issuers.tsv
  if curl -sS --max-time 45 "https://crt.sh/?q=%25.$D&output=json" -o raw/crtsh.json 2>/dev/null && jq -e 'type=="array"' raw/crtsh.json >/dev/null 2>&1 \
     || { sleep 3; curl -sS --max-time 45 "https://crt.sh/?q=%25.$D&output=json" -o raw/crtsh.json 2>/dev/null && jq -e 'type=="array"' raw/crtsh.json >/dev/null 2>&1; }; then
    jq -r '.[].name_value' raw/crtsh.json | tr 'A-Z' 'a-z' | sort -u > raw/ct_names.txt
    jq -r '.[] | [.not_before, ((.issuer_name | (try capture("O=(?<o>\"[^\"]*\"|[^,]*)").o catch "?")) + " | " + (.issuer_name | (try capture("CN=(?<c>[^,]*)").c catch "?")))] | @tsv' raw/crtsh.json > raw/ct_issuers.tsv
    echo "crt.sh ($(jq length raw/crtsh.json) certificates)"; return 0
  fi
  local after="" page=0 n
  : > raw/certspotter.jsonl
  while (( page < 10 )); do
    curl -sS --max-time 30 "https://api.certspotter.com/v1/issuances?domain=$D&include_subdomains=true&expand=dns_names&expand=issuer${after:+&after=$after}" -o raw/certspotter.page.json 2>/dev/null || break
    jq -e 'type=="array"' raw/certspotter.page.json >/dev/null 2>&1 || break
    n=$(jq length raw/certspotter.page.json); (( n == 0 )) && break
    jq -c '.[]' raw/certspotter.page.json >> raw/certspotter.jsonl
    after=$(jq -r '.[-1].id' raw/certspotter.page.json); page=$((page+1))
  done
  rm -f raw/certspotter.page.json
  if [[ -s raw/certspotter.jsonl ]]; then
    jq -r '.dns_names[]' raw/certspotter.jsonl | tr 'A-Z' 'a-z' | sort -u > raw/ct_names.txt
    jq -r '[.not_before, ((.issuer.friendly_name // "?") + " | " + ((.issuer.name // "") | (try capture("CN=(?<c>[^,]*)").c catch "?")))] | @tsv' raw/certspotter.jsonl > raw/ct_issuers.tsv
    echo "certspotter fallback ($(grep -c . raw/certspotter.jsonl) issuances; crt.sh unavailable)"; return 0
  fi
  return 1
}
{
  sec "Wildcard test"
  if [[ -n "$WILD_SIG" ]]; then
    for i in 1 2; do r=$(rand).$D; printf '   %-40s A: %s  AAAA: %s  MX: %s  TXT: %s\n' "$r" "$(qs A "$r" | tr '\n' ' ')" "$(qs AAAA "$r" | tr '\n' ' ')" "$(qs MX "$r" | tr '\n' ' ')" "$(qs TXT "$r" | tr '\n' ' ' | cut -c1-60)"; done
    fnd ZONE-WILDCARD medium "Wildcard record *.$D answers every name → $WILD_DESC (masks typos/retired names; confirm whether intentional)"
    echo "   Names below that return exactly this answer are tagged as wildcard matches, not real services."
  else
    pass ZONE-WILDCARD "No wildcard at *.$D"
  fi

  sec "Certificate Transparency"
  CT_SRC="unavailable"
  if CT_SRC=$(ct_fetch); then
    echo "Source: $CT_SRC; unique names: $(wc -l < raw/ct_names.txt)"
    echo "First/last notBefore: $(cut -f1 raw/ct_issuers.tsv | sort | sed -n '1p;$p' | tr '\n' ' ')"
    echo "Issuers (all time):"; cut -f2 raw/ct_issuers.tsv | sort | uniq -c | sort -rn | head -15
    echo "Issuers (last 365 days):"
    awk -F'\t' -v c="$(date -u -d '365 days ago' +%Y-%m-%d)" '$1>=c{print $2}' raw/ct_issuers.tsv | sort | uniq -c | sort -rn | head -15 | tee raw/ct_issuers_recent.txt
    echo "Names:"; sed 's/^/  /' raw/ct_names.txt | head -300
  else
    CT_SRC="unavailable"
    echo "crt.sh and certspotter both unavailable — CT enumeration skipped"
    fnd SUB-CT-UNAVAILABLE info "Certificate Transparency sources unavailable during this run (limitation — re-run later)"
    : > raw/ct_issuers_recent.txt
  fi

  sec "Resolution of wordlist + CT names (A / AAAA / CNAME via $R1)"
  { grep -vE '^\s*(#|$)' "$REF/subdomains.txt" | sed "s/\$/.$D/"; grep -v '^\*' raw/ct_names.txt; echo "$D"; } \
    | tr 'A-Z' 'a-z' | grep -E "(^|\.)${D//./\\.}$" | sort -u > raw/hosts_to_check.txt
  while read -r h; do printf '%s A\n%s AAAA\n%s CNAME\n' "$h" "$h" "$h"; done < raw/hosts_to_check.txt > raw/sub_batch.txt
  $DIG +noall +answer @"$R1" -f raw/sub_batch.txt | awk '$4~/^(A|AAAA|CNAME)$/{print tolower($1), $4, tolower($5)}' | sort -u > raw/sub_found.txt
  awk -v d="$D." -v z=".$D." '$1==d || (length($1)>length(z) && substr($1,length($1)-length(z)+1)==z){print $1}' raw/sub_found.txt | sort -u > raw/sub_owners.txt
  : > raw/sub_explicit.txt; : > raw/sub_wildcard.txt
  SUBROWS=$(cat raw/sub_found.txt)
  while read -r o; do
    if is_wild "$o" "$SUBROWS"; then echo "$o" >> raw/sub_wildcard.txt; else echo "$o" >> raw/sub_explicit.txt; fi
  done < raw/sub_owners.txt
  echo "Checked $(wc -l < raw/hosts_to_check.txt) names: $(wc -l < raw/sub_explicit.txt) explicit, $(wc -l < raw/sub_wildcard.txt) answered only by the wildcard"

  sec "Explicit records (answer differs from the wildcard) + CNAME chains"
  awk -v z=".$D." -v d="$D." 'NR==FNR{e[$1]=1; next}
       { inz = ($1==d || (length($1)>length(z) && substr($1,length($1)-length(z)+1)==z)) }
       (inz && ($1 in e)) || !inz' raw/sub_explicit.txt raw/sub_found.txt | column -t 2>/dev/null

  sec "Wildcard matches ($(wc -l < raw/sub_wildcard.txt)) — NOT evidence of real services"
  if [[ -s raw/sub_wildcard.txt ]]; then
    echo "(names marked [CT] appear in certificate logs, so they may be real hosts that share the wildcard's IP)"
    sed 's/\.$//' raw/sub_wildcard.txt | while read -r n; do
      if grep -qxF "$n" raw/ct_names.txt; then printf '%s[CT] ' "${n%.$D}"; else printf '%s ' "${n%.$D}"; fi
    done | fold -s -w 150; echo
  else echo "(none)"; fi

  sec "Wildcards below the apex (parents of CT / explicit names)"
  { sed -n 's/^\*\.//p' raw/ct_names.txt; sed 's/\.$//' raw/sub_explicit.txt | awk -F. -v n="$(awk -F. '{print NF}' <<<"$D")" 'NF>n+1{sub(/^[^.]*\./,""); print}'; } \
    | grep -E "\.${D//./\\.}$" | sort -u | head -50 > raw/sub_parents.txt
  SUBW=()
  while read -r par; do
    rr=$(live_rows "$(rand).$par"); [[ -n "$rr" ]] && { SUBW+=("*.$par"); echo "   *.$par → $(awk '{print $2, $3}' <<<"$rr" | tr '\n' ' ')"; }
  done < raw/sub_parents.txt
  [[ -s raw/sub_parents.txt ]] || echo "(no deeper parents to test)"
  (( ${#SUBW[@]} )) && fnd ZONE-WILDCARD-SUB medium "Wildcards below the apex: ${SUBW[*]}"

  sec "Exposure checks on explicit names"
  INTERNAL=$(awk -v z=".$D." '($2=="A"||$2=="AAAA") && substr($1,length($1)-length(z)+1)==z && ($3~/^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)/ || $3~/^(fc|fd|fe80|::1$)/){print $1"="$3}' raw/sub_found.txt | tr '\n' ' ')
  [[ -n "$INTERNAL" ]] && fnd SUB-INTERNAL-IP low "Private / internal addresses published in public DNS: $INTERNAL"
  EXPL=$(sed 's/\.$//' raw/sub_explicit.txt | grep -v -xF -e "$D" -e "www.$D" | sed "s/\.${D//./\\.}\$//")
  STG=$(grep -iE '(^|[.-])(stag(e|ing)?|dev|test|qa|uat|preprod|sandbox|demo|grafana|kibana|prometheus|loki|mimir|tempo|jaeger|zipkin|argus|temporal|kong|airflow|elastic|consul|vault|internal|admin-?api)([.-]|[0-9]|$)' <<<"$EXPL" | tr '\n' ' ')
  [[ -n "$STG" ]] && fnd SUB-CT-EXPOSURE low "Staging / observability / internal-service names are public (CT + DNS): $STG"
  ADM=$(grep -iE '^(cpanel|whm|webdisk|plesk|jenkins|phpmyadmin|pma|vpn|rdp|remote|citrix|owa|grafana|kibana|prometheus|portainer|rancher|argocd|gitlab|jira|confluence)(\.|$)' <<<"$EXPL" | tr '\n' ' ')
  [[ -n "$ADM" ]] && fnd SUB-ADMIN-SURFACE low "Admin / remote-access surfaces publicly named (explicit records, not wildcard matches): $ADM"

  sec "CNAME targets — dangling / takeover-prone check"
  : > raw/takeover_candidates.txt
  while read -r owner tgt; do
    cls=$(classify_target "$tgt")
    printf '%-40s -> %-50s %s\n' "$owner" "$tgt" "$(describe_class "$cls")"
    [[ "$owner" == *".$D." || "$owner" == "$D." ]] || continue
    case "${cls%%|*}" in
      UNREGISTERED|PLATFORM_UNCLAIMED) fnd SUB-DANGLING-CNAME high "${owner%.} → ${tgt%.}: $(describe_class "$cls")";;
      STALE)        fnd SUB-STALE-CNAME low "${owner%.} → ${tgt%.}: $(describe_class "$cls")";;
      UNRESOLVABLE) fnd SUB-CNAME-UNRESOLVABLE medium "${owner%.} → ${tgt%.}: $(describe_class "$cls")";;
      OK)           echo "${owner%.}" >> raw/takeover_candidates.txt;;
    esac
  done < <(awk '$2=="CNAME"{print $1, $3}' raw/sub_found.txt | sort -u)

  sec "Takeover HTTP fingerprints (one GET per CNAME owner on a takeover-prone chain)"
  TFP=0
  while read -r owner; do
    chain=""; cur="$owner."
    for _ in 1 2 3 4 5 6 7 8; do nx=$(awk -v o="$cur" '$1==o && $2=="CNAME"{print $3; exit}' raw/sub_found.txt); [[ -z "$nx" ]] && break; chain+="${nx%.} "; cur="$nx"; done
    matches=$(while IFS=$'\t' read -r suf rx svc; do
                [[ -z "$suf" || "$suf" == \#* ]] && continue
                for c in $chain; do [[ "$c" == *".$suf" || "$c" == "$suf" ]] && { printf '%s\t%s\n' "$rx" "$svc"; break; }; done
              done < "$REF/takeover-http-fingerprints.txt")
    [[ -z "$matches" ]] && continue
    TFP=$((TFP+1))
    body=$(curl -sS -k -L --max-redirs 3 --max-time 12 "https://$owner/" 2>/dev/null | head -c 65536)
    [[ -z "$body" ]] && body=$(curl -sS -L --max-redirs 3 --max-time 12 "http://$owner/" 2>/dev/null | head -c 65536)
    hit=""
    while IFS=$'\t' read -r rx svc; do grep -qE "$rx" <<<"$body" && hit="$svc"; done <<<"$matches"
    if [[ -n "$hit" ]]; then fnd SUB-TAKEOVER-FINGERPRINT high "$owner (chain: $chain) returns the '$hit' unclaimed-resource page — takeover candidate, verify manually"
    else echo "   $owner (chain: $chain): no unclaimed-resource fingerprint"; fi
  done < raw/takeover_candidates.txt
  (( TFP == 0 )) && echo "(no explicit CNAME chain ends on a fingerprinted platform)"

  sec "Delegated subdomains — dangling / lame NS check (referrals from $FIRST_NS_IP)"
  grep -vxF "$D" raw/hosts_to_check.txt | sed 's/$/ NS/' > raw/ns_batch.txt
  : > raw/sub_delegations.txt
  [[ -n "$FIRST_NS_IP" ]] && $DIG +norec +noall +authority +answer @"$FIRST_NS_IP" -f raw/ns_batch.txt 2>/dev/null \
    | awk -v d="$D." '$4=="NS" && tolower($1)!=d {print tolower($1), tolower($5)}' | sort -u > raw/sub_delegations.txt
  if [[ ! -s raw/sub_delegations.txt ]]; then echo "(no delegated subdomains among the names checked)"
  else
    while read -r child; do
      nss=$(awk -v c="$child" '$1==c{print $2}' raw/sub_delegations.txt)
      echo "-- $child delegated to: $(tr '\n' ' ' <<<"$nss")"
      total=0; lame=0; ss=0; unreg=""
      for ns in $nss; do
        total=$((total+1)); ips=$(qs A "$ns" | grep -E '^[0-9.]+$')
        if [[ -z "$ips" ]]; then
          cls=$(classify_target "$ns"); echo "   $ns: no address — $(describe_class "$cls")"; lame=$((lame+1))
          [[ "${cls%%|*}" == UNREGISTERED || "${cls%%|*}" == PLATFORM_UNCLAIMED ]] && unreg+="$ns "
          continue
        fi
        ip=$(head -1 <<<"$ips")
        o=$($DIG +norec +noall +comments "$child" SOA @"$ip" 2>&1); st=$(grep -oE 'status: [A-Z]+' <<<"$o" | head -1); st=${st#status: }
        aa=no; grep -qE 'flags:[^;]* aa' <<<"$o" && aa=yes
        echo "   $ns ($ip): ${st:-no answer} aa=$aa"
        if [[ "$st" != NOERROR || "$aa" != yes ]]; then lame=$((lame+1)); selfservice_dns "$ns" && ss=1; fi
      done
      if [[ -n "$unreg" ]]; then fnd SUB-DANGLING-NS high "${child%.} is delegated to nameserver(s) in an unregistered/unclaimed domain: $unreg — anyone can take over the subdomain"
      elif (( lame == total && ss )); then fnd SUB-DANGLING-NS high "${child%.}: every delegated nameserver is lame and the provider lets anyone create hosted zones — NS takeover candidate"
      elif (( lame == total )); then fnd SUB-LAME-DELEGATION medium "${child%.}: every delegated nameserver is lame (broken delegation; takeover possible if the provider allows self-service zones)"
      elif (( lame > 0 )); then fnd SUB-LAME-DELEGATION low "${child%.}: $lame of $total delegated nameservers are lame"
      else echo "   ok: delegation healthy"; fi
    done < <(awk '{print $1}' raw/sub_delegations.txt | sort -u)
  fi
} > 07-subdomains.txt

# ---------- 08 IP intel ----------
log "IP intelligence"
SECT=08-ip-intel.txt
WEB_IPS=$( { qs A "$D"; qs AAAA "$D"; qs A "www.$D"; qs AAAA "www.$D"; } | grep -E "$IPRE" | sort -uV)
MX_IPS=$(while read -r mx; do [[ -z "$mx" || "$mx" == "." ]] && continue; qs A "$mx"; qs AAAA "$mx"; done < raw/mx_hosts.txt | grep -E "$IPRE" | sort -uV)
{
  awk '{print $2}' raw/ns_targets.txt
  awk '$2=="A"||$2=="AAAA"{print $3}' raw/sub_found.txt
  printf '%s\n' "$WEB_IPS" "$MX_IPS"
  grep -E '^[0-9.]+(/32)?$' raw/spf_ip4.txt | sed 's#/32##'
} | grep -E "$IPRE" | sort -uV > raw/ips.txt
{
  sec "Role map"
  echo "NS : $(awk '{print $2}' raw/ns_targets.txt | sort -u | tr '\n' ' ')"
  echo "WEB: $(tr '\n' ' ' <<<"$WEB_IPS")  (apex + www)"
  [[ -n "$WILD_SIG" ]] && echo "WILDCARD: $WILD_DESC"
  echo "MX : $(tr '\n' ' ' <<<"$MX_IPS")"
  echo "SPF: $(sort -u raw/spf_ip4.txt | tr '\n' ' ')"
  sec "Per-IP: PTR / forward-confirmed / ASN | prefix | country | registry | date | AS name"
  : > raw/ip_asn.txt
  while read -r ip; do
    p=$(qs PTR "$(rev_ptr "$ip")" | head -1)
    fwd=""; [[ -n "$p" ]] && fwd=$(qs A "$p"; qs AAAA "$p")
    fc=NO; grep -qxF "$ip" <<<"$fwd" && fc=YES
    al=$(asn_line "$ip"); echo "$ip $(awk '{print $1}' <<<"$al")" >> raw/ip_asn.txt
    printf '%-40s PTR: %-45s FCrDNS: %-3s | %s\n' "$ip" "${p:--}" "$fc" "$al"
  done < raw/ips.txt

  sec "Infrastructure checks"
  shared=$(comm -12 <(awk '{print $2}' raw/ns_targets.txt | sort -u) <(printf '%s\n' "$WEB_IPS" "$MX_IPS" | grep . | sort -u))
  [[ -n "$shared" ]] && fnd INFRA-SPOF medium "Nameserver IPs are also web/MX hosts (single point of failure): $(tr '\n' ' ' <<<"$shared")"
  wm=$(comm -12 <(grep . <<<"$WEB_IPS" | sort -u) <(grep . <<<"$MX_IPS" | sort -u))
  [[ -n "$wm" ]] && fnd INFRA-SPOF medium "Web and MX share IPs: $(tr '\n' ' ' <<<"$wm")"
  NSASN=$(awk 'NR==FNR{n[$2]=1; next} ($1 in n){print $2}' raw/ns_targets.txt raw/ip_asn.txt | grep -E '^[0-9]+$' | sort -u)
  NNSASN=$(grep -c . <<<"$NSASN")
  if (( NNSASN == 1 )); then fnd NS-DIVERSITY-ASN medium "All nameservers are in one ASN (AS$NSASN) — provider single point of failure"
  elif (( NNSASN > 1 )); then pass NS-DIVERSITY-ASN "Nameservers span $NNSASN ASNs"; fi
  [[ -n "$WEB_IPS" ]] && ! grep -q ':' <<<"$WEB_IPS" && fnd WEB-NO-IPV6 info "Web (apex/www) has no IPv6 address"
} > 08-ip-intel.txt

# ---------- 09 web/TLS ----------
log "Web / TLS"
SECT=09-web-tls.txt
{
  DEAD_IPS=""
  for h in "$D" "www.$D"; do
    sec "$h"
    v4=$(qs A "$h" | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$'); v6=$(qs AAAA "$h" | grep ':')
    if [[ -z "$v4$v6" ]]; then echo "(does not resolve)"; continue; fi
    [[ "$h" != "$D" ]] && is_wild "$h." "$(live_rows "$h")" && echo "note: $h resolves only via the wildcard"
    echo "-- TCP reachability (single 5 s connect per IP/port)"
    any80=0; any443=0
    for ip in $v4 $( ((HAVE_V6)) && echo "$v6"); do
      o80=closed; o443=closed
      tcp_open "$ip" 80 && { o80=open; any80=1; }
      tcp_open "$ip" 443 && { o443=open; any443=1; }
      printf '   %-40s 80/tcp: %-6s 443/tcp: %s\n' "$ip" "$o80" "$o443"
    done
    ((HAVE_V6)) || [[ -z "$v6" ]] || echo "   (IPv6 addresses not tested — no IPv6 egress: $(tr '\n' ' ' <<<"$v6"))"
    if (( !any80 && !any443 )); then
      for ip in $v4; do echo "   $ip owner: $(asn_line "$ip")   PTR: $(qs PTR "$(rev_ptr "$ip")" | head -1)"; done
      if [[ -n "$DEAD_IPS" && "$DEAD_IPS" == "$(sort -u <<<"$v4")" ]]; then echo "!! same unreachable address(es) as $D — covered by the WEB-UNREACHABLE finding above"
      else fnd WEB-UNREACHABLE medium "$h: web origin unreachable on 80 and 443 ($(tr '\n' ' ' <<<"$v4" | sed 's/ $//')) — possible stale A record; if the provider released the IP, whoever receives it serves this name$([[ "$h" == "$D" ]] && echo " (and www.$D if it points here)")"; fi
      DEAD_IPS=$(sort -u <<<"$v4")
      echo "   (certificate, redirect and header checks skipped)"
      continue
    fi
    if (( any443 )); then
      echo "-- certificate (443)"
      cert=$(echo | timeout 20 openssl s_client -connect "$h:443" -servername "$h" 2>/dev/null | openssl x509 -noout -subject -issuer -enddate -ext subjectAltName 2>&1)
      sed 's/^/   /' <<<"$cert"
      vr=$(echo | timeout 20 openssl s_client -connect "$h:443" -servername "$h" -verify_hostname "$h" 2>&1 | grep -E 'Verify return code|Protocol *:')
      sed 's/^/   /' <<<"$vr"
      code=$(grep -oE 'Verify return code: [0-9]+' <<<"$vr" | head -1 | grep -oE '[0-9]+$')
      end=$(sed -n 's/^notAfter=//p' <<<"$cert")
      cdays=""; [[ -n "$end" ]] && cdays=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
      if [[ "${code:-x}" != 0 ]]; then fnd WEB-CERT medium "$h: certificate does not verify ($(grep -oE 'Verify return code: .*' <<<"$vr" | head -1))"
      elif [[ -n "$cdays" ]] && (( cdays < 14 )); then fnd WEB-CERT medium "$h: certificate expires in $cdays days"
      else pass WEB-CERT "$h: valid certificate (${cdays:-?} days left)"; fi
      echo "-- https:// response headers (security-relevant)"
      hdr=$(curl -sSI --max-time 15 "https://$h/" 2>&1)
      grep -iE '^(HTTP/|strict-transport-security|content-security-policy|x-frame-options|x-content-type-options|referrer-policy|permissions-policy|server|x-powered-by|location):|^curl' <<<"$hdr" | sed 's/^/   /'
      hsts=$(grep -i '^strict-transport-security:' <<<"$hdr" | head -1)
      if [[ -z "$hsts" ]]; then fnd WEB-HSTS low "$h: no Strict-Transport-Security header"
      else
        ma=$(grep -oiE 'max-age=[0-9]+' <<<"$hsts" | grep -oE '[0-9]+')
        if (( ${ma:-0} < 15552000 )); then fnd WEB-HSTS low "$h: HSTS max-age=${ma:-0} (< 15552000)"
        else pass WEB-HSTS "$h: HSTS max-age=$ma$(grep -qi includesubdomains <<<"$hsts" && echo ' includeSubDomains')"; fi
      fi
      bn=$(grep -iE '^(server|x-powered-by):.*[0-9]' <<<"$hdr" | tr -d '\r' | tr '\n' ' ')
      [[ -n "$bn" ]] && fnd WEB-BANNER low "$h: version-revealing banner: $bn"
    else echo "-- 443 closed on every IP — TLS / HSTS checks skipped"; fnd WEB-CERT medium "$h: no HTTPS service (443 closed) while HTTP answers"; fi
    if (( any80 )); then
      echo "-- http:// redirect"
      rd=$(curl -sS -o /dev/null --max-time 15 -w '%{http_code} %{redirect_url}' "http://$h/" 2>&1); echo "   $rd"
      [[ "$rd" =~ ^30[1278]\ https:// ]] && pass WEB-REDIRECT "$h: HTTP redirects to HTTPS ($rd)" || fnd WEB-REDIRECT low "$h: HTTP does not redirect to HTTPS ($rd)"
    else echo "-- 80 closed on every IP — redirect check skipped"; fi
  done

  sec "HSTS preload status"
  hp=$(curl -sS --max-time 15 "https://hstspreload.org/api/v2/status?domain=$D" 2>&1); echo "$hp"
  case "$(jq -r '.status // empty' <<<"$hp" 2>/dev/null)" in
    preloaded) echo "→ preloaded in browsers";; pending) echo "→ submitted, pending inclusion";;
    unknown|"") echo "→ NOT preloaded (status 'unknown' means the domain has never been submitted)";;
    *) echo "→ $(jq -r .status <<<"$hp")";;
  esac

  sec "CAA (apex; absence = any CA may issue)"
  $DIG +noall +answer CAA "$D" @"$R1"
  CAA=$(qs CAA "$D")
  if [[ -z "$CAA" ]]; then
    fnd ZONE-CAA-MISSING medium "No CAA record — any public CA may issue certificates for $D"
  else
    ALLOWED=$(awk '$2=="issue"||$2=="issuewild"{v=$3; gsub(/"/,"",v); sub(/;.*/,"",v); gsub(/[[:space:]]/,"",v); if(v!="") print tolower(v)}' <<<"$CAA" | sort -u)
    echo "Authorized CA domains: $(tr '\n' ' ' <<<"${ALLOWED:-(none — issuance forbidden)}")"
    grep -q 'iodef' <<<"$CAA" || fnd ZONE-CAA-IODEF info "CAA has no iodef (no violation reporting address)"
    BAD=""; UNK=""
    while read -r cnt issuer; do
      [[ -z "$issuer" ]] && continue
      doms=$(ca_caa "$issuer")
      if [[ -z "$doms" ]]; then UNK+="$issuer; "; continue; fi
      ok=0; for dd in $doms; do grep -qxF "$dd" <<<"$ALLOWED" && ok=1; done
      (( ok )) || BAD+="$issuer (×$cnt, needs one of: $doms); "
    done < raw/ct_issuers_recent.txt
    [[ -n "$UNK" ]] && echo "Issuers with no known CAA mapping (check manually): $UNK"
    if [[ -n "$BAD" ]]; then fnd ZONE-CAA-MISMATCH medium "Certificates issued in the last 365 days by CAs NOT authorized in CAA: $BAD"
    else pass ZONE-CAA "CAA present and consistent with recent CT issuers"; fi
  fi
} > 09-web-tls.txt

# ---------- findings.json / summary.json / diff ----------
FINISHED=$(date -u +%FT%TZ)
echo "Finished: $FINISHED" >> 00-meta.txt
jq -s --arg d "$D" --arg s "$STARTED" --arg f "$FINISHED" \
  '{domain:$d, started:$s, finished:$f,
    counts:{high:([.[]|select(.status=="fail" and .severity=="high")]|length),
            medium:([.[]|select(.status=="fail" and .severity=="medium")]|length),
            low:([.[]|select(.status=="fail" and .severity=="low")]|length),
            info:([.[]|select(.status=="fail" and .severity=="info")]|length),
            pass:([.[]|select(.status=="pass")]|length)},
    findings:.}' raw/findings.jsonl > findings.json
lines() { [[ -s "$1" ]] && grep . "$1" | jq -R . | jq -s . || echo '[]'; }
jq -n --arg d "$D" --arg run "$FINISHED" --arg exp "$EXP" --arg days "$DAYS" \
      --arg dmarc "$DREC" --arg spf "$(head -1 raw/spf_records.txt 2>/dev/null | sed 's/^[^:]*: //')" \
      --arg wild "${WILD_DESC:-}" --arg ct_source "$(awk '{print $1}' <<<"${CT_SRC:-unavailable}")" --arg caa "$(qs CAA "$D" | sort | tr '\n' ';')" \
      --argjson ns "$(lines raw/child_ns.txt)" --argjson mx "$(lines raw/mx_hosts.txt)" \
      --argjson explicit "$(sed 's/\.$//' raw/sub_explicit.txt | sort -u > raw/.e; lines raw/.e)" \
      --argjson ct_names "$(lines raw/ct_names.txt)" \
      --argjson ct_issuers "$(awk '{c=$1; $1=""; sub(/^ /,""); print}' raw/ct_issuers_recent.txt > raw/.i; lines raw/.i)" \
      --argjson web "$(printf '%s\n' "$WEB_IPS" | grep . > raw/.w; lines raw/.w)" \
      --argjson findings "$(jq '[.findings[]|select(.status=="fail")|{id,severity,message}]' findings.json)" \
  '{domain:$d, run:$run, expiry:$exp, days_to_expiry:$days, dmarc:$dmarc, spf:$spf, wildcard:$wild, caa:$caa, ct_source:$ct_source,
    ns:$ns, mx:$mx, web_ips:$web, explicit_names:$explicit, ct_names:$ct_names, ct_issuers_recent:$ct_issuers, findings:$findings}' > summary.json
rm -f raw/.e raw/.i raw/.w
if [[ -n "$COMPARE" ]]; then
  log "Diff against $COMPARE"
  python3 -I "$LIB_DIR/diff.py" "$COMPARE" . > 10-diff.txt 2>&1
fi
log "Done → $(pwd)  ($(jq -r '.counts|"high \(.high), medium \(.medium), low \(.low), info \(.info), pass \(.pass)"' findings.json))"
ls -1 "$(pwd)"
