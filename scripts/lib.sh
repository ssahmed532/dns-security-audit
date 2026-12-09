#!/usr/bin/env bash
# Shared helpers for dns-security-audit (sourced by collect.sh and selftest.sh).
# shellcheck disable=SC2034  # variables are consumed by the sourcing script

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_DIR="$(cd "$LIB_DIR/.." && pwd)"
REF="$SKILL_DIR/references"

# ---------- resolvers (B8: overridable via environment) ----------
_ipok() { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ || "$1" =~ ^[0-9a-fA-F:]+$ ]]; }
R1="${DNSAUDIT_R1:-1.1.1.1}"; R2="${DNSAUDIT_R2:-8.8.8.8}"
_ipok "$R1" || { echo "DNSAUDIT_R1 is not an IP address: $R1" >&2; exit 2; }
_ipok "$R2" || { echo "DNSAUDIT_R2 is not an IP address: $R2" >&2; exit 2; }
DIG="dig +time=4 +tries=2"
IPRE='^([0-9]{1,3}\.){3}[0-9]{1,3}$|^[0-9a-f]*:[0-9a-f:.]*$'   # IPv4 or IPv6 literal

sec() { printf '\n===== %s =====\n' "$*"; }
rand() { printf 'zz-nx-%s-%s' "$RANDOM" "$RANDOM"; }
rev_ptr() { python3 -I -c 'import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1]).reverse_pointer)' "$1" 2>/dev/null; }
txt_join() { sed -E 's/" "//g; s/^"//; s/"$//'; }   # join split TXT strings
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

# qs TYPE NAME → +short answer via R1; on timeout/communication error retry once via R2; never emits ';;' noise
qs() {
  local out; out=$($DIG +short "$@" @"$R1" 2>&1)
  if grep -q '^;;' <<<"$out"; then out=$($DIG +short "$@" @"$R2" 2>&1); fi
  grep -v '^;;' <<<"$out" | grep -v '^$'
}
# qstatus TYPE NAME → rcode (NOERROR / NXDOMAIN / SERVFAIL / … / TIMEOUT)
qstatus() {
  local s; s=$($DIG +noall +comments "$@" @"$R1" 2>&1 | grep -oE 'status: [A-Z]+' | head -1)
  [[ -z "$s" ]] && s=$($DIG +noall +comments "$@" @"$R2" 2>&1 | grep -oE 'status: [A-Z]+' | head -1)
  echo "${s#status: }" | sed 's/^$/TIMEOUT/'
}
# tcp_open HOST PORT [secs] → exit 0 if a TCP connection is accepted
tcp_open() { timeout "${3:-5}" bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$1" "$2" 2>/dev/null; }
# live_rows NAME → "owner TYPE value" rows (lowercase) from A and AAAA lookups (incl. CNAME chain)
live_rows() {
  { $DIG +noall +answer "$1" A @"$R1"; $DIG +noall +answer "$1" AAAA @"$R1"; } 2>/dev/null \
    | awk '$4~/^(A|AAAA|CNAME)$/{print tolower($1), $4, tolower($5)}' | sort -u
}
# sig_rows OWNER < rows → "cname|a-set|aaaa-set" signature of what OWNER itself answers
sig_rows() {
  local rows; rows=$(cat)
  printf '%s|%s|%s' \
    "$(awk -v o="$1" '$1==o&&$2=="CNAME"{print $3}' <<<"$rows" | sort | tr '\n' ',')" \
    "$(awk -v o="$1" '$1==o&&$2=="A"{print $3}'     <<<"$rows" | sort | tr '\n' ',')" \
    "$(awk -v o="$1" '$1==o&&$2=="AAAA"{print $3}'  <<<"$rows" | sort | tr '\n' ',')"
}
# asn_line IP → "ASN | prefix | CC | registry | date | AS name"
asn_line() {
  local ip="$1" rp cz orig asn asname
  rp=$(rev_ptr "$ip")
  if [[ "$ip" == *:* ]]; then cz="${rp%.ip6.arpa}.origin6.asn.cymru.com"; else cz="${rp%.in-addr.arpa}.origin.asn.cymru.com"; fi
  orig=$(qs TXT "$cz" | head -1 | tr -d '"')
  asn=$(awk -F' [|] ' '{print $1}' <<<"$orig" | awk '{print $1}')
  asname=""; [[ -n "$asn" ]] && asname=$(qs TXT "AS$asn.asn.cymru.com" | head -1 | tr -d '"' | awk -F' [|] ' '{print $5}')
  printf '%s | %s' "${orig:-no ASN data}" "$asname"
}
# psl_reg NAME → "registrable suffix section" (section I / P / -)
psl_reg() { python3 -I "$LIB_DIR/psl.py" reg "${1%.}"; }

# ---------- findings (B3) ----------
# Every flagged condition goes to stdout (evidence file) AND to $FINDINGS as one JSON object per line.
FINDINGS="${FINDINGS:-raw/findings.jsonl}"
SECT="${SECT:-}"
fnd() {  # fnd ID SEVERITY(high|medium|low|info) "message" ["evidence"]
  local id="$1" sev="$2" msg="$3" ev="${4:-}" mark
  case "$sev" in high|medium) mark='!!';; low) mark='! ';; *) mark='info:';; esac
  printf '%s [%s|%s] %s\n' "$mark" "$id" "${sev^^}" "$msg"
  jq -nc --arg id "$id" --arg sev "$sev" --arg msg "$msg" --arg ev "$ev" --arg file "$SECT" \
     '{id:$id, status:"fail", severity:$sev, message:$msg, evidence:$ev, file:$file}' >> "$FINDINGS"
}
pass() {  # pass ID "message"
  printf 'ok [%s] %s\n' "$1" "$2"
  jq -nc --arg id "$1" --arg msg "$2" --arg file "$SECT" \
     '{id:$id, status:"pass", severity:"none", message:$msg, evidence:"", file:$file}' >> "$FINDINGS"
}

# ---------- operator / provider maps ----------
op_of_registrar() {
  case "${1,,}" in
    *godaddy*|*"wild west"*) echo GoDaddy;; *cloudflare*) echo Cloudflare;; *namecheap*) echo Namecheap;;
    *amazon*) echo Amazon;; *google*|*squarespace*) echo "Google/Squarespace";; *"network solutions"*|*web.com*) echo "Network Solutions";;
    *name.com*) echo Name.com;; *gandi*) echo Gandi;; *ionos*|*"1&1"*) echo IONOS;; *wix*) echo Wix;; *porkbun*) echo Porkbun;;
    *dynadot*) echo Dynadot;; *tucows*|*hover*) echo Tucows;; *markmonitor*) echo MarkMonitor;; *"csc corporate"*) echo CSC;; *) echo "";;
  esac
}
op_of_ns() {
  case "${1,,}" in
    *.domaincontrol.com) echo GoDaddy;; *.cloudflare.com) echo Cloudflare;; *.registrar-servers.com) echo Namecheap;;
    *awsdns-*) echo Amazon;; *.googledomains.com|*.squarespacedns.com) echo "Google/Squarespace";; *.worldnic.com) echo "Network Solutions";;
    *.name.com) echo Name.com;; *.gandi.net) echo Gandi;; *.ui-dns.*) echo IONOS;; *.wixdns.net) echo Wix;; *.porkbun.com) echo Porkbun;;
    *.dynadot.com) echo Dynadot;; *.markmonitor.com) echo MarkMonitor;; *.cscdns.net) echo CSC;; *) echo "";;
  esac
}
# DNS providers where anyone can create a hosted zone for any name → a lame delegation to them is a takeover vector
selfservice_dns() {
  case "${1,,}" in
    *awsdns-*|*.azure-dns.com|*.azure-dns.net|*.azure-dns.org|*.azure-dns.info|*.digitalocean.com|*.linode.com|*.vultr.com|\
    *.dnsimple.com|*.dnsmadeeasy.com|*.nsone.net|*.hetzner.com|*.hetzner.de) return 0;;
  esac; return 1
}
# mx_provider MXHOST → "Provider name|expected SPF include token" (empty if unknown)
mx_provider() {
  case "${1,,}" in
    *.secureserver.net)                         echo "GoDaddy email|secureserver.net";;
    *.protection.outlook.com|*.outlook.com)     echo "Microsoft 365|spf.protection.outlook.com";;
    *.google.com|*.googlemail.com)              echo "Google Workspace|_spf.google.com";;
    *.zoho.com|*.zoho.eu|*.zoho.in|*.zoho.com.au) echo "Zoho Mail|zoho";;
    *.pphosted.com|*.ppe-hosted.com)            echo "Proofpoint|pphosted.com";;
    *.mimecast.com|*.mimecast.co.za)            echo "Mimecast|mimecast";;
    *.messagelabs.com)                          echo "Broadcom/Symantec Email Security|messagelabs";;
    *.barracudanetworks.com)                    echo "Barracuda|barracudanetworks";;
    *.emailsrvr.com)                            echo "Rackspace Email|emailsrvr.com";;
    *.protonmail.ch)                            echo "Proton Mail|protonmail.ch";;
    *.mailgun.org)                              echo "Mailgun|mailgun.org";;
    *.yandex.net|*.yandex.ru)                   echo "Yandex|yandex";;
    *.ovh.net)                                  echo "OVH|ovh";;
    *.titan.email)                              echo "Titan|titan.email";;
    *.hostinger.com)                            echo "Hostinger|hostinger";;
    *) echo "";;
  esac
}
# ca_caa ISSUER-STRING → CAA issuer-domain(s) that authorize that CA (space separated; empty if unknown)
ca_caa() {
  case "${1,,}" in
    *"let's encrypt"*|*letsencrypt*|*isrg*)                     echo "letsencrypt.org";;
    *digicert*|*geotrust*|*rapidssl*|*thawte*|*symantec*|*"encryption everywhere"*) echo "digicert.com";;
    *"go daddy"*|*godaddy*)                                       echo "godaddy.com";;
    *starfield*)                                                  echo "starfieldtech.com godaddy.com";;
    *sectigo*|*comodo*|*usertrust*|*zerossl*)                     echo "sectigo.com comodoca.com";;
    *"google trust"*|*"gts ca"*|*"gts root"*)                     echo "pki.goog";;
    *amazon*)                                                     echo "amazon.com amazontrust.com awstrust.com amazonaws.com";;
    *microsoft*)                                                  echo "microsoft.com";;
    *globalsign*)                                                 echo "globalsign.com";;
    *entrust*)                                                    echo "entrust.net";;
    *buypass*)                                                    echo "buypass.com";;
    *"ssl.com"*|*"ssl corp"*)                                     echo "ssl.com";;
    *actalis*)                                                    echo "actalis.it";;
    *) echo "";;
  esac
}

# ---------- dangling-target classification (A1 / C2) ----------
# classify_target TARGET → "CLASS|detail"
#   OK|<takeover-suffix or empty>     target resolves
#   UNREGISTERED|<reg-domain>         registrable domain under an ICANN suffix does not exist → anyone can register it
#   PLATFORM_UNCLAIMED|<name> (<sfx>) unclaimed name on a shared platform suffix → claimable
#   STALE|<zone>                      NXDOMAIN inside a live provider-controlled zone → not claimable via DNS
#   UNRESOLVABLE|<rcode>              SERVFAIL / timeout → check the target domain's delegation
classify_target() {
  local tgt="${1%.}" st tp="" suf reg sfx psec zone regst
  st=$(qstatus "$tgt" A)
  while read -r suf; do [[ -z "$suf" || "$suf" == \#* ]] && continue; [[ "$tgt" == *".$suf" || "$tgt" == "$suf" ]] && tp="$suf"; done < "$REF/takeover-fingerprints.txt"
  case "$st" in
    NOERROR) echo "OK|$tp"; return;;
    NXDOMAIN)
      read -r reg sfx psec < <(psl_reg "$tgt")
      regst=NOERROR; [[ "$reg" != "-" && "$reg" != "$tgt" ]] && regst=$(qstatus "$reg" NS)
      [[ "$reg" == "$tgt" ]] && regst=NXDOMAIN
      zone=$($DIG +noall +authority "$tgt" A @"$R1" 2>/dev/null | awk '$4=="SOA"{print tolower($1); exit}')
      if [[ "$regst" == NXDOMAIN && "$psec" == P ]]; then echo "PLATFORM_UNCLAIMED|$reg ($sfx)"
      elif [[ "$regst" == NXDOMAIN ]]; then echo "UNREGISTERED|$reg"
      elif [[ -n "$tp" ]]; then echo "PLATFORM_UNCLAIMED|$tgt ($tp)"
      else echo "STALE|${zone:-?}"; fi;;
    *) echo "UNRESOLVABLE|$st";;
  esac
}
describe_class() {  # describe_class "CLASS|detail" → human text
  local c="${1%%|*}" d="${1#*|}"
  case "$c" in
    OK) echo "resolves${d:+ (takeover-prone service: $d)}";;
    UNREGISTERED) echo "DANGLING — registrable domain '$d' is NOT registered: anyone can register it and take over this name";;
    PLATFORM_UNCLAIMED) echo "DANGLING — unclaimed name on a shared platform: $d — takeover candidate";;
    STALE) echo "dangling (stale) — NXDOMAIN inside live provider zone '$d'; not claimable by third parties via DNS";;
    UNRESOLVABLE) echo "unresolvable ($d) — check the target domain's delegation (expired / lame NS?)";;
  esac
}

# ---------- privacy (B6) ----------
redact_whois() {  # stdin → stdout, personal contact fields replaced; Organization / Country kept
  sed -E 's/^([[:space:]]*(Registrant|Admin|Administrative|Tech|Technical|Billing)[[:space:]]+(Name|Street|City|State\/Province|Postal Code|Phone|Phone Ext|Fax|Fax Ext|Email|Contact Name)[[:space:]]*:).*/\1 [REDACTED by dns-security-audit]/I'
}
redact_rdap() {  # redact_rdap FILE — in place: contact entities keep only kind/org/country
  local f="$1" tmp; [[ -s "$f" ]] || return 0
  tmp=$(mktemp)
  jq 'walk(if type=="object" and has("roles") and has("vcardArray")
              and ((.roles // []) | any(.=="registrant" or .=="administrative" or .=="technical" or .=="billing"))
           then .vcardArray[1] |= map(select(.[0]=="version" or .[0]=="kind" or .[0]=="org" or .[0]=="adr")
                                     | if .[0]=="adr" then [.[0], .[1], .[2], ["","","","","","", (.[3][-1] // "")]] else . end)
           else . end)' "$f" > "$tmp" 2>/dev/null && mv "$tmp" "$f" || rm -f "$tmp"
}
