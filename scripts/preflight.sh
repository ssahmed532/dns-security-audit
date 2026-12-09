#!/usr/bin/env bash
# Preflight for dns-security-audit: requires WSL2 + Ubuntu + DNS CLI tooling + DNS/HTTPS egress.
# Exit 0 = ready (warnings allowed), exit 1 = environment not ready.
set -u
FAIL=0
ok()  { printf '  [OK]   %s\n' "$*"; }
bad() { printf '  [FAIL] %s\n' "$*"; FAIL=1; }
wrn() { printf '  [WARN] %s\n' "$*"; }

echo "== Platform"
KR=$(uname -r)
if [[ "$KR" == *microsoft-standard* || "$KR" == *WSL2* ]]; then
  ok "WSL2 kernel: $KR"
elif [[ "$KR" == *Microsoft* ]]; then
  bad "WSL1 detected ($KR). Convert with:  wsl --set-version <distro> 2  (from Windows)"
else
  bad "Not a WSL2 instance (kernel: $KR). This skill requires WSL2 Ubuntu."
fi

if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  OS_ID=$(. /etc/os-release; echo "${ID:-}"); OS_VER=$(. /etc/os-release; echo "${VERSION_ID:-0}")
  OS_NAME=$(. /etc/os-release; echo "${PRETTY_NAME:-unknown}")
  if [[ "$OS_ID" == ubuntu ]]; then
    ok "Distro: $OS_NAME"
    if [[ "$(printf '%s\n22.04\n' "$OS_VER" | sort -V | head -1)" != 22.04 ]]; then
      wrn "Ubuntu $OS_VER is older than 22.04 — tool versions may lack features"
    fi
  else
    bad "Distro is '$OS_NAME' — this skill requires Ubuntu"
  fi
else
  bad "/etc/os-release not readable — cannot confirm Ubuntu"
fi

echo "== Required CLI tools"
declare -A PKG=([dig]=bind9-dnsutils [delv]=bind9-dnsutils [whois]=whois [curl]=curl [jq]=jq
                [openssl]=openssl [python3]=python3 [timeout]=coreutils [awk]=mawk [sed]=sed [sort]=coreutils)
MISSING_PKGS=()
for t in dig delv whois curl jq openssl python3 timeout awk sed sort; do
  if command -v "$t" >/dev/null 2>&1; then ok "$t → $(command -v "$t")"
  else bad "$t missing (package: ${PKG[$t]})"; MISSING_PKGS+=("${PKG[$t]}"); fi
done
if command -v dig >/dev/null 2>&1; then
  DV=$(dig -v 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
  if [[ -n "$DV" && "$(printf '%s\n9.16.0\n' "$DV" | sort -V | head -1)" != 9.16.0 ]]; then
    wrn "dig $DV is older than 9.16 — some options (+nsid, +cookie, +yaml) may misbehave"
  else ok "dig version $DV"; fi
fi

echo "== Network egress"
R1="${DNSAUDIT_R1:-1.1.1.1}"; R2="${DNSAUDIT_R2:-8.8.8.8}"
[[ -n "${DNSAUDIT_R1:-}${DNSAUDIT_R2:-}" ]] && ok "Resolver override in effect: R1=$R1 R2=$R2"
if command -v dig >/dev/null 2>&1; then
  if dig +time=4 +tries=1 +short @"$R1" example.com A | grep -qE '^[0-9.]+$'; then ok "UDP/53 to primary resolver ($R1)"
  else bad "Cannot query $R1 over UDP/53 (firewall/VPN?) — set DNSAUDIT_R1/DNSAUDIT_R2 to resolvers you can reach"; fi
  if dig +time=4 +tries=1 +short @"$R2" example.com A | grep -qE '^[0-9.]+$'; then ok "UDP/53 to secondary resolver ($R2)"
  else wrn "Cannot query $R2 — cross-checks and timeout retries will be unavailable"; fi
  if dig +time=4 +tries=1 +norec @198.41.0.4 . SOA | grep -q 'status: NOERROR'; then ok "UDP/53 direct to authoritative servers (a.root-servers.net)"
  else bad "Cannot reach authoritative servers directly on UDP/53 — per-nameserver tests impossible"; fi
  if dig +time=4 +tries=1 +norec +tcp @198.41.0.4 . SOA | grep -q 'status: NOERROR'; then ok "TCP/53 direct to authoritative servers"
  else bad "TCP/53 to authoritative servers blocked — AXFR/TCP tests impossible"; fi
  if dig -6 +time=3 +tries=1 +norec @2001:503:ba3e::2:30 . SOA 2>/dev/null | grep -q 'status: NOERROR'; then ok "IPv6 DNS egress"
  else wrn "No IPv6 egress — IPv6 nameserver/web addresses will be listed but skipped (collect.sh detects this itself)"; fi
fi
if command -v curl >/dev/null 2>&1; then
  if curl -sS --max-time 10 -o /dev/null "https://rdap.org/domain/example.com" -L; then ok "HTTPS egress (rdap.org)"
  else bad "HTTPS egress failed — RDAP/crt.sh/MTA-STS checks impossible"; fi
  CT1=$(curl -sS --max-time 25 -o /dev/null -w '%{http_code}' "https://crt.sh/?q=example.com&output=json" 2>/dev/null)
  CT2=$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "https://api.certspotter.com/v1/issuances?domain=example.com" 2>/dev/null)
  if [[ "$CT1" == 200 ]]; then ok "Certificate Transparency: crt.sh reachable"
  elif [[ "$CT2" == 200 ]]; then wrn "crt.sh unavailable (HTTP ${CT1:-timeout}) — collect.sh will fall back to certspotter (may return fewer names)"
  else wrn "crt.sh (HTTP ${CT1:-timeout}) and certspotter (HTTP ${CT2:-timeout}) both unavailable — subdomain discovery will rely on the wordlist only"; fi
fi
if timeout 6 bash -c '</dev/tcp/gmail-smtp-in.l.google.com/25' 2>/dev/null; then ok "Outbound TCP/25 open to gmail-smtp-in (individual MX hosts may still filter this source; collect.sh reports per MX)"
else wrn "Outbound TCP/25 blocked — SMTP STARTTLS tests will be skipped/time out"; fi

echo
if (( FAIL )); then
  echo "PREFLIGHT FAILED — environment is not ready."
  if (( ${#MISSING_PKGS[@]} )); then
    echo "Install missing tools with:"
    echo "  sudo apt update && sudo apt install -y $(printf '%s\n' "${MISSING_PKGS[@]}" | sort -u | tr '\n' ' ')"
  fi
  exit 1
fi
echo "PREFLIGHT PASSED"
