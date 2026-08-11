#!/bin/bash
# ==========================================================
# Security Remediation Verification Script (CI/CD version)
# Generates an HTML report of pass/fail results.
#
# Usage: ./security_scan.sh <domain> <output.html>
# Example: ./security_scan.sh agent.keepme.ai report.html
# ==========================================================

set -uo pipefail

DOMAIN="${1:-agent.keepme.ai}"
OUTPUT="${2:-report.html}"
TIMESTAMP=$(date -u '+%Y-%m-%d %H:%M:%S UTC')

# Results storage: each row = "Category|Check|Status|Detail"
RESULTS=()
PASS_COUNT=0
FAIL_COUNT=0
INFO_COUNT=0

add_result() {
  local category="$1" check="$2" status="$3" detail="$4"
  RESULTS+=("$category|$check|$status|$detail")
  case "$status" in
    PASS) PASS_COUNT=$((PASS_COUNT+1)) ;;
    FAIL) FAIL_COUNT=$((FAIL_COUNT+1)) ;;
    INFO) INFO_COUNT=$((INFO_COUNT+1)) ;;
  esac
}

echo "Running security scan against: $DOMAIN"

# ---------------------------------------------------------
# 1. SSL Certificate
# ---------------------------------------------------------
CERT_INFO=$(echo | openssl s_client -connect "$DOMAIN:443" -servername "$DOMAIN" 2>/dev/null | openssl x509 -noout -dates -subject 2>/dev/null)
if [ -n "$CERT_INFO" ]; then
  NOT_AFTER=$(echo "$CERT_INFO" | grep notAfter | cut -d= -f2)
  SUBJECT=$(echo "$CERT_INFO" | grep subject)
  add_result "SSL/HTTPS" "Certificate present and readable" "PASS" "Expires: $NOT_AFTER | $SUBJECT"
else
  add_result "SSL/HTTPS" "Certificate present and readable" "FAIL" "Could not retrieve certificate on port 443"
fi

# Hostname match check
SAN=$(echo | openssl s_client -connect "$DOMAIN:443" -servername "$DOMAIN" 2>/dev/null | openssl x509 -noout -text 2>/dev/null | grep -A1 "Subject Alternative Name" | tail -1)
if echo "$SAN" | grep -qi "$DOMAIN"; then
  add_result "SSL/HTTPS" "Hostname matches certificate SAN" "PASS" "$SAN"
else
  add_result "SSL/HTTPS" "Hostname matches certificate SAN" "FAIL" "SAN: ${SAN:-not found}"
fi

# HTTP -> HTTPS redirect
HTTP_RESP=$(curl -sI --max-time 10 "http://$DOMAIN" 2>/dev/null | head -1)
if echo "$HTTP_RESP" | grep -qE "301|308"; then
  add_result "SSL/HTTPS" "HTTP redirects to HTTPS" "PASS" "$HTTP_RESP"
else
  add_result "SSL/HTTPS" "HTTP redirects to HTTPS" "FAIL" "Response: ${HTTP_RESP:-no response}"
fi

# ---------------------------------------------------------
# 2. TLS Versions
# ---------------------------------------------------------
for ver in tls1 tls1_1; do
  RESULT=$(openssl s_client -connect "$DOMAIN:443" -$ver </dev/null 2>&1)
  if echo "$RESULT" | grep -qiE "handshake failure|no protocols available|wrong version|unsupported protocol"; then
    add_result "TLS" "$ver rejected" "PASS" "Correctly refused"
  else
    add_result "TLS" "$ver rejected" "FAIL" "Weak protocol may still be enabled"
  fi
done

for ver in tls1_2 tls1_3; do
  RESULT=$(openssl s_client -connect "$DOMAIN:443" -$ver </dev/null 2>&1)
  if echo "$RESULT" | grep -qi "Protocol.*TLSv1"; then
    add_result "TLS" "$ver accepted" "PASS" "Handshake succeeded"
  else
    add_result "TLS" "$ver accepted" "FAIL" "Handshake failed or unsupported"
  fi
done

# ---------------------------------------------------------
# 3. HSTS
# ---------------------------------------------------------
HSTS=$(curl -sI --max-time 10 "https://$DOMAIN" 2>/dev/null | grep -i "strict-transport-security")
if [ -n "$HSTS" ]; then
  add_result "HSTS" "HSTS header present" "PASS" "$HSTS"
  if echo "$HSTS" | grep -qi "includesubdomains"; then
    add_result "HSTS" "includeSubDomains directive" "PASS" ""
  else
    add_result "HSTS" "includeSubDomains directive" "FAIL" "Missing"
  fi
else
  add_result "HSTS" "HSTS header present" "FAIL" "Header not found"
fi

PRELOAD=$(curl -s --max-time 10 "https://hstspreload.org/api/v2/status?domain=$DOMAIN" 2>/dev/null)
if echo "$PRELOAD" | grep -qi '"status": *"preloaded"'; then
  add_result "HSTS" "HSTS preload status" "PASS" "$PRELOAD"
else
  add_result "HSTS" "HSTS preload status" "INFO" "$PRELOAD"
fi

# ---------------------------------------------------------
# 4. Security Headers
# ---------------------------------------------------------
HEADERS=$(curl -sI --max-time 10 "https://$DOMAIN" 2>/dev/null)

check_header_present() {
  local category="$1" name="$2" label="$3"
  local val
  val=$(echo "$HEADERS" | grep -i "^$name:")
  if [ -n "$val" ]; then
    add_result "$category" "$label" "PASS" "$val"
  else
    add_result "$category" "$label" "FAIL" "$name header missing"
  fi
}

check_header_present "Headers" "content-security-policy" "Content-Security-Policy present"
check_header_present "Headers" "x-frame-options" "X-Frame-Options present"
check_header_present "Headers" "x-content-type-options" "X-Content-Type-Options present"

XPB=$(echo "$HEADERS" | grep -i "^x-powered-by:")
if [ -z "$XPB" ]; then
  add_result "Headers" "X-Powered-By suppressed" "PASS" "Not exposed"
else
  add_result "Headers" "X-Powered-By suppressed" "FAIL" "$XPB"
fi

SRV=$(echo "$HEADERS" | grep -i "^server:")
add_result "Headers" "Server header info" "INFO" "${SRV:-Not present}"

# ---------------------------------------------------------
# 5. Cookies
# ---------------------------------------------------------
COOKIES=$(echo "$HEADERS" | grep -i "set-cookie")
if [ -n "$COOKIES" ]; then
  if echo "$COOKIES" | grep -qi "secure"; then
    add_result "Cookies" "Secure flag set" "PASS" "$COOKIES"
  else
    add_result "Cookies" "Secure flag set" "FAIL" "$COOKIES"
  fi
  if echo "$COOKIES" | grep -qi "httponly"; then
    add_result "Cookies" "HttpOnly flag set" "PASS" ""
  else
    add_result "Cookies" "HttpOnly flag set" "FAIL" "Missing on observed cookie"
  fi
else
  add_result "Cookies" "Cookie flags" "INFO" "No Set-Cookie header on root path - test an authenticated endpoint separately"
fi

# ---------------------------------------------------------
# 6. SSH Exposure
# ---------------------------------------------------------
if command -v nmap >/dev/null 2>&1; then
  NMAP_RESULT=$(nmap -Pn -p 22 --max-retries 2 --host-timeout 20s "$DOMAIN" 2>/dev/null | grep "22/tcp")
  if echo "$NMAP_RESULT" | grep -qi "open"; then
    add_result "Infrastructure" "SSH port 22 restricted" "FAIL" "Open from CI runner network: $NMAP_RESULT"
  elif [ -n "$NMAP_RESULT" ]; then
    add_result "Infrastructure" "SSH port 22 restricted" "PASS" "$NMAP_RESULT"
  else
    add_result "Infrastructure" "SSH port 22 restricted" "INFO" "No response / host filtering all probes"
  fi
else
  add_result "Infrastructure" "SSH port 22 restricted" "INFO" "nmap not available on this runner"
fi

# ---------------------------------------------------------
# 7. SPF / DMARC
# ---------------------------------------------------------
SPF=$(dig TXT "$DOMAIN" +short 2>/dev/null | grep -i "spf")
DMARC=$(dig TXT "_dmarc.$DOMAIN" +short 2>/dev/null)

if echo "$SPF" | grep -q -- "-all"; then
  add_result "Email Auth" "SPF strict (-all)" "PASS" "$SPF"
elif echo "$SPF" | grep -q -- "~all"; then
  add_result "Email Auth" "SPF strict (-all)" "FAIL" "Soft-fail (~all) detected: $SPF"
else
  add_result "Email Auth" "SPF strict (-all)" "INFO" "No SPF record found: ${SPF:-none}"
fi

if echo "$DMARC" | grep -qi "p=reject"; then
  add_result "Email Auth" "DMARC enforced (reject)" "PASS" "$DMARC"
elif echo "$DMARC" | grep -qi "p=quarantine"; then
  add_result "Email Auth" "DMARC enforced (reject)" "INFO" "Currently p=quarantine: $DMARC"
elif echo "$DMARC" | grep -qi "p=none"; then
  add_result "Email Auth" "DMARC enforced (reject)" "FAIL" "p=none (no enforcement): $DMARC"
else
  add_result "Email Auth" "DMARC enforced (reject)" "INFO" "No DMARC record found"
fi

# ---------------------------------------------------------
# Generate HTML report
# ---------------------------------------------------------
TOTAL=$((PASS_COUNT + FAIL_COUNT + INFO_COUNT))

cat > "$OUTPUT" <<HTMLHEAD
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Security Scan Report - $DOMAIN</title>
<style>
  :root {
    --pass: #1a7f37; --fail: #cf222e; --info: #9a6700;
    --bg: #f6f8fa; --border: #d0d7de; --text: #24292f;
  }
  body { font-family: -apple-system, Segoe UI, Roboto, Arial, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 2rem; }
  .container { max-width: 1000px; margin: 0 auto; background: #fff; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
  header { background: #0d1117; color: #fff; padding: 1.5rem 2rem; }
  header h1 { margin: 0; font-size: 1.4rem; }
  header p { margin: 0.3rem 0 0; color: #9198a1; font-size: 0.9rem; }
  .summary { display: flex; gap: 1rem; padding: 1.5rem 2rem; border-bottom: 1px solid var(--border); flex-wrap: wrap; }
  .stat { flex: 1; min-width: 120px; padding: 1rem; border-radius: 6px; text-align: center; font-weight: 600; }
  .stat.total { background: #eef1f4; }
  .stat.pass { background: #dafbe1; color: var(--pass); }
  .stat.fail { background: #ffebe9; color: var(--fail); }
  .stat.info { background: #fff8c5; color: var(--info); }
  .stat .num { display: block; font-size: 1.8rem; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 0.7rem 1.2rem; border-bottom: 1px solid var(--border); font-size: 0.9rem; vertical-align: top; }
  th { background: #eef1f4; position: sticky; top: 0; }
  td.category { font-weight: 600; white-space: nowrap; color: #57606a; }
  .badge { display: inline-block; padding: 0.15rem 0.6rem; border-radius: 20px; font-size: 0.75rem; font-weight: 700; letter-spacing: 0.03em; }
  .badge.PASS { background: #dafbe1; color: var(--pass); }
  .badge.FAIL { background: #ffebe9; color: var(--fail); }
  .badge.INFO { background: #fff8c5; color: var(--info); }
  .detail { color: #57606a; font-size: 0.8rem; word-break: break-word; }
  footer { padding: 1rem 2rem; font-size: 0.8rem; color: #57606a; }
  tr.FAIL { background: #fff5f5; }
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>Security Remediation Verification Report</h1>
    <p>Target: $DOMAIN &nbsp;|&nbsp; Generated: $TIMESTAMP</p>
  </header>
  <div class="summary">
    <div class="stat total"><span class="num">$TOTAL</span>Total Checks</div>
    <div class="stat pass"><span class="num">$PASS_COUNT</span>Passed</div>
    <div class="stat fail"><span class="num">$FAIL_COUNT</span>Failed</div>
    <div class="stat info"><span class="num">$INFO_COUNT</span>Info</div>
  </div>
  <table>
    <thead>
      <tr><th>Category</th><th>Check</th><th>Status</th><th>Detail</th></tr>
    </thead>
    <tbody>
HTMLHEAD

for row in "${RESULTS[@]}"; do
  IFS='|' read -r category check status detail <<< "$row"
  # basic HTML-escape for detail
  safe_detail=$(printf '%s' "$detail" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
  echo "      <tr class=\"$status\"><td class=\"category\">$category</td><td>$check</td><td><span class=\"badge $status\">$status</span></td><td class=\"detail\">$safe_detail</td></tr>" >> "$OUTPUT"
done

cat >> "$OUTPUT" <<HTMLFOOT
    </tbody>
  </table>
  <footer>Generated automatically by CI/CD security scan pipeline. Re-run on every push to track remediation progress.</footer>
</div>
</body>
</html>
HTMLFOOT

echo "Report written to $OUTPUT"
echo "Summary: $PASS_COUNT passed, $FAIL_COUNT failed, $INFO_COUNT info"

# Exit non-zero if any FAIL, so CI can flag the pipeline
if [ "$FAIL_COUNT" -gt 0 ]; then
  exit 1
fi
exit 0
