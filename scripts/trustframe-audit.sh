#!/usr/bin/env bash
# =============================================================================
#  TrustFrame — Pre-Launch Security Audit Script
#  Validates DNS propagation, OAuth redirect URIs, env vars, cookies & CSP
#  Usage: ./trustframe-audit.sh [--domain production.example.com] [--url https://...]
# =============================================================================

set -euo pipefail

# ─── Colours ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

# ─── Config (override with flags or env vars) ─────────────────────────────────
PRODUCTION_DOMAIN="${PRODUCTION_DOMAIN:-trustframe.art}"
PRODUCTION_URL="${PRODUCTION_URL:-https://${PRODUCTION_DOMAIN}}"
NETLIFY_NAMESERVERS=("dns1.p01.nsone.net" "dns2.p01.nsone.net" "dns3.p01.nsone.net" "dns4.p01.nsone.net")
DNS_RESOLVERS=("8.8.8.8" "1.1.1.1" "208.67.222.222") # Google, Cloudflare, OpenDNS
REQUIRED_ENV_VARS=(
  "NEXTAUTH_SECRET"
  "NEXTAUTH_URL"
  "NEXT_PUBLIC_SUPABASE_URL"
  "NEXT_PUBLIC_SUPABASE_ANON_KEY"
  "SUPABASE_SERVICE_ROLE_KEY"
)
OAUTH_PROVIDERS_ENV=(
  "GOOGLE_CLIENT_ID"
  "GOOGLE_CLIENT_SECRET"
  "GITHUB_ID"
  "GITHUB_SECRET"
)
# Redirect URI patterns that must NOT appear in production OAuth configs
FORBIDDEN_REDIRECT_PATTERNS=(
  "localhost"
  "127.0.0.1"
  "staging\."
  "preview\."
  "\.netlify\.app"
  "vercel\.app"
)
REQUIRED_SECURITY_HEADERS=(
  "strict-transport-security"
  "x-content-type-options"
  "x-frame-options"
  "referrer-policy"
  "permissions-policy"
  "content-security-policy"
)

# ─── Counters ─────────────────────────────────────────────────────────────────
PASS=0
FAIL=0
WARN=0

# ─── Helpers ──────────────────────────────────────────────────────────────────
pass()  { echo -e "  ${GREEN}✓${RESET} $1"; ((PASS++)); }
fail()  { echo -e "  ${RED}✗${RESET} $1"; ((FAIL++)); }
warn()  { echo -e "  ${YELLOW}⚠${RESET} $1"; ((WARN++)); }
info()  { echo -e "  ${CYAN}ℹ${RESET} $1"; }
section() { echo -e "\n${BOLD}${CYAN}══════════════════════════════════════════════${RESET}"; echo -e "${BOLD}  $1${RESET}"; echo -e "${BOLD}${CYAN}══════════════════════════════════════════════${RESET}"; }

check_deps() {
  local missing=()
  for cmd in dig curl jq openssl; do
    command -v "$cmd" &>/dev/null || missing+=("$cmd")
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    echo -e "${RED}Missing required tools: ${missing[*]}${RESET}"
    echo "Install with: brew install ${missing[*]}  (macOS) or apt-get install -y ${missing[*]} (Linux)"
    exit 1
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case $1 in
      --domain) PRODUCTION_DOMAIN="$2"; PRODUCTION_URL="https://$2"; shift 2 ;;
      --url)    PRODUCTION_URL="$2"; shift 2 ;;
      --help)   echo "Usage: $0 [--domain example.com] [--url https://example.com]"; exit 0 ;;
      *) echo "Unknown flag: $1"; exit 1 ;;
    esac
  done
}

# ─── 1. DNS PROPAGATION ───────────────────────────────────────────────────────
audit_dns() {
  section "1 · DNS Propagation & Nameservers"

  # 1a — Check NS records
  echo -e "\n${BOLD}[1a] Nameserver records${RESET}"
  local ns_records
  ns_records=$(dig NS "$PRODUCTION_DOMAIN" +short 2>/dev/null | sort) || true
  if [[ -z "$ns_records" ]]; then
    fail "Could not resolve NS records for $PRODUCTION_DOMAIN"
    return
  fi
  info "NS records found: $(echo "$ns_records" | tr '\n' ' ')"

  local netlify_ns_found=0
  for ns in "${NETLIFY_NAMESERVERS[@]}"; do
    if echo "$ns_records" | grep -qi "$ns"; then
      ((netlify_ns_found++))
    fi
  done
  if [[ $netlify_ns_found -ge 2 ]]; then
    pass "Netlify nameservers confirmed ($netlify_ns_found of 4 detected)"
  elif [[ $netlify_ns_found -ge 1 ]]; then
    warn "Only $netlify_ns_found Netlify nameserver(s) found — propagation may be partial"
  else
    fail "No Netlify nameservers found. Expected: ${NETLIFY_NAMESERVERS[*]}"
    info "Set these NS records at your registrar to complete DNS delegation"
  fi

  # 1b — A/CNAME resolution consistency across resolvers
  echo -e "\n${BOLD}[1b] DNS resolution consistency (3 resolvers)${RESET}"
  local results=()
  for resolver in "${DNS_RESOLVERS[@]}"; do
    local ans
    ans=$(dig A "$PRODUCTION_DOMAIN" "@$resolver" +short 2>/dev/null | head -1) || true
    [[ -z "$ans" ]] && ans=$(dig CNAME "$PRODUCTION_DOMAIN" "@$resolver" +short 2>/dev/null | head -1) || true
    results+=("${resolver}=${ans:-NXDOMAIN}")
    info "  $resolver → ${ans:-NXDOMAIN}"
  done

  # All resolvers should return the same answer
  local unique_results
  unique_results=$(printf "%s\n" "${results[@]}" | cut -d= -f2 | sort -u | grep -v NXDOMAIN | wc -l | tr -d ' ')
  if [[ "$unique_results" -eq 1 ]]; then
    pass "DNS fully propagated — all resolvers agree"
  elif [[ "$unique_results" -eq 0 ]]; then
    fail "Domain does not resolve on any public resolver — DNS not propagated yet"
  else
    warn "DNS inconsistency detected — resolvers return different answers (propagation in progress)"
  fi

  # 1c — TTL check
  echo -e "\n${BOLD}[1c] TTL values${RESET}"
  local ttl
  ttl=$(dig A "$PRODUCTION_DOMAIN" +noall +answer 2>/dev/null | awk '{print $2}' | head -1) || true
  if [[ -n "$ttl" ]]; then
    if [[ "$ttl" -le 300 ]]; then
      pass "Low TTL ($ttl s) — fast failover possible"
    elif [[ "$ttl" -le 3600 ]]; then
      warn "TTL is ${ttl}s — consider lowering to 300s before launch for faster propagation"
    else
      warn "High TTL (${ttl}s) — DNS changes will be slow to propagate. Lower to 300s now."
    fi
  else
    warn "Could not determine TTL"
  fi

  # 1d — CAA records
  echo -e "\n${BOLD}[1d] CAA records (TLS certificate authority restriction)${RESET}"
  local caa
  caa=$(dig CAA "$PRODUCTION_DOMAIN" +short 2>/dev/null) || true
  if [[ -n "$caa" ]]; then
    pass "CAA records present: $caa"
  else
    warn "No CAA records — any CA can issue certificates. Add 'issue \"letsencrypt.org\"' for hardening."
  fi

  # 1e — www / apex redirect
  echo -e "\n${BOLD}[1e] www ↔ apex redirect${RESET}"
  local www_status
  www_status=$(curl -sLo /dev/null -w "%{http_code}" --max-time 10 "https://www.${PRODUCTION_DOMAIN}" 2>/dev/null) || www_status="timeout"
  if [[ "$www_status" =~ ^(200|301|302|307|308)$ ]]; then
    pass "www subdomain responds ($www_status)"
  else
    warn "www.${PRODUCTION_DOMAIN} returned $www_status — ensure www redirect is configured in Netlify"
  fi
}

# ─── 2. TLS CERTIFICATE ───────────────────────────────────────────────────────
audit_tls() {
  section "2 · TLS Certificate"

  # 2a — Certificate validity
  echo -e "\n${BOLD}[2a] Certificate validity & expiry${RESET}"
  local cert_info
  cert_info=$(echo | openssl s_client -connect "${PRODUCTION_DOMAIN}:443" -servername "$PRODUCTION_DOMAIN" 2>/dev/null | openssl x509 -noout -dates -issuer -subject 2>/dev/null) || true

  if [[ -z "$cert_info" ]]; then
    fail "Could not retrieve TLS certificate — site may not be live or HTTPS not yet provisioned"
    return
  fi

  local not_after issuer subject
  not_after=$(echo "$cert_info" | grep "notAfter" | cut -d= -f2)
  issuer=$(echo "$cert_info" | grep "issuer" | sed 's/issuer= //')
  subject=$(echo "$cert_info" | grep "subject" | sed 's/subject= //')

  info "Subject:  $subject"
  info "Issuer:   $issuer"
  info "Expires:  $not_after"

  # Days until expiry
  local expiry_epoch now_epoch days_left
  expiry_epoch=$(date -d "$not_after" +%s 2>/dev/null || date -j -f "%b %d %T %Y %Z" "$not_after" +%s 2>/dev/null)
  now_epoch=$(date +%s)
  days_left=$(( (expiry_epoch - now_epoch) / 86400 ))

  if [[ $days_left -gt 30 ]]; then
    pass "Certificate valid for ${days_left} more days"
  elif [[ $days_left -gt 0 ]]; then
    warn "Certificate expires in ${days_left} days — renew urgently"
  else
    fail "Certificate has EXPIRED"
  fi

  # 2b — Domain match
  echo -e "\n${BOLD}[2b] Certificate domain match${RESET}"
  local san
  san=$(echo | openssl s_client -connect "${PRODUCTION_DOMAIN}:443" -servername "$PRODUCTION_DOMAIN" 2>/dev/null | openssl x509 -noout -text 2>/dev/null | grep "DNS:" | tr ',' '\n' | sed 's/.*DNS://') || true
  if echo "$san" | grep -qi "$PRODUCTION_DOMAIN"; then
    pass "Certificate covers $PRODUCTION_DOMAIN"
  else
    fail "Certificate does NOT cover $PRODUCTION_DOMAIN — check for hostname mismatch"
  fi

  # 2c — HSTS preload check
  echo -e "\n${BOLD}[2c] HSTS preload status${RESET}"
  local hsts_preload
  hsts_preload=$(curl -s "https://hstspreload.org/api/v2/status?domain=${PRODUCTION_DOMAIN}" 2>/dev/null | jq -r '.status' 2>/dev/null) || hsts_preload="unknown"
  info "HSTS preload status: $hsts_preload"
  if [[ "$hsts_preload" == "preloaded" ]]; then
    pass "Domain is in the HSTS preload list"
  else
    warn "Domain not in HSTS preload list — add HSTS header and submit at hstspreload.org after launch"
  fi
}

# ─── 3. OAUTH REDIRECT URIS ───────────────────────────────────────────────────
audit_oauth() {
  section "3 · OAuth Redirect URI Restrictions"

  # 3a — Env var: NEXTAUTH_URL
  echo -e "\n${BOLD}[3a] NEXTAUTH_URL matches production domain${RESET}"
  if [[ -n "${NEXTAUTH_URL:-}" ]]; then
    if echo "$NEXTAUTH_URL" | grep -qi "$PRODUCTION_DOMAIN"; then
      pass "NEXTAUTH_URL=$NEXTAUTH_URL (matches production domain)"
    else
      fail "NEXTAUTH_URL=$NEXTAUTH_URL — does NOT match $PRODUCTION_DOMAIN"
      info "Set NEXTAUTH_URL=https://${PRODUCTION_DOMAIN} in Netlify environment variables"
    fi

    # Check for forbidden patterns
    for pattern in "${FORBIDDEN_REDIRECT_PATTERNS[@]}"; do
      if echo "$NEXTAUTH_URL" | grep -qiE "$pattern"; then
        fail "NEXTAUTH_URL contains forbidden pattern '$pattern' — will break production OAuth"
      fi
    done
  else
    fail "NEXTAUTH_URL is not set — NextAuth will derive callback URLs incorrectly in production"
    info "Add NEXTAUTH_URL=https://${PRODUCTION_DOMAIN} to your Netlify site environment variables"
  fi

  # 3b — Callback endpoint reachability
  echo -e "\n${BOLD}[3b] NextAuth callback endpoint reachability${RESET}"
  for provider in google github; do
    local callback_url="${PRODUCTION_URL}/api/auth/callback/${provider}"
    local status
    status=$(curl -sLo /dev/null -w "%{http_code}" --max-time 10 "$callback_url" 2>/dev/null) || status="timeout"
    # Expect 400 (missing code param) not 404/500 — means endpoint exists
    if [[ "$status" =~ ^(200|400|302)$ ]]; then
      pass "OAuth callback reachable: /api/auth/callback/${provider} (HTTP $status)"
    elif [[ "$status" == "404" ]]; then
      fail "OAuth callback returns 404: /api/auth/callback/${provider} — route not configured"
    elif [[ "$status" == "timeout" ]]; then
      warn "Timeout reaching /api/auth/callback/${provider} — site may not be live yet"
    else
      warn "/api/auth/callback/${provider} returned $status — investigate before launch"
    fi
  done

  # 3c — Inspect .env.local / .env.production for leaked dev redirect URIs
  echo -e "\n${BOLD}[3c] Local env files — forbidden redirect patterns${RESET}"
  local env_files=(".env" ".env.local" ".env.production" ".env.production.local")
  local env_found=0
  for f in "${env_files[@]}"; do
    if [[ -f "$f" ]]; then
      env_found=1
      info "Scanning $f..."
      for pattern in "${FORBIDDEN_REDIRECT_PATTERNS[@]}"; do
        if grep -qiE "$pattern" "$f" 2>/dev/null; then
          fail "$f contains '$pattern' — ensure production env vars override this in Netlify"
        fi
      done
    fi
  done
  if [[ $env_found -eq 0 ]]; then
    info "No local .env files found in current directory (run from project root to check)"
  fi

  # 3d — Supabase Auth redirect URLs advice
  echo -e "\n${BOLD}[3d] Supabase Auth redirect URL checklist${RESET}"
  info "Manual steps required in Supabase Dashboard → Authentication → URL Configuration:"
  info "  • Site URL:       https://${PRODUCTION_DOMAIN}"
  info "  • Redirect URLs:  https://${PRODUCTION_DOMAIN}/api/auth/callback/supabase"
  info "  • Remove:         http://localhost:3000/** and any staging/preview URLs"
  warn "Cannot auto-check Supabase OAuth config — verify manually in the Supabase dashboard"
}

# ─── 4. ENVIRONMENT VARIABLES ─────────────────────────────────────────────────
audit_env() {
  section "4 · Production Environment Variables"

  # 4a — Required vars present
  echo -e "\n${BOLD}[4a] Required environment variables${RESET}"
  for var in "${REQUIRED_ENV_VARS[@]}"; do
    if [[ -n "${!var:-}" ]]; then
      # Mask the value
      local val="${!var}"
      local masked="${val:0:6}…[${#val} chars]"
      pass "$var is set ($masked)"
    else
      fail "$var is NOT set — add it to Netlify → Site configuration → Environment variables"
    fi
  done

  # 4b — OAuth provider vars
  echo -e "\n${BOLD}[4b] OAuth provider credentials${RESET}"
  for var in "${OAUTH_PROVIDERS_ENV[@]}"; do
    if [[ -n "${!var:-}" ]]; then
      local val="${!var}"
      local masked="${val:0:4}…[${#val} chars]"
      pass "$var is set ($masked)"
    else
      warn "$var is not set — required if using this OAuth provider"
    fi
  done

  # 4c — NEXTAUTH_SECRET strength
  echo -e "\n${BOLD}[4c] NEXTAUTH_SECRET entropy${RESET}"
  if [[ -n "${NEXTAUTH_SECRET:-}" ]]; then
    local secret_len=${#NEXTAUTH_SECRET}
    if [[ $secret_len -ge 64 ]]; then
      pass "NEXTAUTH_SECRET length is $secret_len characters (strong)"
    elif [[ $secret_len -ge 32 ]]; then
      warn "NEXTAUTH_SECRET is ${secret_len} chars — recommended minimum is 64 chars (openssl rand -base64 48)"
    else
      fail "NEXTAUTH_SECRET is too short (${secret_len} chars) — regenerate with: openssl rand -base64 48"
    fi
  else
    fail "NEXTAUTH_SECRET not set — NextAuth sessions will be insecure"
    info "Generate: openssl rand -base64 48"
  fi

  # 4d — NODE_ENV
  echo -e "\n${BOLD}[4d] NODE_ENV${RESET}"
  if [[ "${NODE_ENV:-}" == "production" ]]; then
    pass "NODE_ENV=production"
  else
    fail "NODE_ENV=${NODE_ENV:-unset} — set NODE_ENV=production in Netlify environment variables"
  fi

  # 4e — Supabase URL format
  echo -e "\n${BOLD}[4e] Supabase URL format validation${RESET}"
  if [[ -n "${NEXT_PUBLIC_SUPABASE_URL:-}" ]]; then
    if echo "$NEXT_PUBLIC_SUPABASE_URL" | grep -qE "^https://[a-z0-9]+\.supabase\.co$"; then
      pass "NEXT_PUBLIC_SUPABASE_URL format is valid"
    else
      warn "NEXT_PUBLIC_SUPABASE_URL format looks unusual: $NEXT_PUBLIC_SUPABASE_URL"
    fi
  fi
}

# ─── 5. SECURITY HEADERS & COOKIES ───────────────────────────────────────────
audit_headers() {
  section "5 · Security Headers, CSP & Cookie Flags"

  local headers
  headers=$(curl -sI --max-time 15 "$PRODUCTION_URL" 2>/dev/null | tr '[:upper:]' '[:lower:]') || headers=""

  if [[ -z "$headers" ]]; then
    fail "Could not fetch headers from $PRODUCTION_URL — site may not be live"
    return
  fi

  # 5a — Security headers
  echo -e "\n${BOLD}[5a] Security headers${RESET}"
  for header in "${REQUIRED_SECURITY_HEADERS[@]}"; do
    if echo "$headers" | grep -q "^${header}:"; then
      local value
      value=$(echo "$headers" | grep "^${header}:" | cut -d: -f2- | xargs)
      pass "$header: $value"
    else
      fail "Missing header: $header"
      case "$header" in
        "strict-transport-security")
          info "  Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload" ;;
        "x-content-type-options")
          info "  Add: X-Content-Type-Options: nosniff" ;;
        "x-frame-options")
          info "  Add: X-Frame-Options: DENY  (or SAMEORIGIN if frames needed)" ;;
        "referrer-policy")
          info "  Add: Referrer-Policy: strict-origin-when-cross-origin" ;;
        "permissions-policy")
          info "  Add: Permissions-Policy: camera=(), microphone=(), geolocation=()" ;;
        "content-security-policy")
          info "  Add CSP header in netlify.toml [[headers]] or Next.js middleware" ;;
      esac
    fi
  done

  # 5b — CSP depth check
  echo -e "\n${BOLD}[5b] Content-Security-Policy depth check${RESET}"
  local csp
  csp=$(echo "$headers" | grep "^content-security-policy:" | cut -d: -f2- | xargs)
  if [[ -n "$csp" ]]; then
    # Check for dangerous directives
    if echo "$csp" | grep -q "unsafe-inline"; then
      warn "CSP contains 'unsafe-inline' — use nonces or hashes instead for scripts"
    else
      pass "CSP does not allow unsafe-inline scripts"
    fi
    if echo "$csp" | grep -q "unsafe-eval"; then
      warn "CSP contains 'unsafe-eval' — remove unless required by a library"
    else
      pass "CSP does not allow unsafe-eval"
    fi
    if echo "$csp" | grep -q "\*"; then
      warn "CSP contains wildcard (*) source — tighten to specific origins"
    else
      pass "CSP has no wildcard sources"
    fi
    if echo "$csp" | grep -q "upgrade-insecure-requests"; then
      pass "CSP includes upgrade-insecure-requests"
    else
      warn "Add 'upgrade-insecure-requests' to CSP to force HTTPS for all resources"
    fi
  fi

  # 5c — Cookie flags (check Set-Cookie on auth endpoint)
  echo -e "\n${BOLD}[5c] Session cookie flags${RESET}"
  local auth_url="${PRODUCTION_URL}/api/auth/session"
  local cookie_headers
  cookie_headers=$(curl -sI --max-time 15 "$auth_url" 2>/dev/null | tr '[:upper:]' '[:lower:]' | grep "set-cookie") || cookie_headers=""

  if [[ -n "$cookie_headers" ]]; then
    if echo "$cookie_headers" | grep -q "httponly"; then
      pass "Session cookie has HttpOnly flag"
    else
      fail "Session cookie MISSING HttpOnly flag — XSS can steal the cookie"
    fi
    if echo "$cookie_headers" | grep -q "secure"; then
      pass "Session cookie has Secure flag"
    else
      fail "Session cookie MISSING Secure flag — cookie transmitted over HTTP"
    fi
    if echo "$cookie_headers" | grep -qE "samesite=(strict|lax)"; then
      pass "Session cookie has SameSite=Strict or Lax"
    elif echo "$cookie_headers" | grep -q "samesite=none"; then
      warn "Session cookie SameSite=None — valid for cross-site OAuth but ensure Secure is also set"
    else
      fail "Session cookie MISSING SameSite attribute"
    fi
  else
    info "No Set-Cookie headers on /api/auth/session (normal if unauthenticated response)"
    info "Manually verify cookie flags by logging in and inspecting DevTools → Application → Cookies"
  fi

  # 5d — HTTPS redirect
  echo -e "\n${BOLD}[5d] HTTP → HTTPS redirect${RESET}"
  local http_status
  http_status=$(curl -so /dev/null -w "%{http_code}" --max-time 10 "http://${PRODUCTION_DOMAIN}" 2>/dev/null) || http_status="timeout"
  local http_location
  http_location=$(curl -sI --max-time 10 "http://${PRODUCTION_DOMAIN}" 2>/dev/null | grep -i "^location:" | cut -d: -f2- | xargs) || http_location=""

  if [[ "$http_status" =~ ^(301|302|307|308)$ ]]; then
    if echo "$http_location" | grep -q "https://"; then
      pass "HTTP → HTTPS redirect active ($http_status to $http_location)"
    else
      warn "HTTP redirects ($http_status) but location is: $http_location — verify it goes to HTTPS"
    fi
  elif [[ "$http_status" == "timeout" ]]; then
    warn "HTTP redirect check timed out"
  else
    fail "HTTP does not redirect to HTTPS (status: $http_status) — enable 'Force HTTPS' in Netlify"
  fi
}

# ─── 6. NETLIFY CONFIGURATION ─────────────────────────────────────────────────
audit_netlify_config() {
  section "6 · Netlify Configuration Checks"

  # 6a — netlify.toml
  echo -e "\n${BOLD}[6a] netlify.toml presence and structure${RESET}"
  if [[ -f "netlify.toml" ]]; then
    pass "netlify.toml found"

    # Check for forced HTTPS redirect rule
    if grep -q "https" netlify.toml 2>/dev/null; then
      pass "netlify.toml references HTTPS rules"
    else
      warn "netlify.toml may be missing HTTPS redirect rules"
    fi

    # Check for security headers block
    if grep -q '\[\[headers\]\]' netlify.toml 2>/dev/null; then
      pass "netlify.toml has [[headers]] block configured"
    else
      warn "netlify.toml has no [[headers]] block — add security headers there"
      info "  Example:"
      info '  [[headers]]'
      info '    for = "/*"'
      info '    [headers.values]'
      info '      X-Frame-Options = "DENY"'
      info '      X-Content-Type-Options = "nosniff"'
      info '      Strict-Transport-Security = "max-age=31536000; includeSubDomains; preload"'
    fi

    # Check for CSP in middleware or next.config
    if [[ -f "next.config.js" ]] || [[ -f "next.config.mjs" ]] || [[ -f "next.config.ts" ]]; then
      local next_config
      next_config=$(cat next.config.* 2>/dev/null | head -1)
      if grep -ql "headers" next.config.* 2>/dev/null; then
        pass "next.config defines custom headers (including potential CSP)"
      else
        warn "next.config does not appear to define security headers — configure in middleware.ts or netlify.toml"
      fi
    fi
  else
    warn "netlify.toml not found in current directory — run from your project root"
  fi

  # 6b — next.config environment variable exposure check
  echo -e "\n${BOLD}[6b] Environment variable exposure in next.config${RESET}"
  for config_file in next.config.js next.config.mjs next.config.ts; do
    if [[ -f "$config_file" ]]; then
      # Check for SUPABASE_SERVICE_ROLE_KEY accidentally exposed as NEXT_PUBLIC_
      if grep -q "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY" "$config_file" 2>/dev/null; then
        fail "SUPABASE_SERVICE_ROLE_KEY exposed as NEXT_PUBLIC_ — this leaks your service role key to the browser!"
      else
        pass "$config_file does not expose service role key as NEXT_PUBLIC_"
      fi
    fi
  done
}

# ─── SUMMARY ──────────────────────────────────────────────────────────────────
print_summary() {
  local total=$((PASS + FAIL + WARN))
  echo -e "\n${BOLD}${CYAN}══════════════════════════════════════════════${RESET}"
  echo -e "${BOLD}  AUDIT SUMMARY${RESET}"
  echo -e "${BOLD}${CYAN}══════════════════════════════════════════════${RESET}"
  echo -e "  ${GREEN}✓ Passed: ${PASS}${RESET}"
  echo -e "  ${RED}✗ Failed: ${FAIL}${RESET}"
  echo -e "  ${YELLOW}⚠ Warnings: ${WARN}${RESET}"
  echo -e "  Total checks: $total"
  echo ""
  if [[ $FAIL -eq 0 && $WARN -eq 0 ]]; then
    echo -e "  ${GREEN}${BOLD}🚀 ALL CHECKS PASSED — Safe to toggle public DNS${RESET}"
  elif [[ $FAIL -eq 0 ]]; then
    echo -e "  ${YELLOW}${BOLD}⚠  No failures but ${WARN} warning(s) — review before DNS toggle${RESET}"
  else
    echo -e "  ${RED}${BOLD}✗  ${FAIL} critical failure(s) — DO NOT toggle public DNS until resolved${RESET}"
  fi
  echo ""

  # Exit code: 0 = pass, 1 = failures present
  [[ $FAIL -eq 0 ]]
}

# ─── MAIN ─────────────────────────────────────────────────────────────────────
main() {
  parse_args "$@"
  check_deps

  echo -e "\n${BOLD}${CYAN}╔══════════════════════════════════════════════╗${RESET}"
  echo -e "${BOLD}${CYAN}║   TrustFrame Pre-Launch Security Audit       ║${RESET}"
  echo -e "${BOLD}${CYAN}╚══════════════════════════════════════════════╝${RESET}"
  echo -e "  Domain:  ${BOLD}$PRODUCTION_DOMAIN${RESET}"
  echo -e "  URL:     ${BOLD}$PRODUCTION_URL${RESET}"
  echo -e "  Time:    $(date -u '+%Y-%m-%d %H:%M UTC')"

  audit_dns
  audit_tls
  audit_oauth
  audit_env
  audit_headers
  audit_netlify_config
  print_summary
}

main "$@"
