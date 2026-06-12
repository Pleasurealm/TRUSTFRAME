# TrustFrame

> Secure art transactions built on trust. Authentication, compliance, escrow, and provenance infrastructure for high-value art sales.

---

## CI/CD Security Gate

Every push to `main` and every pull request targeting `main` or `production` runs an automated security audit before deployment is allowed. The workflow:

1. **Installs dependencies** (`dig`, `curl`, `jq`, `openssl`) on a clean Ubuntu runner
2. **Runs `scripts/trustframe-audit.sh`** against the production domain
3. **Fails the workflow** if any check returns non-zero (DNS unresolved, OAuth misconfigured, env vars missing, headers absent, etc.)
4. **Posts the full audit log** as a PR comment (updated on each push, not duplicated)
5. **Sets a commit status** (`TrustFrame / Production Audit`) — required by branch protection to block merges

See [`.github/AUDIT_SECRETS.md`](.github/AUDIT_SECRETS.md) for the full list of secrets and variables to configure, and branch protection setup instructions.

### Audit sections

| Section | What is checked |
|---|---|
| DNS | Netlify NS delegation, multi-resolver propagation, TTL, CAA records |
| TLS | Certificate validity, expiry, SAN hostname match, HSTS preload |
| OAuth | `NEXTAUTH_URL` matches production, callback endpoints reachable, no dev URLs in env files |
| Environment variables | All required vars present, `NEXTAUTH_SECRET` entropy, `NODE_ENV`, no service role key exposure |
| Security headers | HSTS, X-Frame-Options, X-Content-Type-Options, CSP depth, HTTP→HTTPS redirect |
| Netlify config | `netlify.toml` structure, `[[headers]]` block, Next.js header config |

### Running the audit locally

```bash
# Against production
PRODUCTION_DOMAIN=trustframe.art ./scripts/trustframe-audit.sh

# Against a preview deploy
./scripts/trustframe-audit.sh --domain deploy-abc123--trustframe.netlify.app
```

Requires: `dig`, `curl`, `jq`, `openssl` (all pre-installed on macOS; `apt-get install -y dnsutils curl jq openssl` on Ubuntu).

---

## Stack

- **Framework:** Next.js (App Router, PWA)
- **Monorepo:** Turborepo
- **Auth:** NextAuth.js + Supabase Auth
- **Database:** Supabase (Postgres + RLS)
- **Hosting:** Netlify
- **CI/CD:** GitHub Actions

## Secrets setup

See [`.github/AUDIT_SECRETS.md`](.github/AUDIT_SECRETS.md).
