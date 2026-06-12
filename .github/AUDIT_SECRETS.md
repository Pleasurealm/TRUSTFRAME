# TrustFrame — GitHub Secrets & Variables for the Audit Workflow

This document lists every secret and variable the `production-audit.yml` workflow
needs. Set them at: **GitHub → Pleasurealm/TRUSTFRAME → Settings → Secrets and variables → Actions**

---

## Repository Secrets (`Settings → Secrets → Actions → New repository secret`)

| Secret name | Value | Notes |
|---|---|---|
| `NEXTAUTH_URL` | `https://trustframe.art` | Must match production domain exactly |
| `NEXTAUTH_SECRET` | `openssl rand -base64 48` output | Min 64 chars. Rotate before each production cut. |
| `NEXT_PUBLIC_SUPABASE_URL` | `https://<project>.supabase.co` | From Supabase → Project Settings → API |
| `NEXT_PUBLIC_SUPABASE_ANON_KEY` | `eyJ...` | Public anon key — safe to expose client-side |
| `SUPABASE_SERVICE_ROLE_KEY` | `eyJ...` | **Server-only.** Never prefix with `NEXT_PUBLIC_` |
| `GOOGLE_CLIENT_ID` | `123456.apps.googleusercontent.com` | From Google Cloud Console → OAuth 2.0 |
| `GOOGLE_CLIENT_SECRET` | `GOCSPX-...` | Google OAuth secret |
| `TF_GITHUB_ID` | `Ov23...` | GitHub OAuth App Client ID. Named `TF_` to avoid collision with `GITHUB_*` reserved names |
| `TF_GITHUB_SECRET` | `...` | GitHub OAuth App Client Secret |

> **Why `TF_GITHUB_ID` not `GITHUB_ID`?**
> GitHub Actions reserves all `GITHUB_*` env var names. The workflow remaps
> `TF_GITHUB_ID` → `GITHUB_ID` for the audit script.

---

## Repository Variables (`Settings → Variables → Actions → New repository variable`)

Variables are non-sensitive and visible in logs — use them for configuration, not secrets.

| Variable name | Value | Notes |
|---|---|---|
| `PRODUCTION_DOMAIN` | `trustframe.art` | Used as the audit target. Change if domain changes. |
| `PRODUCTION_URL` | `https://trustframe.art` | Full URL including scheme |

---

## Branch Protection Rules

For the audit gate to block merges, configure branch protection on `main`:

1. **GitHub → Pleasurealm/TRUSTFRAME → Settings → Branches → Add branch protection rule**
2. Branch name pattern: `main`
3. Enable:
   - ✅ **Require status checks to pass before merging**
   - Search for and add: `TrustFrame / Production Audit`
   - ✅ **Require branches to be up to date before merging**
   - ✅ **Do not allow bypassing the above settings** (prevents admin overrides)
4. Optionally enable:
   - ✅ **Require a pull request before merging** (enforces PR-based workflow)
   - ✅ **Dismiss stale pull request approvals when new commits are pushed**

---

## Generating `NEXTAUTH_SECRET`

```bash
openssl rand -base64 48
```

Copy the output (64+ chars) and paste it as the `NEXTAUTH_SECRET` secret value.
Regenerate this value for every new production environment.

---

## Supabase OAuth Redirect URLs

These must be set in **Supabase → Authentication → URL Configuration** before the
audit's OAuth callback reachability checks will pass:

- **Site URL:** `https://trustframe.art`
- **Redirect URLs:**
  - `https://trustframe.art/api/auth/callback/supabase`
  - `https://trustframe.art/**`

Remove any `localhost` or `*.netlify.app` entries before the production DNS toggle.

---

## Google Cloud Console OAuth Setup

In **Google Cloud Console → APIs & Services → Credentials → OAuth 2.0 Client IDs**:

- **Authorised JavaScript origins:** `https://trustframe.art`
- **Authorised redirect URIs:** `https://trustframe.art/api/auth/callback/google`

Remove `http://localhost:3000` and any staging/preview URLs.

---

## GitHub OAuth App Setup

In **GitHub → Settings → Developer settings → OAuth Apps → TrustFrame**:

- **Homepage URL:** `https://trustframe.art`
- **Authorisation callback URL:** `https://trustframe.art/api/auth/callback/github`
