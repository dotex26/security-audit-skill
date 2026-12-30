# Checks

Checks 1–27 are the owner's standard list. 28–36 cover what that list misses, which is where the worst real-world holes tend to be.

Contents: [Accounts](#accounts--access) 1, 5, 9, 15, 16, 17 · [Secrets](#secrets--config) 2, 11, 20, 23, 24, 25 · [Data](#data--inputs) 3, 6, 7, 10, 18, 19 · [Network](#network--traffic) 4, 8, 12, 13, 14 · [Dependencies](#dependencies--review) 21, 22, 26, 27 · [Advanced](#advanced) 28–36

Each entry: **Look** (what is wrong), **Prove** (test on localhost/staging, or trace in code), **Fix**, and **Not a bug** (common false alarms).

## Accounts & access

**1. Authentication**
- Look: routes, server actions, WebSocket/SSE and cron endpoints with no server-side identity check. Middleware that only checks a cookie *exists*, or whose matcher skips `/api`. Token decoded but not verified (`jwt.decode`), algorithm not pinned, secret with a hardcoded fallback. Disabled users whose tokens still work.
- Prove: call with no token, garbage token, expired token, and a disabled user's token. Expect 401.
- Fix: one shared wrapper, deny by default. Use a maintained library rather than custom crypto.
- Not a bug: login, health, public webhooks with signature checks, static assets. Confirm they leak nothing.

**5. Password hashing**
- Look: plain text, MD5/SHA-1/unsalted SHA-256, bcrypt cost below 10, passwords in logs or API responses, `SELECT *` returning the hash to clients.
- Prove: read the signup, login, admin-create-user and import paths; all must hash.
- Fix: Argon2id or bcrypt cost 12. Migrate by re-hashing at next login, or by wrapping old hashes.
- Not a bug: MD5/SHA for cache keys or file checksums; SHA-256 of a long random token.

**9. Admin routes**
- Look: login checked but role not. Role read from the request body, a client header, or a stale token. UI-only hiding. Role strings that can be renamed or spoofed. A user able to set their own role.
- Prove: call as a normal user. Expect 403.
- Fix: role check in the shared wrapper against server-side data; TOTP or step-up for destructive admin actions.

**15. Session cookies**
- Look: missing HttpOnly, Secure, SameSite; no expiry; tokens in localStorage; logout that doesn't invalidate on the server.
- Prove: read the `Set-Cookie` header after login.
- Fix: `HttpOnly; Secure; SameSite=Lax`, short access token plus a rotating refresh token.
- Not a bug: a non-HttpOnly cookie holding only a theme or CSRF token. `Secure` switched off only in development.

**16. CSRF**
- Look: cookie-authenticated POST/PUT/PATCH/DELETE without token or Origin check; state changes on GET; `SameSite=None`.
- Prove: send the request with a foreign `Origin`. Expect rejection.
- Fix: SameSite plus an Origin check or CSRF token.
- Not a bug: APIs that accept only an `Authorization` header. If the server *also* accepts the cookie, it is one.

**17. Password reset**
- Look: guessable or `Math.random` tokens, no expiry, reusable, stored in plain text, token returned in the API response, link built from the `Host` header, response revealing whether the email exists.
- Prove: use twice; use after expiry; both fail. Old sessions end after reset.
- Fix: 32 random bytes, stored hashed, 15–60 minutes, single use, same response either way.

## Secrets & config

**2. API keys in the client**
- Look: secrets in `NEXT_PUBLIC_*`/`VITE_*`, client components, mobile or Electron bundles, API responses returning config rows.
- Prove: search source and any existing built bundle for key patterns.
- Not a bug: publishable keys (Stripe `pk_`, Firebase web config). Check that their provider-side restrictions and Firestore/Storage rules exist: that is the real control.

**11. Environment variables**
- Look: `.env` tracked, missing from `.gitignore` or `.dockerignore`, copied into Docker images, `process.env.X || 'default-secret'`, the same secrets in dev and production.
- Prove: `git ls-files | grep -i env`.
- Fix: fail at startup when a secret is missing; `.env.example` with names only.

**20. Debug mode**
- Look: `error.message`, `stack` or SQL errors in responses, debug/test routes, public source maps, verbose logs with personal data.
- Fix: generic message plus reference ID; detail in server logs.

**23. Exposed files**
- Look: dumps, backups, spreadsheets, `.git`, logs or uploads under the web root (`public/`), directory listing, proxy config that serves dotfiles.
- Prove: request the paths on localhost/staging. Expect 404.

**24. Secrets in git history**
- Look: the scanner's `--history` covers common formats; use gitleaks if installed for wider coverage.
- For each: type, commit, file, who can read the repo, whether the key is still used in code. Never the value.
- Deleting the file or making the repo private does not undo exposure.

**25. Compromised keys**
- Output a runbook for the owner per key: create new → update env everywhere → redeploy → confirm working → revoke old → check provider logs for misuse. Revoke first if there are signs of active abuse. Signing keys (JWT) log everyone out; plan the time. For a database password: list everything that uses that login, create a second user to avoid downtime, switch over, then drop the old user. Special characters must be URL-encoded inside a connection URL.

## Data & inputs

**3. Database and row-level security**
- Look: queries by id without owner/tenant condition; app using root; DB port public; no TLS to a remote DB; client able to reach the DB directly.
- Prove: user A requests user B's record.
- Fix: Postgres/Supabase: enable RLS with policies. **MySQL/MariaDB have no RLS**: enforce scoping in a shared query helper, separate databases or least-privilege users per tenant, or `SQL SECURITY DEFINER` views.

**6. Server-side validation**
- Look: `await req.json()` used directly; no limits on length, range, array size or page size; NaN and negative quantities; whole body spread into an update (see 32).
- Prove: send negative, huge, wrong-type and missing values. Expect 400, not 500.
- Fix: a schema (Zod or the project's own) at the start of every handler.

**7. XSS**
- Look: `dangerouslySetInnerHTML`, `innerHTML`, `document.write`, user-controlled `href` (`javascript:`), HTML emails and PDFs, SVG uploads, rich text and Markdown rendering.
- Prove: store `<img src=x onerror=alert(1)>`; it must show as text.
- Not a bug: React `{value}` output; fixed strings; content already through DOMPurify with sane settings.

**10. SQL injection**
- Look: user input inside template strings or concatenation, above all in the parts that cannot be placeholders: `ORDER BY`, column/table names, `LIMIT`, `IN (...)`, `LIKE`, JSON paths. Second-order: a stored value later built into SQL. mysql2 `query()` with an object parameter can change the condition's meaning.
- Prove: trace the variable back to its source.
- Fix: placeholders for values; allowlist map for identifiers.
- Not a bug: `${ids.map(() => '?').join(',')}`, constants, or names checked against an allowlist. Read the source of the variable before reporting.

**18. File uploads**
- Look: trust in extension or client MIME type, no size cap, user file name used in a path, storage under web root, SVG/HTML served inline, zip/xlsx bombs, CSV/Excel formula injection on export.
- Fix: check content bytes, cap size, random names, store outside web root, serve with `Content-Disposition: attachment` and `nosniff`.

**19. Prices and payments**
- Look: totals, discounts, quantities or status accepted from the client; webhooks without signature check or replay protection; double submission.
- Outside commerce, apply it to the numbers that matter to that business: stock, bookings, marks, balances, production counts, approvals, licences.

## Network & traffic

**4. HTTPS**: HTTP redirects to HTTPS, HSTS set, TLS 1.2+, no `rejectUnauthorized: false` or trust-all in mobile/desktop clients. TLS often ends at a proxy: look there before failing the app.

**8. Logging and monitoring**
- Look: failed logins, resets, admin actions, 403s, and exports not recorded; secrets or tokens in logs; log injection; nobody alerted.
- Prove: trace where 10 failed logins would show up and who would know.
- Include user, tenant, IP, action, time. Make audit logs append-only for the app.

**12. Rate limiting**
- Look: login, OTP/TOTP, reset, signup, AI and export endpoints. In-memory counters that split across cluster processes or serverless instances. Limits keyed on a spoofable `X-Forwarded-For`.
- Prove on localhost/staging: about 50 rapid attempts give 429.
- Fix: shared store; limit by account *and* IP, or many people behind one office IP get blocked together.

**13. CORS**: Origin reflected without an allowlist, `*` on authenticated data, `null` allowed, loose matching (`endsWith('example.com')` accepts `evilexample.com`). CORS is not authentication: a missing header protects nothing from scripts outside a browser.

**14. Security headers**: CSP (start in Report-Only), HSTS, `nosniff`, `frame-ancestors`, Referrer-Policy, Permissions-Policy. Check app config *and* proxy. Usually Low/Medium by itself.

## Dependencies & review

**21. Vulnerable dependencies**: for each High/Critical ask whether the vulnerable function is reachable from user input here. Prioritise the framework and anything parsing untrusted files. Check the runtime too: Node, Electron, base image, DB. Look up current advisories instead of relying on memory. No `npm audit fix --force`.

**22. Unused packages**: `npx depcheck` output is a lead; check config files, dynamic imports and scripts before removing. Also watch for typosquats, install scripts, and dependencies from git or raw URLs.

**26. Full review**: the phases in SKILL.md.

**27. Re-test and report**: Section 7 in SKILL.md.

## Advanced

**28. IDOR / object-level access**: every route taking an id (path, query, body, nested arrays, file names, bulk operations). Being logged in is not permission for *that* object. Compare sibling routes: when GET checks ownership and DELETE doesn't, that is the bug.

**29. Tenant isolation**: where does the tenant come from? A header, query parameter, or subdomain that isn't matched against the token lets one customer read another. Also check caches, global variables, connection pools (state left after `USE db`), background jobs, realtime channels, exports and file paths.

**30. Token lifecycle**: revocation, refresh rotation and reuse detection, tokens for one purpose accepted for another (a TOTP-pending or reset token used as a session), audience/issuer, role changes taking effect, tokens in URLs.

**31. Login abuse**: user enumeration by message or timing, lockout usable to block real users, TOTP code replay, OAuth `state`/redirect URI, open redirect after login, default accounts from seed scripts.

**32. Mass assignment and over-exposure**: `{...body}` into an update lets a user set `role`, `tenant_id`, `is_paid`. Responses returning full rows leak hashes, tokens and internal notes. Allowlist both directions.

**33. Command, path, SSRF, deserialisation**: `exec` with input (use `execFile` with an argument array); `path.join(base, userInput)` without a resolved-prefix check; server fetching a user-supplied URL (block private ranges, metadata IP, redirects); `eval`, `new Function`, unsafe YAML, XML entities, prototype pollution by deep merge, catastrophic regex.

**34. Race conditions and business logic**: check-then-write without transaction, lock or unique key; repeated submission; skipped workflow steps; negative or overflow values; approvals by the requester themselves.

**35. Delivery pipeline and clients**: CI secrets visible to pull requests, unpinned actions, container running as root, secrets in image layers, exposed Docker socket, default DB/Redis passwords, unsigned auto-updates. Electron: `nodeIntegration` off, `contextIsolation` on, narrow IPC. Mobile: secrets in the APK, exported components, cleartext traffic.

**36. AI features**: untrusted text reaching a model that has tools; model output used as SQL, HTML or commands; the agent acting with more rights than the user who asks; data of other tenants in context; no spend cap. Details in `infrastructure.md`.
