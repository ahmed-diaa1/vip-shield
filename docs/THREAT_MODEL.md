# Threat Model (STRIDE summary)

**Assets:** user accounts, assessment history, impersonation evidence, JWT signing key.
**Trust boundary:** browser ⇄ API ⇄ SQLite file.

| Threat | Example | Mitigation implemented | Residual / next step |
|---|---|---|---|
| Spoofing | Credential stuffing, brute force | scrypt hashing, password policy, 5-failure 15-min lockout, per-IP rate limits, equal-time login for unknown emails | Add MFA for VIP Shield itself; CAPTCHA |
| Tampering | Editing stored evidence | SHA-256 seal over canonical JSON + `/verify` endpoint | Sign hashes with a server key / external timestamp |
| Repudiation | Admin changes users | `audit_log` for register/login/lock/incident/admin actions | Ship logs to append-only storage |
| Information disclosure | Reading another user's data (IDOR) | Every query filtered by `user_id`; 404 (not 403) on foreign IDs; tests cover it | Row-level policies if moved to PostgreSQL |
| Info disclosure | Sensitive message text stored | Text never stored (digest + numbers); email masked; no password/OTP fields exist | Encrypt DB at rest (SQLCipher / disk encryption) |
| Info disclosure | XSS stealing the token | CSP `script-src 'self'`, all UI text via `textContent`, reports HTML-escaped, `nosniff`, `frame-ancestors 'none'` | Move token to HttpOnly cookie + CSRF token |
| Denial of service | Large inputs, scan floods | Strict length limits, `extra=forbid`, rate limiting, bounded token attribution | Redis-backed limiter, request-size limit at proxy |
| Elevation of privilege | User calls admin API | `require_admin` dependency; admin sees aggregates only; admin cannot disable self | Separate admin app / network |
| Abuse of the tool | Using identity checks to profile others | Works only on user-typed data; no crawling; ownership notice; max 5 identities | Terms of use; rate limits per target |
| Supply chain | Malicious dependency | Few, pinned-minimum dependencies | `pip-audit` in CI |

## Deliberately out of scope (ethics)
No password collection, no credential harvesting, no scraping of social networks, no dark-web crawling, no real phishing campaigns, no fake login pages. The awareness simulator shows sample text only and sends nothing.

## Pre-production checklist
HTTPS + HSTS at the proxy, set `VIP_SECRET_KEY`, DB encryption and backups, retention policy, independent penetration test, privacy policy (GDPR/Egypt Data Protection Law 151/2020 review).
