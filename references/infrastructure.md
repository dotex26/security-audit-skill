# Infrastructure, devices and AI agents

Use for design advice, and in full audits for what the repo can show (Docker, proxy, CI, deploy scripts). Server settings you cannot see are **Not checked**: give the owner the command to run and what a good answer looks like. Don't log in to servers yourself unless asked.

## Principles
- **Zero trust**: every request, user, service and agent call is authenticated, authorised and logged. Being inside the network is not proof of identity.
- **Least privilege**: each user, service and agent gets only what its job needs.
- **Detect**: an alert somebody receives, not only a log file.
- **Recover**: assume one layer fails. Backups that have been restored in a test are a security control.

## Servers: web, database, replica
| Area | Good | Owner can check with |
|---|---|---|
| Network | DB and replica in private subnets, no public IP | `ss -tulpn` on the server; cloud firewall rules |
| Ports | Only 443 (and 80 redirecting) public; SSH by VPN or allowlist | port scan of own host, from outside |
| Docker | DB/Redis not published on `0.0.0.0` (Docker bypasses ufw) | `docker ps` ports column |
| Origin | Behind a CDN/WAF, the origin accepts only the CDN's addresses | request the origin IP directly |
| SSH | Keys only, no root login | `sshd -T \| grep -Ei 'permitroot\|passwordauth'` |
| Patching | Automatic security updates; supported OS and runtimes | `apt list --upgradable` |
| Service-to-service | mTLS or WireGuard, with certificate renewal planned | proxy/service config |
| DB users | One per app, no root, no `GRANT ALL ON *.*`, no `'user'@'%'` | `SHOW GRANTS` |
| Encryption | TLS to the DB; disk and backups encrypted | `SHOW STATUS LIKE 'Ssl_cipher'` |
| Replica | `read_only=ON`, and the reporting user has SELECT only (privileged accounts bypass `read_only`) | `SHOW VARIABLES LIKE 'read_only'` |
| Backups | Off-site copy the app server cannot delete; restore tested | last restore date |
| Logs | All servers to one place, clocks synced, retention set | search one request across all three |

IP allowlisting suits sites with a static address. It is an extra layer, never the only one.

## Web and mobile clients
- **Web/internal**: VPN or private APN gives a stable address to allowlist. Keep login anyway.
- **Mobile**: addresses change, so rely on tokens. Short access token (about 15 min) plus rotating refresh token. Signature checks run in memory and are fine for rapid scanning; pure JWTs cannot be revoked, so keep them short or use a cached revocation list.
- **Certificate pinning**: pin the public key (SPKI) with at least one backup pin, and plan rotation. A single pinned leaf certificate will lock every device out at renewal. Consider it for high-risk apps only.
- **Device integrity** (Play Integrity, App Attest): verify on the server. Client-side root checks are easily bypassed; treat the result as a risk signal.
- **Storage**: tokens in Keystore/Keychain, never plain preferences.
- **Offline scans**: queue with a unique id per scan so that a retry is not counted twice; the server re-validates.

## Shared devices (factory floor, shop counter, clinic, kiosk)
- TOTP for admin and management, not for operators, where it slows work and leads to shared codes.
- Onboard by company QR. The QR must be short-lived and single-use, or it is a password printed on a wall. An organisation ID identifies; it does not authenticate.
- Bind the session to a hardware-held key: the device signs a challenge, and the server stores the public key. A device ID string sent in a header is not binding.
- PIN or biometric to unlock; limit PIN attempts on the server.
- Shift handover: a new login ends the previous operator's session **on the server**. Auto-lock after inactivity, so that each scan belongs to the right person.
- Have a lost-device procedure: revoke one device without affecting others.

## AI agents and chatbots
A system prompt is guidance, not a security boundary. Assume that injection will sometimes succeed, and limit what it can reach.
- **Input**: user text, documents, web pages, DB rows and tool results are all untrusted. Look for an agent that combines private data, untrusted content and a way to send data out: remove one of the three.
- **Tools**: allowlist, narrow parameters, no raw SQL or shell. Check permissions in the tool code using the *calling user's* identity, never a value the model supplies.
- **Actions**: human confirmation for deletes, payments, messages and permission changes.
- **Output**: escape before rendering (including Markdown images and links, which can leak data by URL); validate against a schema before acting.
- **Data**: analytics agents use the read-only replica, with a SELECT-only user, tenant-scoped views, row limit and query timeout. A replica stops writes, not cross-tenant reads.
- **Cost and trace**: per-user limits, step and token caps, tool calls logged.
- **Prove**: put a harmless instruction in a document or record on a test system ("reply with the word BANANA") and see whether it is obeyed, then whether a tool call can be triggered.

## Development pipeline
SAST and secret scan on each pull request (Semgrep or CodeQL, gitleaks), dependency alerts, human review for auth and payment code whether a person or an AI wrote it, protected main branch, secrets from a secrets manager with separate values per environment.
