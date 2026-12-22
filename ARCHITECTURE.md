# VotingApp Architecture

Design for the requirements in `REQUIREMENTS.md`. Build progress is in `HANDOFF.md` section 1. Items marked **[P-n]** are proposals awaiting acceptance (`HANDOFF.md` section 3).

---

## 1. Overview

One Go binary. It terminates TLS, serves embedded static assets, performs OIDC login against Keycloak, and reads and writes encrypted JSON files. No reverse proxy, no database server, no third-party scripts.

The server is split into two surfaces that must never share state about a request:

| Surface | Path prefix | Carries identity | Purpose |
|---|---|---|---|
| Authenticated | `/u/` and `/auth/` | Yes (session cookie) | Login, administration, credential issuance, results |
| Anonymous | `/anon/` | No | Ballot submission, ballot change |
| Public | `/results`, `/integrity` | No | Revealed results of issues tagged `public`, and the explanation of how votes are protected, visible without login |

The session cookie is scoped with `Path=/u`, so the browser does not send it to `/anon/`. The anonymous handlers also reject any request that carries a cookie or an `Authorization` header, so a client bug fails loudly instead of silently linking a voter.

---

## 2. Threat model

| Adversary | Capability | Outcome |
|---|---|---|
| Other voter, manager, administrator | Uses the application | Cannot learn who voted or how. |
| Disk holder | Has every data file and the `.env` keys | Cannot link ballots to voters from the current files. May be able to if old versions of the files can be recovered from the disk. Learns who was issued a credential (section 2.1). |
| Honest-but-curious operator | Runs the audited binary, reads its files and logs | Same as disk holder. |
| Malicious operator | Modifies the binary, the served JavaScript, or captures network traffic | **Not fully defended.** See 2.2. |
| Identity provider administrator | Administers Keycloak realm `lab` or campus login | **Not defended.** Identity is whatever address the realm reports (AUTH-3), so they can log in as anyone, root administrator included, cast the vote of a voter who has not voted, and learn whether a voter has. They cannot learn how anyone voted. The realm must not let people choose or edit their own address. |
| Network observer | Sees TLS traffic metadata | Sees that a client talked to the server; cannot see content. Campus network logs and Keycloak's login events therefore record who visited and when. |
| Coercer | Demands proof of how someone voted | The holder of the ballot access key can look up the ballot's current option (ANON-9), so a voter can show a coercer their vote at that moment. The voter can change it afterwards, until voting closes, and the coercer cannot tell. A coercer who obtains the ballot access key file can overwrite the vote while the issue is open, with or without the lookup. |

### 2.1 Residual leakage with an honest server

- **Credential issuance is recorded per voter, and issuance happens at first vote (ANON-13).** The server must remember issuance to refuse a second credential. Because a credential is issued only when a voter submits their first vote, the issuance record is in practice a list of **who voted** (never how). The application never displays it to anyone, administrators included, but a disk holder with the `.env` key can read it. This is the cost of ANON-13; the alternative (issue on first view) hides participation but locks out a voter who loses browser data before voting.
- **Arithmetic leakage.** Unanimous results and tiny turnouts reveal votes. Accepted (ANON-11).
- **Reopen differencing.** Two tallies taken at different times could show how someone voted in between. The application therefore counts only once, when the results are revealed, after which voting cannot be reopened (ISS-19). A holder of the disk and the `.env` key can still count at any time.
- **Copies taken over time.** Two copies of the data taken at different moments while an issue is open (backups, filesystem snapshots, virtual-machine snapshots) can be compared by anyone who also holds the `.env` key. If they differ by one new issuance entry and one new ballot, that voter is linked to that ballot. Blind signatures protect a single copy of the data, not a sequence of copies. Mitigations (STOR-7, STOR-8): backups omit every issue's issuance record and ballots, and the operator takes no host snapshots while an issue is open. The second is an operating rule the software cannot enforce.
- **Old versions on the disk.** Every change writes a new version of the issuance or ballot file, and the old version is not erased. The server is a container on ZFS, which never overwrites in place, so old versions can remain until their space is reused, even without snapshots. Someone who recovers them and holds the `.env` key can compare them exactly as in the previous point. `.env` is on the same storage, so the encryption is no obstacle to someone holding the whole disk. Keeping this data only in memory would close the gap but lose the votes at every restart; the owner chose on 2026-12-21 that votes must survive (STOR-10). Mitigations are operational: encrypt the container host's disks with a key not stored on them, limit who can administer that host, take no snapshots while an issue is open, and destroy or wipe retired disks.
- **File modification time** of the ballot file shows when the most recent ballot arrived, not whose it was.
- **File size** of the issuance record and the ballot file shows the turnout to anyone who can list the data directory, even without the `.env` key. Only the service account and root can.

### 2.2 Limits that blind signatures do not remove

These are stated so nobody over-trusts the system.

1. **Served JavaScript.** The server delivers the code that generates and holds the voter's secret. A malicious operator can serve code that leaks it. Mitigations: assets embedded in the binary, strict Content-Security-Policy, no third-party origins, public source from which anyone can rebuild the served files and compare them (section 3.1). This is inherent to any web-delivered cryptography. The version shown on every page (DEP-5) is the program's own statement: it helps people review the code an honest operator runs, but a malicious operator can display any version.
2. **Timing and address correlation.** Credential issuance (authenticated) and ballot submission (anonymous) come from the same browser, usually the same address and often the same TLS connection, and every ballot follows a page view by the logged-in voter, seconds apart. An operator who captures traffic can correlate them. A random delay before sending was tried and removed at the owner's decision (2026-12-21): voters found it annoying and unexpected, and it helps only when other ballots arrive in the same window. The audited binary keeps no access log and never records addresses, but that is policy, not cryptography. A voter needing protection against this must submit from a different network path (for example Tor Browser, after restoring their ballot access key file there).
3. **Ballot stuffing.** The server holds the per-issue signing key, so a malicious operator can mint credentials and add ballots. The design guarantees anonymity against the operator, not tally integrity against the operator. A sanity check (ballots ≤ credentials issued ≤ voters) is enforced, but the operator controls all three numbers. If the check ever fails, the results cannot be revealed, and so the issue can neither be archived nor followed by another. That can only result from tampering or a fault such as a partly restored data directory, so there is deliberately no way around it in the application; the operator must investigate, and then set the data directory aside and hold the vote again.

---

## 3. Voting protocol

### 3.1 Primitives

| Purpose | Choice | Notes |
|---|---|---|
| Blind signature | RSA blind signatures per RFC 9474, variant `RSABSSA-SHA384-PSS-Deterministic`, 4096-bit key | Output verifies as an ordinary RSA-PSS signature. RSA blinding is perfectly hiding: the blinded value carries no information about the signed message. |
| Ballot access key | ECDSA P-256 with SHA-256 | Generated in the browser with WebCrypto, extractable so it can be backed up. |
| Ballot identifier | SHA-256 of the ballot public key (SPKI encoding) | Used only as the storage key for the ballot. Not shown to the voter. |
| File encryption | AES-256-GCM | Section 6. |

Server side: Go standard library plus a blind-RSA implementation (candidate: `github.com/cloudflare/circl/blindsign/blindrsa`; confirm its API and RFC 9474 conformance at build time). Client side: blinding and unblinding need big-integer arithmetic that WebCrypto does not expose. Per ANON-17 the browser runs the same established Go library as the server, compiled to WebAssembly, behind a thin wrapper exposing `blind` and `unblind`, which also verifies the resulting credential. No blind-signature arithmetic is written for this project. Both builds must pass the RFC 9474 test vectors. Confirmed on 2026-12-21 for `circl` v1.6.5: it passes the RFC 9474 vectors and compiles for `GOOS=js GOARCH=wasm`. The library cannot save its state between blinding and unblinding, so `internal/blind` records the random bytes it consumed and replays them; this record is the "blinding factor" stored in the browser. The module is built reproducibly (`deploy/build.sh`), so anyone can build the published source at the commit shown on the site and compare the result with the served file. No list of hashes is published.

### 3.2 Keys and secrets

| Item | Created by | Lives in | Seen by server |
|---|---|---|---|
| Issue signing key pair | Server, just before the issue is first opened | Encrypted file; private half destroyed at archive | Yes |
| Ballot access key pair | Browser, per voter per issue | Browser local storage and the voter's backup file | Public half only, and only on the anonymous surface |
| Blinding factor | Browser | Browser local storage until the credential is unblinded | Never |
| Credential | Browser, by unblinding the server's blind signature | Browser local storage and backup file | Only on the anonymous surface |

A credential is the issue key's signature over the ballot public key. It proves "some eligible voter of this issue owns this ballot access key" without saying which one. One signing key per issue means a credential is worthless for any other issue.

### 3.3 Phase 1: credential issuance (authenticated)

Issuance is not a separate step for the voter. It runs automatically when the voter presses "submit" on their first vote for the issue (ANON-13), followed immediately by phase 2. A browser that already holds a credential for the issue skips this phase.

1. The browser generates the ballot access key pair and a blinding factor and **saves them to local storage before sending anything**.
2. The browser fetches the issue's public signing key from `/anon/issues/{id}/key` without credentials, so that the server cannot give a particular voter a different key and recognise their ballot by it. It blinds the ballot public key and posts the blinded value to `/u/issues/{id}/credential`.
3. The server checks: session valid, user is on the issue's voter list, issue is `open`.
4. If this voter has no issuance record, the server blind-signs the value and stores `{voter email → blinded value, blind signature}`.
5. If this voter already has a record, the server signs nothing new. For the same blinded value it returns the stored blind signature; for a different one it refuses, since the voter has voted from another browser. The request is idempotent, so a crash or lost response does not lock the voter out.
6. The browser unblinds the response, verifies the credential against the issue public key, stores it, and discards the blinding factor.
7. The browser proceeds to phase 2 with the vote the voter chose. After the ballot is accepted, the interface prompts the voter to download their ballot access key file.

Storing the blinded value and blind signature against the voter's email is safe because blinding is perfectly hiding.

### 3.4 Phase 2: casting and changing a vote (anonymous)

The browser posts to `/anon/issues/{id}/ballot` using `fetch` with `credentials: "omit"`:

```
ballot public key
credential            (issue key's signature over the ballot public key)
option identifier
counter               (integer; exactly one more than the stored counter, or 1)
ballot signature      (ballot access key's signature over issue id, option identifier, counter)
```

The server verifies the credential, verifies the ballot signature, checks the issue is `open`, checks the option exists, checks that the counter directly follows the stored one, then stores or replaces the ballot, keyed by ballot identifier.

- Changing a vote is the same request with the next counter. Only the holder of the ballot private key can do it.
- The counter stops an old signed request from being replayed to revert a vote. Skipping ahead is refused, because a ballot given the highest possible counter could never be changed again, which would serve a coercer or a buyer of votes. It is a per-ballot integer, not a global sequence, so it reveals nothing about ordering between voters.
- The response is a bare accepted or rejected, with one exception: if the counter does not directly follow the stored one, the answer includes the stored counter (0 if there is no ballot). Only the holder of the ballot access key can get that answer. It lets a voter continue after restoring a key file or voting from another browser.
- One ballot can be changed at most 20 times a minute, since every version is written to disk. The counts are held in memory, with one time for all ballots and none for each.
- The browser does not store the chosen option, which would stay readable on a shared computer after voting closes. It learns it through the lookup (section 3.5) at each visit.

### 3.5 Ballot lookup

The holder of a ballot access key can learn which option its ballot names now (ANON-9). The voting page uses this to highlight the current vote whenever it loads and after a key file is restored.

1. The browser fetches `GET /anon/issues/{id}/challenge` anonymously. The challenge is the current time and an HMAC over that time and the issue, keyed with a secret made at program start. It is valid for two minutes and needs no stored state; a restart invalidates outstanding challenges.
2. The browser signs `TechLab Vote ballot lookup, version 1`, the issue, and the challenge with the ballot access key, and posts the public key, the challenge, and the signature to `/anon/issues/{id}/ballot/lookup`, anonymously.
3. The server checks the challenge and the signature, and answers with whether a ballot exists for that key, and if so its option and counter. It answers only while voting is open.

The lookup is subject to the same timing correlation as ballots (section 2, item 2): it follows the logged-in page load from the same address.

Consequence of having no published ballot list (ANON-16): a voter can confirm through the lookup that the server holds their ballot, but nobody outside the server can recount the totals. The published counts are taken on trust in the operator.

### 3.6 Ballot access key file (backup and restore)

A JSON file downloaded by the voter containing: issue identifier, ballot access key pair, credential. Restoring it into another browser gives that browser full control of the ballot. It contains nothing that identifies the voter, nor the option chosen.

In the browser, ballots are stored under a hash of the issue number and the voter's address, so that people sharing a computer do not use each other's ballots. Someone with access to that computer could test whether a given person's ballot access key is there and, while voting is open, look up and change that vote, so the page offers to remove the key.

Safari deletes what a site has stored after seven days of browser use without a visit to that site. Voters who use it need their ballot access key file if voting stays open longer than that.

- The file must be treated like a password: whoever holds it can change that vote.
- The voter may set a passphrase on the file (ANON-15). The key is derived with PBKDF2-HMAC-SHA-256 (at least 600,000 iterations, random salt) and the contents encrypted with AES-256-GCM, both through the browser's native WebCrypto. The passphrase never leaves the browser and cannot be recovered if forgotten.
- **If a voter loses both local storage and the file after voting, their vote stands but they cannot change it.** A replacement credential cannot be issued: issuing a second would allow two ballots.
- A voter who has not yet voted has no credential, so nothing can be lost; they vote normally from any browser (ANON-13).
- Remaining edge: the browser fails after the credential is issued but before the ballot is accepted. If local storage survives, pressing submit again resumes (issuance is idempotent). If local storage is also wiped in that interval, the voter is locked out of that issue. The interval is normally a few seconds, but lasts until the voter submits again if the ballot was not accepted. During it, the page in another browser tells the voter to return to the first one.

---

## 4. Authentication and sessions

- OIDC issuer `https://sso.techlab.csun.edu/realms/lab` (discovery confirmed reachable on 2026-12-21).
- Authorization-code flow with PKCE, `state`, and `nonce`. Confidential client. Scopes `openid email`.
- Libraries: `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`.
- Redirect URI to register in Keycloak: `https://vote.techlab.csun.edu/auth/callback`.
- The `email` claim is lower-cased and used as the user key. `email_verified` is ignored (AUTH-3). Every address, from any source, is normalised by `internal/email`, which refuses non-ASCII characters because some lower-case to ordinary letters and could impersonate another address.
- Keycloak is first contacted at the first login, not at startup, so the service can restart and accept anonymous ballots while Keycloak is down.
- The values tying Keycloak's answer to a login (`state`, `nonce`, PKCE verifier) are kept in a cookie, `__Secure-login`, `Path=/auth`, 10 minutes.
- Sessions are held in server memory, keyed by a random 256-bit identifier. A restart logs everyone out; nothing about sessions reaches disk. A session ends after 30 minutes idle or 8 hours in total.
- Cookie: `__Secure-session`, `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/u`. `Lax` is required so the cookie survives the redirect back from Keycloak.
- Every state-changing authenticated request carries a per-session anti-forgery token.
- Logout ends this application's session, then the login at Keycloak (AUTH-8). `https://vote.techlab.csun.edu/` must be registered on the client as a valid post-logout redirect URI. Keycloak returns there with `state=logged-out`, which leads to a logged-out page instead of straight back to the login. Whether campus login also ends depends on the realm's `csun` identity provider settings. If the session here has already expired, logging out still leads to Keycloak, without the ID token; Keycloak then asks the person to confirm.
- A login at Keycloak older than 30 minutes is not accepted (AUTH-10): the login request carries `max_age`, and the token's `auth_time` is checked, since the request passes through the browser. Keycloak then sends the person to campus login (`csun`, an OIDC provider), which may still answer without asking for a password. To prevent that, the provider's setting "Pass max_age" must be on in the realm.
- The root admin is recognised by comparing the session email with `ROOT_ADMIN_EMAIL` on every authorisation check, so no data-file edit can demote them. `ROOT_ADMIN_EMAIL_ROLE` can limit them (ROLE-10). It is applied in the same check, so it governs what the server allows and not only what pages show. The log warns at every start while it is limited.

---

## 5. Authorisation

| Action | Admin | Issue manager | Issue voter | Anyone else, logged in or not |
|---|---|---|---|---|
| Maintain site users, promote and demote admins | Yes | No | No | No |
| Create issue (only when no other issue is non-archived) | Yes | No | No | No |
| Edit issue text and options (`draft` only) | Yes | Yes | No | No |
| Add voters (`draft`, and `open` until the first close) | Yes | Yes | No | No |
| Remove voters (`draft` only) | Yes | Yes | No | No |
| Promote and demote managers of the issue | Yes | Yes | No | No |
| Open, close, reopen, reveal results | Yes | Yes | No | No |
| Set the `public` flag | Yes | Yes | No | No |
| Archive | Yes | Yes | No | No |
| Delete an archived issue | Yes | No | No | No |
| Obtain credential, vote | Only if voter | Only if voter | Yes | No |
| View results when `revealed` or `archived` | Yes | Yes | Yes | Only if `public` |
| View tally or turnout earlier | No | No | No | No |
| Read audit log | All | Own issues | No | No |

Site users and issues each have a lock. Where both are needed, the site user lock is always taken first. This keeps a person from being removed as a site user at the moment they are added as a voter.

State machine: `draft → open ⇄ closed → revealed → archived → deleted`, and `open` or `closed → void → deleted` if the votes were lost (STOR-11). A deleted issue keeps only its number and state, so numbers are never reused; every registry method treats it as absent (ISS-17). At most one issue is outside `archived` at any time (ISS-12); the storage layout stays per-issue so this limit can be lifted later without migration.

Public results are served without a session. The handler returns only the issue text, the choice text, the counts, and the numbers of eligible voters and of those added after opening, and only for issues that are `public` and `revealed` or `archived`.

Pages, chosen for the fewest clicks for voters (owner's decision, 2026-12-21):

- `/u/`, where every login ends: the voting page if the current issue is open and the visitor is on its voter list, administrators included. It shows only the question and the voting form, never administration. If the voter has obtained their credential but this browser lacks the ballot access key, the options are hidden and the page says "You started voting in another browser. Restore your ballot access key file to see or change your vote. If voting was interrupted, submit again from that browser." The server knows only that the credential was issued, never whether a ballot followed; the page asks it about the logged-in voter alone. Otherwise administrators are sent to `/u/admin`, and everyone else sees that nothing is open for them, with a link to results.
- The menu shows the version, Results, Site Integrity, Logout, and the visitor's address (so that people sharing a computer see whose ballot the browser uses); Admin for administrators; Manage for managers of the current issue.
- `/u/issues/{id}/reference`: the issue's reference material (ISS-18), rendered from Markdown by goldmark, which leaves out raw HTML and dangerous link schemes; for its voters once open, and for those who administer it.
- `/u/admin`: the current issue with a link to manage it, or the form for a new one; links to site users and the audit log; past issues.
- `/u/issues/{id}`: managing one issue, for its managers and administrators only.
- `/u/results`: public results, and private results of issues the visitor votes on or administers, marked as private. `/results` without a login shows public results only.
- The reference, results, and integrity pages have "Back to vote" at the top and bottom, leading to `/u/`, as the site name in the header is not recognised as a link.
- `/integrity`, and `/u/integrity` for people logged in: how votes are protected (ANON-18). It links to section 2 instead of listing the limits, and must claim no more than that section supports; whoever changes one checks the other.

---

## 6. Storage

```
data/
  lock                               single-instance lock (flock)
  site/users.json.enc                email, administrator flag
  audit/audit.jsonl.enc              append-only, hash-chained
  acme/                              certificate and account keys, not encrypted (section 7)
  issues/<issue-id>/                 numbered 1, 2, 3, … in order of creation
    issue.json.enc                   text, options, state, public flag, managers, voters, and counts once revealed
    signing-key.json.enc             issue RSA private key; deleted at archive
    issuance.json.enc                voter email → blinded value, blind signature; deleted at archive
    ballots.json.enc                 all ballots for the issue; deleted at archive
```

- **Encryption.** AES-256-GCM, key from `DATA_ENCRYPTION_KEY`, fresh random nonce on every write, file's relative path as associated data so one encrypted file cannot be substituted for another. Replacing a file with an older version of itself is not detected.
- **What the key protects.** Backups and copied disks, provided `.env` is not stored with them. Anyone holding both has the plaintext; anonymity then rests on the blind signatures, which is why ANON-1 does not depend on this key.
- **Ballots are one file per issue, not one file per ballot.** Per-ballot files would give each ballot a modification time. The file is rewritten whole on every change with entries sorted by ballot identifier, so file order carries no arrival order.
- **No identity crosses between `issuance.json.enc` and `ballots.json.enc`.** No field, timestamp, or counter is shared. This is the central invariant; `expectRecordsShareNothing` in `internal/web/browser_test.go` tests it on real records.
- **Writes.** Temporary file, fsync, rename, fsync directory. Directories `0700`, files `0600`. One mutex serialises all writes in process, plus `flock` on `data/lock` to stop a second instance.
- **Archive.** Keeps the counts made when the results were revealed, and deletes the signing key, issuance record, and ballots. The deletion is repeated at every program start for all archived and deleted issues, in case it failed. Deletion is best effort: a filesystem cannot guarantee erasure on SSDs, but backups never contain these files.
- **Backup.** The service writes `votingapp-YYYY-MM-DD.tar` to `BACKUP_DIR` every night at 10:00 UTC (2 or 3 a.m. in California), or at the next start if it was not running then, and keeps 14 days. It holds the site users, the audit log, and each issue's `issue.json.enc`, all still encrypted and all as they were at one moment. It never holds signing keys, issuance records, ballots (STOR-7), or `acme/`. A stored file that `internal/backup` does not know makes the backup fail, so that new kinds of files need a decision. A failure is logged and tried again every hour; voting goes on.
- **Restore.** `deploy/restore.sh` unpacks a backup into an empty data directory. At every start the service marks as `void` each issue that was opened but not revealed and has no voting data (STOR-11).
- **Audit log.** Each record is encrypted separately and holds the hash of the previous record, so alteration, reordering, or removal of a record is detectable, except removal of the newest records or of the whole log. An action is recorded before it is carried out, and is abandoned if recording fails.

---

## 7. Transport and HTTP hardening

- TLS 1.3 minimum, served by the Go binary on 443. Port 80 serves only ACME challenges and a redirect.
- Certificate from Let's Encrypt via `golang.org/x/crypto/acme/autocert`. The binary requests, installs, and renews it; no manual certificate handling. Certificate files named in `.env` remain as a fallback. Operator steps are in `HANDOFF.md` section 8.
- The ACME account key and certificate private key are cached in `DATA_DIR/acme/` (`0700`), **not encrypted**. Whoever has them can pose as this site, so they must never be backed up; if lost, a new certificate is requested.
- Binding 443 and 80 without root: systemd `AmbientCapabilities=CAP_NET_BIND_SERVICE`, service runs as a dedicated unprivileged user.
- Headers: `Strict-Transport-Security`, `Content-Security-Policy` (`default-src 'none'`; `script-src 'self' 'wasm-unsafe-eval'`, which the WebAssembly module requires; no inline script), `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy` turning off unused browser features, `frame-ancestors 'none'`, `form-action 'self'` (logging out leaves by a page refresh, since a redirect after a form would be subject to this rule), `Cache-Control: no-store` on all dynamic responses.
- Static assets are embedded with `go:embed`; nothing is loaded from another origin.
- **No access log.** Application logs carry no client address and no entry for `/anon/` requests except when the server itself fails, and then only the reason.
- Rate limiting on `/anon/` is held in memory only and never written out. Each client address (IPv6: its /64) has a budget per minute of 1200 key requests and 1200 lookup requests, refilling steadily. An address is forgotten once its budget has refilled, at most a minute after its last request. Excess requests get 429 with `Retry-After: 60`. The budgets are generous because a whole meeting may share one address behind campus address translation. Ballots have no budget per address, since one sender could use it up for everyone there: an invalid credential is rejected cheaply and before any disk access, and genuine ballots are limited one by one (section 3.4). Requests to `/anon/` may be at most 8 KiB.

---

## 8. Configuration (`.env`)

| Variable | Meaning |
|---|---|
| `PUBLIC_HOSTNAME` | `vote.techlab.csun.edu` |
| `OIDC_ISSUER_URL` | `https://sso.techlab.csun.edu/realms/lab` |
| `OIDC_CLIENT_ID` | Keycloak client identifier |
| `OIDC_CLIENT_SECRET` | Keycloak client secret |
| `ROOT_ADMIN_EMAIL` | Initial administrator; cannot be demoted |
| `ROOT_ADMIN_EMAIL_ROLE` | Optional. `admin` (default), `manager`, or `user`: the rights the root administrator has until the next restart (ROLE-10) |
| `DATA_DIR` | Path of the data directory |
| `DATA_ENCRYPTION_KEY` | 32 random bytes, base64 |
| `BACKUP_DIR` | Optional. Where nightly backups are written; `/var/backups/votingapp` if absent |
| `TLS_MODE` | `acme` or `files` |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | Used when `TLS_MODE=files` |
| `ACME_CONTACT_EMAIL` | Used when `TLS_MODE=acme` |
| `ACME_DIRECTORY_URL` | Optional. Set to the Let's Encrypt staging directory while testing, unset for production |

`.env` is installed at `/etc/votingapp/.env`, mode `0600`, owned by the service account `votingapp`, excluded from version control. A `.env.example` with no secrets is committed.

---

## 9. Proposed code layout

```
cmd/votingapp/        process entry point, wiring
internal/config/      .env loading and validation
internal/store/       encrypted atomic JSON file store
internal/email/       the one normal form of an email address
internal/auth/        OIDC login, sessions, anti-forgery tokens
internal/roles/       site user list, administrators, authorisation decisions (table in section 5)
internal/issue/       issue wording, state machine, voter and manager lists
internal/blind/       blind signatures; shared by server and browser
internal/credential/  blind-signature issuance
internal/ballot/      ballot verification, storage, tally
internal/audit/       hash-chained audit log
internal/backup/      nightly copy of the data without any voting data
internal/version/     identifies the running code
internal/serving/     HTTPS and HTTP listeners, certificates
internal/web/         HTTP handlers, split into authenticated and anonymous
internal/voting/      joins credentials and ballots to prepare, count, and delete; the only package using both
cmd/blindwasm/        WebAssembly wrapper around the blind-signature library (browser build)
web/                  templates, CSS, JavaScript, compiled WebAssembly module (embedded)
```

`internal/credential` and `internal/ballot` must not import each other, and `internal/ballot` must not import `internal/auth`. This makes the separation in section 6 checkable by the compiler and by an import-graph test.
