# VotingApp Handoff

Written 2026-12-21. Purpose: carry this project to `vote.techlab.csun.edu`, where development continues.

## 1. Status

- Building was authorised by the owner on 2026-12-21, starting with step 1 of section 10.
- Built: `internal/config` (step 1), `internal/store` (step 2), `internal/audit` (step 3), `internal/auth` with `internal/email` (step 4), `internal/roles` (step 5), and `internal/issue` (step 6). `internal/blind` and `internal/credential` (step 7) issue anonymous credentials: opening an issue creates its signing key, and archiving deletes the key and the issuance record. The voting page (step 8: `web/static/voting`, `cmd/blindwasm`) and ballots and counting (step 9: `internal/ballot`, `internal/voting`) are built, and results are shown (step 10). `deploy/build.sh` builds the program including the WebAssembly part. Static files are served gzip-compressed to browsers that accept it. The test of the browser code needs Node.js; `go test` skips it without Node.js, and `deploy/install.sh` refuses to install. Key and lookup requests to `/anon/` are rate-limited per address, and changes per ballot. A first security review by another AI model was worked through on 2026-12-21 (static review only; it does not replace step 13). Navigation was simplified on 2026-12-21: see ARCHITECTURE section 5, "Pages". Still to do: the remaining checks of step 11 and the independent review (13). The owner asked on 2026-12-21 for a site to try before voting is built, so the pages for login, users, issues, and the audit log (`internal/web`, `web/`), HTTPS (`internal/serving`), and the systemd service came next. Install or update with `deploy/install.sh`. All test data (issues, audit log, site users, and its backup) was wiped on 2026-12-22, and the site is ready for real use from then on; the version installed at that time was `c7dee4e`. Whatever `DATA_DIR` holds now is real. A "Site Integrity" page explains the protection of votes to voters (ANON-18). For testing the site in a lesser role, the root administrator's rights can be limited with `ROOT_ADMIN_EMAIL_ROLE` in `.env` (ROLE-10).
- Specification: `REQUIREMENTS.md` (what), `ARCHITECTURE.md` (how), and this file.
- The directory is a git repository. Go 1.27.5 is installed in `/usr/local/go`.
- Assistant session memory does not move with the directory. These files are the complete record.

## 2. What is settled

Everything marked **[D]** in `REQUIREMENTS.md`. In brief:

- Go, single binary, terminates its own TLS, no reverse proxy, filesystem JSON encrypted with a key from `.env`.
- Certificate from Let's Encrypt, obtained and renewed by the binary.
- Login through Keycloak realm `lab` at `sso.techlab.csun.edu`, confidential client, match on `email`, no `email_verified` requirement.
- Anonymity is cryptographic (blind signatures) and holds against the server operator and a disk holder. Client-side JavaScript is accepted.
- Administrators and managers cannot see who has voted. Nobody sees a tally or turnout before the results are revealed.
- Votes can be changed while open. The linking secret stays in the browser and can be downloaded, optionally passphrase-protected, and restored.
- No lasting receipts. The holder of a ballot access key can look up its current vote while voting is open (ANON-9, decided by the owner on 2026-12-21), but the vote can always still be changed.
- Admin-defined issue text and choice text, frozen permanently once the issue is first opened.
- Per-issue voter and manager lists, all subsets of the site user list.
- One non-archived issue at a time.
- Root admin from `.env` cannot be demoted. Other admins can be promoted and demoted, including self-demotion.
- Voters can be added until the issue is first closed, never removed once voting has started. A site user cannot be removed while a voter on, or a manager of, a non-archived issue.
- Close, reopen, reveal results, archive. Nobody sees results before they are revealed, and voting cannot be reopened afterwards. Managers may do all of these for their own issue. Archived issues and results are retained.
- Results are counts per option, with the numbers of votes counted, eligible voters, and voters added after opening. The ballot list is never published.
- Non-public results: voters, managers, and admins of that issue only. Public results: anyone, at `/results`, no login. The bare address leads straight to the login.
- All administrator and manager actions are audited.
- At archive, the issuance record, the individual ballots, and the signing key are deleted; counts, text, and lists are kept indefinitely, as is the audit log.
- Backups: written nightly by the service to `/var/backups/votingapp`, 14-day retention, never with any issue's voting data, `.env`, or certificate keys. They are not copied to another host for now (decided by the owner on 2026-12-22, see section 9). Restore with `deploy/restore.sh`. No host snapshots while an issue is open. Encryption key escrowed off-host with two holders.
- The application sends no email.

## 3. Proposals and their outcomes

None outstanding. All proposals are resolved:

| ID | Outcome |
|---|---|
| P-1 | Accepted. Secret in browser local storage, not a cookie. |
| P-2 | Decided by owner on 2026-12-21: lookup by ballot access key, no other receipt. Design in `ARCHITECTURE.md` section 3.5. |
| P-5 | Changed by owner. Credential is issued automatically at first vote, not at first view, so a voter who has not voted cannot be locked out. Cost: see section 6. Owner confirmed on 2026-12-21 with the cost stated (a holder of the disk and `.env` key can see who voted, not how). |
| P-11 | Decided: established library. Go blind-signature library compiled to WebAssembly. |
| P-13 | Accepted. Exactly one choice per ballot; at least two choices per issue. |
| P-3 | Accepted. Text frozen at first open. |
| P-4 | Accepted. No tally or turnout while open. |
| P-6 | Accepted. Let's Encrypt. |
| P-7 | Rejected. One non-archived issue at a time. |
| P-8 | Accepted. Managers may archive. |
| P-9 | Rejected. Public means anyone, no login. |
| P-10 | Accepted. |
| P-12 | Rejected. Ballot list is never published. |
| P-14 | Accepted. Optional passphrase on the key file. |

## 4. P-11: browser-side blind-signature code

The algorithm is the same in both options: RSA blind signatures as standardised in RFC 9474 (Chaum's 1983 scheme; deployed in Privacy Pass and Apple Private Relay). The choice is only who wrote the code that runs it in the browser. Browsers have no built-in blind-signature function, so one of these is unavoidable.

| | Hand-written JavaScript | Go library compiled to WebAssembly |
|---|---|---|
| Who wrote the cryptographic code | This project (about 150 lines) | An established library (candidate: Cloudflare `circl`), the same code the server runs |
| Reviewable by reading what the browser receives | Yes | No; a binary of a few megabytes. Reviewable only as Go source plus a reproducible build |
| Risk of a subtle implementation mistake | Higher; mitigated only by RFC test vectors and review | Lower; library is already tested and used elsewhere |
| Client and server can disagree | Possible; two implementations | No; one implementation |
| Download size | Negligible | Several megabytes, once, cached |
| Content-Security-Policy | Strictest | Must allow WebAssembly compilation (`'wasm-unsafe-eval'`) |

**Decided: WebAssembly with an established library.** To confirm at build time: that the library builds for the browser target and matches the RFC 9474 test vectors.

The ballot access key (ECDSA P-256) and the key-file passphrase encryption use the browser's native WebCrypto in either case.

## 5. Formerly open questions: answers

Proposed by the designer and **accepted by the owner on 2026-12-21**. All four are part of the plan and are reflected in `REQUIREMENTS.md` (sections 1, 7, 11) and `ARCHITECTURE.md`. "Proposed" below is the original wording.

### Q-1 Root admin and the site user list

Proposed: yes. The email in `ROOT_ADMIN_EMAIL` is always treated as a site user and administrator, by configuration, whether or not a record exists; the record is created at first login. They are not a voter on any issue unless added to its voter list.

### Q-2 Retention

| Data | Proposed retention | Reason |
|---|---|---|
| Archived issue: text, choices, counts, `public` flag, voter and manager lists | Indefinite | It is the record of the decision. The lists are needed to decide who may view non-public results. |
| Issuance record (in effect, who voted) | Deleted at archive | Its only purpose is to refuse a second credential. Archive is terminal, so it has no further use and is the most sensitive file. |
| Individual ballots | Deleted at archive | Only the counts are needed afterwards. |
| Issue signing private key | Deleted at archive | Already in the design. |
| Audit log | Indefinite | Small, and it is hash-chained, so trimming it would break the chain. |

Deletion is best effort: a filesystem cannot guarantee erasure on SSDs, and any backup taken earlier still holds the files. That makes backup retention (Q-3) part of this answer.

### Q-3 Backups and key escrow

A finding first, which is a fact of the design rather than a proposal: **copies of the data taken at different times while an issue is open can link voters to ballots.** If one copy and the next differ by one new issuance entry and one new ballot, that voter cast that ballot. This applies to backups, filesystem snapshots, and virtual-machine snapshots alike, for anyone who also holds the `.env` key. It is recorded in `ARCHITECTURE.md` section 2.1.

Proposed:

1. The binary provides a backup subcommand that writes a consistent copy of `DATA_DIR` while holding the store lock. Files are already encrypted, so the copy needs no further encryption. (Changed on 2026-12-21: the service writes the backup itself, as it holds the lock.)
2. While an issue is `open`, the backup **omits that issue's issuance record and ballots**. Cost: if the disk is lost during open voting, the votes cast so far are lost and the vote is rerun. Voting windows are short; the alternative is the linking risk above. (Changed on 2026-12-21: omitted in every state; see STOR-7.)
3. No filesystem or virtual-machine snapshots of the host while an issue is open. This is an operating rule the software cannot enforce.
4. Run the backup nightly to another host. Keep 14 days, so that data deleted at archive (Q-2) is really gone two weeks later. (Changed on 2026-12-22: no copy to another host for now; see section 9.)
5. `.env` is never included in a backup.
6. `DATA_ENCRYPTION_KEY` is escrowed off the host and apart from the backups, held by two people (for example a password manager entry and a sealed printed copy). Losing it loses all data; storing it with the backups makes the encryption pointless.

### Q-4 Notifying voters

Proposed: the application sends no email. Sending mail would add an SMTP dependency, another secret in `.env`, and more attack surface, and login links in email teach users to trust phishing. Instead the issue's management page shows the voter email list and the site address in a form the manager can copy into their own announcement. A voter who logs in sees the active issue if they are on its list.

## 6. Facts the owner should confirm they accept

From `ARCHITECTURE.md` sections 2 and 3. These are properties of the chosen approach, not defects to be fixed later.

- A voter who loses both their browser storage and their ballot access key file after voting cannot change their vote. No recovery is possible without allowing double voting. A voter who has not yet voted is unaffected.
- **Because credentials are issued at first vote, the server's issuance record is effectively a list of who voted** (not how). The application shows it to nobody, but a person holding the disk and the `.env` key can read it. This weakens "administrators cannot see who has voted" from a cryptographic guarantee to an application-level one for anyone with that access. Issuing at first view instead would hide participation but reintroduce the lockout.
- Anonymity against a malicious operator depends on the code the server delivers to the browser and on the operator not correlating network traffic. Blind signatures defeat inspection of stored data; they do not defeat an operator who rewrites the client code or records connections.
- A malicious operator can add ballots. The design protects anonymity from the operator, not the tally. With the ballot list unpublished, the counts cannot be independently recounted; a voter can only confirm through the lookup that their own ballot is held.
- **Votes survive a crash or reboot, so they are on disk, and old file versions may be recoverable.** Someone with the disk and the `.env` key could then link voters to ballots. Accepted by the owner on 2026-12-21; see `ARCHITECTURE.md` section 2.1 for mitigations.

## 7. Coding standards (owner's, mandatory)

- Code must be readable and verifiable by a person without running it.
- Clear descriptive names. Straightforward logic over compact cleverness.
- No monolithic functions. Each distinct sub-process becomes its own named function. One function, one job.
- Inputs, outputs, and side effects of every function are obvious.
- Every function, module, and non-trivial type is documented, concisely. Documentation explains purpose, intent, edge cases, and why; it never narrates syntax.
- Suggestions are raised and accepted before they become part of the plan.

## 8. Let's Encrypt certificate: operator steps

There is no certificate to create or install by hand. The binary asks Let's Encrypt for one the first time a browser connects, proves it controls the hostname, stores the result, and renews it about 30 days before expiry.

What the operator does:

1. **DNS.** Point `vote.techlab.csun.edu` at the server's public address. Check with `dig +short vote.techlab.csun.edu`.
2. **Firewall.** Let's Encrypt's servers must reach the host from the internet on 443 (and 80). Campus and host firewalls both need to allow this. This is the step most likely to fail. Check from an outside network, not from campus.
3. **Nothing else on the ports.** No Apache, nginx, or other service bound to 80 or 443.
4. **`.env`.** Set `TLS_MODE=acme`, `PUBLIC_HOSTNAME=vote.techlab.csun.edu`, `ACME_CONTACT_EMAIL` to an address that should receive expiry warnings.
5. **Test against staging first.** Set `ACME_DIRECTORY_URL=https://acme-staging-v02.api.letsencrypt.org/directory`, start the service, open the site. The browser will warn that the certificate is untrusted; that is expected and proves the mechanism works. Staging avoids Let's Encrypt's production rate limits while firewall problems are being sorted out.
6. **Switch to production.** Stop the service, remove `ACME_DIRECTORY_URL`, delete `DATA_DIR/acme/`, start the service, open the site. The certificate should now be trusted.
7. **Never back up `DATA_DIR/acme/`.** Its keys are not encrypted, and whoever has them can pose as the site. Losing it only means a new certificate is requested.

If the host cannot be made reachable from the internet, this method does not work. The alternatives are a DNS-based challenge (needs API access to the `csun.edu` DNS zone and a separate tool) or a certificate from campus IT, either one used with `TLS_MODE=files`.

## 9. Other prerequisites on the new server

| Item | Detail |
|---|---|
| Keycloak client | In realm `lab`: confidential client, standard flow enabled, valid redirect URI `https://vote.techlab.csun.edu/auth/callback`, `email` claim in the ID token, valid post-logout redirect URI `https://vote.techlab.csun.edu/`. Record the client identifier and secret for `.env`. |
| Keycloak realm | Identity is the `email` claim alone, so the realm must not let people choose their address. Set by the owner on 2026-12-21: only administrators can edit `email` (user profile); the `csun` provider's sync mode is "Force", so the campus address is copied at every campus login; its "Pass max_age" (under "Advanced") is on, so that campus login is asked to repeat an old login (AUTH-10). Login was tested afterwards and works, which also shows that the realm supplies `auth_time`. Self-registration and duplicate emails are off (confirmed by the owner on 2026-12-22). Not yet confirmed: the "Review Profile" step of `CSUN first broker login` does not let people change their address; every local account is accounted for, and no existing account holds a wrong address; impersonation is restricted; campus login really asks for the password when the last login is over 30 minutes old. |
| Container host | No snapshots, replication, or backups of this container's dataset may be made while an issue is open (`ARCHITECTURE.md` section 2.1). Confirmed by the owner on 2026-12-22. Check again if the host or its backup tools change. |
| Copying backups | Not done for now, decided by the owner on 2026-12-22 because of the effort of setting it up. Accepted consequence: if the disk is lost, so are the site users, the audit log, and past results, and any outstanding issue is invalid and voted on again. The nightly backups on the server itself only help against mistakes and damaged files. If copying is set up later, copy `/var/backups/votingapp` (readable by root and `votingapp` only), never `/var/lib/votingapp` or the whole container. |
| Go toolchain | Current stable release. |
| Node.js | Ubuntu package `nodejs`, only for testing the browser code before each installation. |
| Service account | System user `votingapp`, no password or login shell. Owns `/etc/votingapp/.env` (`0600`) and `DATA_DIR`, `/var/lib/votingapp` (`0700`). Created 2026-12-21. |
| Program file | `/usr/local/bin/votingapp`, owned by root so that a compromised service cannot replace its own code. |
| Service manager | systemd unit with `AmbientCapabilities=CAP_NET_BIND_SERVICE`. |
| Secrets | Generate `DATA_ENCRYPTION_KEY` with `openssl rand -base64 32`. Store a copy off the host. |
| Version control | `git init`; ignore `.env` and the data directory. |

## 10. Suggested build order

Each step is testable alone. Progress is in section 1.

1. `internal/config`: load and validate `.env`.
2. `internal/store`: encrypted atomic file store, with tests for tamper detection and file-substitution rejection.
3. `internal/audit`: hash-chained log.
4. `internal/auth`: OIDC login and sessions against realm `lab`.
5. `internal/roles` and site user management; root-admin rule.
6. `internal/issue`: state machine, single-active-issue rule, voter and manager lists, locking rules.
7. `internal/credential`: blind-signature issuance, validated against RFC 9474 vectors.
8. Client cryptography in `web/`: key generation, blinding, unblinding, backup and restore with passphrase, validated against the same vectors.
9. `internal/ballot`: anonymous cast, change, tally.
10. Results pages, public results without login, archive.
11. TLS with Let's Encrypt, security headers, systemd unit.
11a. Nightly backup, with a test that no voting data is in it and that a restored open issue becomes void. Done.
12. Tests of the anonymity invariants: no shared field between issuance and ballot files, import-graph separation, `/anon/` rejects cookies, no client address in any log. Done.
13. Independent security review before any real vote is held.

## 11. Verified during specification

- `https://sso.techlab.csun.edu` is Keycloak.
- `https://sso.techlab.csun.edu/realms/lab/.well-known/openid-configuration` returns a valid discovery document with issuer `https://sso.techlab.csun.edu/realms/lab`.
- Verified 2026-12-21: the client exists and login works, so the realm supplies `email`. PKCE is required, only the exact callback address is accepted, and login is passed to an identity provider named `csun`.
