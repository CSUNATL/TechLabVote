# VotingApp Requirements

Target host: `vote.techlab.csun.edu`. Language: Go. Status: under construction; see `HANDOFF.md` section 1.

Priority order when requirements conflict: **anonymity > security > everything else**.

Markers:

- **[D]** decided by the project owner.
- **[P-n]** proposed by the designer, not yet accepted. See `HANDOFF.md` section 3 for the list. Do not treat as final.

---

## 1. Authentication

| ID | Requirement |
|---|---|
| AUTH-1 [D] | Users log in through Keycloak at `https://sso.techlab.csun.edu`, realm `lab`, using OIDC authorization-code flow. |
| AUTH-2 [D] | The OIDC client is confidential (client secret). |
| AUTH-3 [D] | Identity is the `email` claim, compared case-insensitively. `email_verified` is **not** required. |
| AUTH-4 [D] | All SSO settings are read from a `.env` file. |
| AUTH-5 [D] | `.env` names one initial user (the *root admin*). On first login that user is marked administrator. |
| AUTH-7 [D] | The root admin is always a site user and administrator by configuration; their user record is created at first login. They are a voter only where listed. |
| AUTH-8 [D] | Logging out also ends the person's login at Keycloak, so that the next user of a shared computer cannot log in as them. |
| AUTH-9 [D] | Anyone not logged in who visits the site's bare address is sent straight to the login. Only `/results`, the logged-out page, and error pages are shown without a login. |
| AUTH-10 [D] | A login needs a login at Keycloak that is less than 30 minutes old; Keycloak is asked to repeat an older one. Otherwise a login left alive on a shared computer would let the next person in without a password. Decided by the owner on 2026-12-21, after the security review. |
| AUTH-6 [D] | An SSO-authenticated person who is not entitled to an issue sees an access-denied page containing no issue details. |

## 2. Roles

All roles are subsets of the site user list.

| ID | Requirement |
|---|---|
| ROLE-1 [D] | **Site user**: an email on the site user list. Only site users can hold any other role. |
| ROLE-2 [D] | **Administrator**: site-wide rights. There may be several. |
| ROLE-3 [D] | Administrators can promote site users to administrator and demote administrators, including themselves. |
| ROLE-4 [D] | The root admin named in `.env` can never be demoted within the application, by anyone, including themselves. ROLE-10 is the only limit on them. |
| ROLE-10 [D] | `ROOT_ADMIN_EMAIL_ROLE` in `.env` limits what the root admin sees and may do, so that they can use the site exactly as others do: `admin` (normal), `manager` (as a manager of every issue, without rights over the site), or `user` (as a site user who is neither, even where a manager list names them). They vote only where listed in every case. It takes effect at the next start and concerns nobody else. Decided by the owner on 2026-12-21. |
| ROLE-5 [D] | **Manager**: assigned per issue. Has administrator rights for that issue only. |
| ROLE-6 [D] | A manager of an issue can promote any site user to manager of that issue and demote any manager of that issue. |
| ROLE-7 [D] | **Voter**: assigned per issue. Anyone on an issue's voter list is a voter for that issue. |
| ROLE-8 [D] | Administrators and managers are voters on an issue only if they are on its voter list. |
| ROLE-9 [D] | Only administrators create issues and maintain the site user list. |

## 3. Site user list

| ID | Requirement |
|---|---|
| USER-1 [D] | Administrators add site users by supplying a list of email addresses. |
| USER-2 [D] | A site user cannot be removed while they are on the voter list of any non-archived issue. |
| USER-3 [D] | A site user cannot be removed while they are a manager of any non-archived issue; they must be demoted there first. Otherwise they would regain that right unnoticed if added again. Decided by the owner on 2026-12-21, after the security review. |

## 4. Issues

| ID | Requirement |
|---|---|
| ISS-1 [D] | An issue has administrator-defined text and administrator-defined options. Option text is free-form, not limited to yes/no, so negatively worded issues (for example votes of no confidence) can be made unambiguous. |
| ISS-2 [D] | Each issue has its own voter list, its own manager list, and its own results. |
| ISS-3 [D] | Issue states: `draft`, `open`, `closed`, `revealed`, `archived`; and `void` for an issue whose votes were lost (STOR-11). |
| ISS-4 [D] | Administrators and the issue's managers open and close voting. |
| ISS-5 [D] | A closed issue can be reopened, but only until its results are revealed (ISS-19). |
| ISS-19 [D] | Closing ends voting but shows results to nobody, managers and administrators included. Administrators and the issue's managers reveal the results in a separate step, which cannot be undone and rules out reopening. An issue can be archived only after that. Otherwise a manager could close, read the counts, reopen, and learn from the next counts how someone voted in between. Decided by the owner on 2026-12-21, after the security review. |
| ISS-6 [D] | Issue text and option text are locked while voting is open. |
| ISS-7 [D] | Issue text and option text are locked permanently once the issue is first opened, because ballots already cast refer to that wording. |
| ISS-8 [D] | Voters are added by supplying a list of email addresses; each must already be a site user. |
| ISS-9 [D] | While an issue is open for the first time, voters can be added but never removed. See ISS-15 for later. |
| ISS-10 [D] | Voters cannot be removed once voting has started, because their ballot cannot be found or withdrawn. Removal is permitted only in `draft`. |
| ISS-11 [D] | An administrator can reset: archive the current issue and create a new one. Archived issues and their results are kept and are read-only, until deleted (ISS-17). |
| ISS-12 [D] | Only one issue may be non-archived at a time. The current issue must be archived before a new one is created. Chosen to keep the voter experience simple; may be relaxed later. |
| ISS-13 [D] | Archiving is permitted to administrators and to the issue's managers. |
| ISS-18 [D] | An issue may have reference material: a Markdown file of up to 256 KiB with a title, attached, replaced, or removed by the issue's managers and administrators while it is a draft, and fixed once voting opens. Voters see a link "Reference Material: title" below the options, leading to the rendered file with "Back to vote". Raw HTML and dangerous links in the file are not rendered. Decided by the owner on 2026-12-21. |
| ISS-17 [D] | An administrator can delete an archived issue. Its text, choices, counts, `public` flag, voter list, and manager list are erased; only its number is kept, so that numbers are never reused. Audit log entries about it are kept, as the log cannot be altered, and the deletion is recorded. Decided by the owner on 2026-12-21. |
| ISS-16 [D] | Voters see the options in a random order, different at each view and without numbers, so that no option gains from its place in the list. Ballots refer to an option by its original position. Results and management pages use the original order. |
| ISS-15 [D] | Voters cannot be added once the issue has been closed for the first time, even after a reopen. Decided when closing still showed the results, so that the change in counts after a reopen could reveal how a late voter voted; kept although ISS-19 now prevents that too. |
| ISS-14 [D] | A voter picks exactly one of the issue's choices ("options"). An issue has at least two choices. |

## 5. Voting and anonymity

| ID | Requirement |
|---|---|
| ANON-1 [D] | Nobody can link a ballot to a voter: not other users, not managers, not administrators, not the server operator, and not someone holding a copy of the disk and the `.env` keys. Known exception, accepted with STOR-10: a disk holder who recovers old file versions (`ARCHITECTURE.md` section 2.1). |
| ANON-2 [D] | Unlinkability is achieved cryptographically with blind signatures, not by policy. Client-side JavaScript is accepted as the cost. |
| ANON-3 [D] | Administrators and managers cannot see who has voted. They are as blind as any other user. |
| ANON-4 [D] | Until an issue's results are revealed, no tally and no turnout count is shown to anyone. |
| ANON-5 [D] | A voter can change their vote while the issue is open. |
| ANON-6 [D] | The secret that links a voter to their ballot is held only in the voter's browser. The server never receives it. |
| ANON-7 [D] | The secret is held in browser local storage, not in a cookie. A cookie is sent to the server on every request, including authenticated ones, which would link identity to ballot. |
| ANON-8 [D] | A voter can download the secret to a file and restore it later in another browser or machine, to keep the ability to change their vote. |
| ANON-9 [D] | **Lookup by ballot access key.** The holder of a ballot access key can ask, anonymously and while voting is open, which option their ballot currently names, so that the voting page can show it, also after a restore or a change from another browser. The request must prove possession of the key by signing a fresh challenge. No other receipt or lookup exists. Decided by the owner on 2026-12-21, replacing "no receipt, no lookup": the key already lets its holder change the vote, and changing it until voting closes remains the defence against pressure. |
| ANON-11 [D] | Unanimous results and small turnouts reveal votes by arithmetic. This leakage is accepted. |
| ANON-13 [D] | The voting credential is issued automatically at the moment a voter submits their first vote, not earlier. A voter who has not yet voted holds nothing that can be lost, so losing browser data before voting does not prevent them from voting. |
| ANON-17 [D] | The browser-side blind-signature arithmetic uses an established library, not code written for this project. |
| ANON-15 [D] | The downloaded secret file can optionally be protected with a passphrase chosen by the voter. |
| ANON-18 [D] | A "Site Integrity" page, linked in the header of every page and readable without a login, explains briefly, for technically educated readers, why votes are anonymous and secure, and links to the running version of the code on GitHub for public review. The page does not list the limits but links to the threat model in `ARCHITECTURE.md` section 2. Decided by the owner on 2026-12-22. |
| ANON-16 [D] | The list of individual ballots is never published. Only per-choice counts leave the server. |
| ANON-14 | The server writes no record that carries both a voter identity and a ballot identifier, and no timestamp, sequence number, or IP address on any ballot. |

## 6. Results

| ID | Requirement |
|---|---|
| RES-1 [D] | When an issue's results are revealed, logged-in users entitled to it see a report of the results. |
| RES-2 [D] | The report shows the count per option, the number of votes counted, the number of eligible voters, and how many of those were added after voting opened. No percentages, no pass/fail threshold. The last three numbers were added by the owner on 2026-12-21, after the security review, so that voters can judge the result. |
| RES-3 [D] | If an issue is not tagged `public`, only its voters, its managers, and administrators can see its results. |
| RES-4 [D] | An issue's results can be tagged `public`. |
| RES-5 [D] | Results of a public issue, once revealed, are visible to anyone at `/results`, with no login. |

## 7. Storage

| ID | Requirement |
|---|---|
| STOR-1 [D] | Persistence is filesystem-based JSON files. No database server. |
| STOR-2 [D] | Files are encrypted at rest with a key supplied in `.env`. |
| STOR-3 | Writes are atomic (temporary file, fsync, rename). Files and directories are owner-only. |
| STOR-10 [D] | An open issue survives a crash or reboot of the server: votes already accepted are kept and voting continues without restarting the issue. Its issuance record, ballots, and signing key are therefore kept on disk. The anonymity cost is in `ARCHITECTURE.md` section 2.1, "Old versions on the disk". |
| STOR-4 [D] | When an issue is archived, its issuance record, its individual ballots, and its signing private key are deleted. |
| STOR-5 [D] | An archived issue's text, choices, counts, `public` flag, voter list, and manager list are kept until an administrator deletes the issue (ISS-17). The audit log is kept indefinitely. |
| STOR-6 [D] | The running service writes a consistent copy of its data every night to a local directory. Decided by the owner on 2026-12-21, replacing a backup subcommand, which could not run beside the service. The backups are not copied to another host for now (owner's decision, 2026-12-22): if the disk is lost, so are the site users, the audit log, and past results, and outstanding issues are voted on again. |
| STOR-7 [D] | A backup never contains any issue's signing key, issuance record, or ballots, whatever its state, because successive copies could link voters to ballots. An issue can be closed and reopened between two backups, so leaving them out only while it is open would not be enough. Votes not yet revealed are lost if the disk fails; the vote is then rerun. |
| STOR-11 [D] | An issue restored from a backup before its results were revealed never resumes. The service marks it `void` when it starts; it has no results, and the vote is held again as a new issue. If only part of the voting data is missing, the service does not start. |
| STOR-8 [D] | Backups never include `.env` or the certificate keys. Operating policy: nightly on the server itself, 14-day retention, no filesystem or virtual-machine snapshots while an issue is open, encryption key escrowed off-host and apart from backups with two holders. |

## 8. Deployment

| ID | Requirement |
|---|---|
| DEP-1 [D] | The Go binary terminates TLS itself. There is no reverse proxy. |
| DEP-2 [D] | The service answers at `vote.techlab.csun.edu`. |
| DEP-3 [D] | Certificates are obtained automatically through ACME (Let's Encrypt), with a `.env` option to use certificate files instead. |
| DEP-4 [D] | The source code is public at `https://github.com/CSUNATL/TechLabVote`, so that voters can review it. |
| DEP-5 [D] | The header of every page shows the branch and commit of the running code, linked to that code. Only code already on GitHub can be installed. |

## 9. Audit

| ID | Requirement |
|---|---|
| AUD-1 [D] | Every administrator and manager action is recorded: actor, time, action, target, detail. |
| AUD-2 | The audit log never records credential issuance, ballot submission, or ballot change. |
| AUD-3 | Administrators can read the whole audit log. Managers can read entries for their issues. |

## 11. Notification

| ID | Requirement |
|---|---|
| NOTE-1 [D] | The application sends no email. The issue management page shows the voter email list and the site address in a form the manager can copy into their own announcement. |

## 10. Code standards

The owner's standards apply to all code: readable without running it, small single-purpose functions, every function, module and non-trivial type documented, documentation explains intent rather than syntax. See `HANDOFF.md` section 6.
