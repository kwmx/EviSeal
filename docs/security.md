# Security baseline

eviSeal handles evidence and signs records that other teams rely on, so the pilot starts from a secure baseline even though it uses only synthetic and public test data. Every pull request is reviewed against this page. If a change needs an exception, write it down in the pull request and get the owner of this page (Faisal) to approve it.

## Threat model in brief

From A1 section 1.3 and A4 section 7:

- An outsider may alter, replay or misroute an exported ZIP, rewrite unsigned hashes, or supply a stale package.
- An insider may try to release an item without permission, approve their own request, or export more than a grant allows.
- Uploads, transfer media, ZIP contents and keys found inside a package are untrusted.
- We assume the endpoints, private keys and local trust settings are protected. Breaking the cryptography or compromising the signing service is outside the pilot's claims.
- Our records start at intake. We cannot prove what happened to a working copy offline, and we do not claim legal admissibility.

## Keys and secrets

- Private keys, passwords, tokens and `.env` files never enter Git. `.gitignore` blocks the common names and the pre-commit `detect-private-key` hook blocks key material. If a secret is committed anyway, treat it as exposed: revoke it, replace it, and tell the team. Deleting the commit does not undo the exposure.
- Keys are separated by role (system, checkpoint, receiver), and each record type can be signed only by its role's key (`codec.SIGNER_ROLE`). The receiving team's key never sits on the central server.
- Private key files hold the key as PKCS#8 encrypted with a passphrase of at least 12 characters. They are created with owner-only permissions (mode 0600) and never overwritten. On Windows, keep them in a folder only you can open.
- Loading refuses a private key file that you own and that your group or other users can access (anything other than mode 0600), the way ssh does. Files mounted into a container belong to another user and are not checked.
- Passphrases come from a file (for Docker secrets and scripts) or a prompt, never from a command-line argument, where they would show in shell history and the process list. A command that needs a passphrase it was not given, and has no terminal to ask on, stops with a message that says how to supply it.
- Only public keys are shared. A public key file carries no roles; each verifier assigns roles to the keys it trusts in its own policy file, so a key file cannot grant itself authority.
- `SigningKey` hides the private key from `repr()`. Keep it that way, and never log key material.
- Test keys are generated per test run or per repetition and thrown away afterwards (A4 section 5.3).
- The database URL is a `SecretStr` in the settings, so printing the settings does not reveal the password.

## Authentication and authorization

- Passwords are 12 to 256 characters and are hashed with scrypt (A4 section 3.3) through Python's `hashlib.scrypt`: a random 16-byte salt, r = 8, p = 1 and N = 2 to the power `EVISEAL_PASSWORD_HASH_COST` (default 17, OWASP's current minimum). Each stored hash records its own parameters, so the cost can rise later. Only the hash is stored, and it never leaves the identity service.
- A wrong password, an unknown user, a disabled account and a locked account get the same message, and each costs one scrypt computation, so neither the reply nor its timing reveals which usernames exist.
- After `EVISEAL_LOGIN_MAX_FAILURES` wrong passwords in a row (default 5), the account is locked for `EVISEAL_LOGIN_LOCKOUT_SECONDS` (default 15 minutes). Failures are counted by one UPDATE in the database, so parallel wrong guesses cannot overwrite each other's count, and a correct password is refused if the account was locked while it was being checked. Anyone who knows a username can trigger this lock on purpose. The team accepts that for the local pilot, where the server is reachable only from the machine running it; an affected user waits out the lockout.
- At most four password checks run at once, so a burst of sign-in attempts cannot exhaust memory (each check takes about 128 MiB at the default cost). The cost setting is capped at 18.
- Session tokens are 32 random bytes from `secrets.token_urlsafe`. Only their SHA-256 is stored, so a copy of the database cannot be used to sign in. Sessions expire after `EVISEAL_SESSION_TTL_SECONDS` (default 8 hours) and end at once on sign-out. Tokens travel in the `Authorization: Bearer` header, never in a URL.
- The browser's upload component never holds a session token. The frontend server asks for an upload token (`POST /api/v1/cases/<case_id>/upload-tokens`) for a seizing officer on one case and passes only that to the component. An upload token is accepted on the upload routes only, reaches only uploads of its case, carries no admin rights, stops working after `EVISEAL_UPLOAD_TOKEN_IDLE_SECONDS` (default 10 minutes) without use, and ends with the session that asked for it. Like session tokens, only its SHA-256 is stored.
- A missing, unknown, expired or revoked token gets 401 with `WWW-Authenticate: Bearer`. A malformed sign-in request gets 422 naming the bad fields, never echoing the password.
- Admin rights let an account manage users and cases, nothing more. Access to evidence comes only from case roles and approved grants. The `eviseal-server` admin commands act as an administrator, because anyone who can run them already controls the server.
- Every permission decision happens in `eviseal.server.services`. Routes and the frontend never decide.
- The frontend keeps the session token in the browser tab's server-side Streamlit session. It never goes into the page, a URL or a log, and signing out or a 401 from the backend clears the whole session. Hiding a sidebar entry from a role is a convenience; the backend still checks every request.
- The frontend escapes every value from the API before putting it into HTML, and its messages never repeat what the backend or the network said. Streamlit is set to `showErrorDetails = "none"`, so a crash shows the browser a generic message and the traceback goes only to the server log.
- Deny by default. Check the actor's current role and case assignment on every request. Seeing an item in a list never grants access to its content.
- Recheck grants at the moment of release, not only when they were issued. A working copy is released only after `approvals.verify_grant` passes inside the release's unit of work: the grant is the caller's own, not revoked, signed, still approved by a team lead on the case, and covers exactly that item, version and action. The copy is hashed against the item's signed intake certificate before it is sent; a copy that does not match is logged as a failed release and never sent.
- Log every denied attempt in the custody chain with the actor, item and action, and the reason code in `details["denial_reason"]` (the A4 scenario ID where one applies), then raise `AuthorizationError`. Commit the denial in its own unit of work first; the request's main unit of work rolls back when the error passes through it.
- An export releases no ZIP bytes until every grant, the export actor and the recipient's full-log permission are confirmed, twice: before the build and again before the ZIP is placed in the handoff folder. The ZIP and its checkpoint are staged and only published, by an atomic rename into the handoff and checkpoint folders, after the export is committed. A refused or failed export deletes every file it wrote.
- Leaders cannot approve their own requests. Each action (access, download, export) needs its own approval. Request reasons and decision notes are free text from users: they stay in the database and never enter a signed record or the custody log, which an export carries to another team.

## Uploads and evidence storage

- Uploads are streamed to disk in bounded chunks and never held whole in memory. docs/uploads.md has the protocol and its limits.
- Unfinished uploads live in a staging folder apart from the originals.
- After intake, an original is read-only and nothing writes to it again. Working copies and exports are separate files.
- The evidence store (`server/storage/evidence_store.py`) never replaces a file. It places an upload in `originals/` and hashes the stored copy against the size and SHA-256 intake computed. Only after a match does it delete the staged upload and make the original read-only. On a mismatch it removes the stored copy and keeps the upload. A working copy is checked against the item's certificate the same way.
- Storage paths are built from validated IDs, never from user-supplied file names.
- Evidence is never executed or opened by a program that might execute it. Image parsing (fls, icat) runs on an isolated read-only copy with time and resource limits. If parsing fails, the original is kept and coverage is marked incomplete.

## ZIP handling at the receiver

From A4 section 3.5 and Appendix B.7:

- Freeze the exact received bytes within an input size limit, then hash and measure that frozen copy. Every later check reads the frozen copy.
- Never extract to a path chosen by the ZIP, never unpack nested archives, and never run anything from the ZIP. Stop reading a member as soon as it proves unsafe.
- Enforce the limits below while streaming. The time limit starts when the freeze starts, and the elapsed time is checked between chunks, so a slow or trickling input also stops at the limit.

### Limits

The receiver policy sets these under `zip_limits`, and the example policy uses the defaults below. A receiving team may lower them, or raise them for large images: the server accepts uploads up to 64 GiB by default, and the 2 GiB default suits the pilot. When `max_archive_bytes` goes up, `max_expanded_bytes` and `max_screen_seconds` usually need to go up with it.

| Limit | Default | Why |
| --- | --- | --- |
| `max_archive_bytes` | 2 GiB | The largest pilot exhibit is the DFR-15 image at about 318 MiB. |
| `max_entries` | 1,000 members, manifest included | N1 has 5. |
| `max_expanded_bytes` | 2 GiB in total | The package builder stores members, so the expanded size is close to the archive size. |
| `max_member_ratio` | 100:1 for a compressed member | A stored member has a ratio of 1. |
| `max_name_bytes` | 512 bytes of UTF-8 | The longest name the layout can produce is 172 bytes: a certificate path with a 128-character item ID and the largest version. |
| `max_screen_seconds` | 300 | From the start of the freeze to the last `ObservedFile` row. Hashing 2 GiB from a slow disk takes about 70 seconds. |

Record members are read whole into memory, so their caps are fixed in `core/constants.py` instead of the policy. The package builder refuses to write a larger member, and refuses two member names that are equal ignoring case, so a valid export never fails these checks.

| Constant | Cap | Covers |
| --- | --- | --- |
| `MAX_RECORD_MEMBER_BYTES` | 1 MiB | The manifest, each certificate and each approval |
| `MAX_CUSTODY_LOG_BYTES` | 8 MiB | `records/custody.jsonl`, about 15,000 entries |
| `MAX_INVENTORY_BYTES` | 16 MiB | Each inventory |

The receiver parses one record member at a time and holds at most one inventory at once, to stay within the 256 MiB peak memory target in `evaluation/README.md`. Task SAE-8 measures peak memory on a package at the maximum sizes.

### How each problem ends

An input error (exit 2) ends the run with no decision and no receipt. That happens when the input is missing or unreadable, not a regular file (such as a pipe or a device), larger than `max_archive_bytes`, cut off while being frozen, or not a readable ZIP, or when the screen runs past `max_screen_seconds`. The time limit is checked between chunks, so a read that blocks forever would never reach it. The freeze therefore opens the input with `O_NONBLOCK` on POSIX and checks it with `os.fstat` on the open handle before reading.

Anything found in a fully read central directory, or while streaming a member, fails the `archive_screen` check. The decision is Reject, with the reason recorded and a signed receipt (A4 Appendix B.7).

| Reason | What it covers |
| --- | --- |
| S1, unsafe member | An absolute path, a `..` or empty segment, a drive letter, a backslash, a control character, a name that is not valid UTF-8, a name over `max_name_bytes`, a directory entry, a link, an encrypted member, compression other than stored or deflate, a local header whose name, compression method or sizes differ from the central directory, bytes left after a member's deflate stream ends, member data that overlaps another member, bytes that belong to no member (before the first member, between members, or after the end record), or a non-empty archive comment |
| S2, duplicate or colliding names | The same name twice, names equal after Unicode NFC normalization and case folding (they would collide on Windows and macOS), or a name that is also used as a folder of another member |
| S3, limits | More than `max_entries` members, a central directory larger than `max_entries` members can need, more than `max_expanded_bytes` in total, a member over `max_member_ratio`, a record member over its cap, or a member that expands past its declared size |

## Database

- Use the SQLAlchemy ORM or expressions only. Never format values into SQL strings.
- Review every generated migration before committing it.
- The database container has no published port; only the backend reaches it.

## HTTP API

- The pilot binds to 127.0.0.1. Docker Compose publishes ports on 127.0.0.1 only.
- Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
- CORS allows only the origins in `EVISEAL_ALLOWED_ORIGINS`, without credentials.
- Error replies use the `ErrorResponse` shape and never include stack traces or internal paths. A malformed request names the bad fields but never echoes the submitted values. Unknown errors are logged on the server and become a generic 500.
- Request bodies are capped at `EVISEAL_REQUEST_MAX_BYTES` (1 MiB by default). The upload API is exempt from that cap and enforces its own chunk and total limits. An endpoint that needs a tighter limit sets its own.
- Turn off the interactive docs (`EVISEAL_API_DOCS_ENABLED=false`) on any shared deployment.
- HTTPS for login, pages, API calls and downloads is required before hosted use (A4 section A.6, Semester 2).

## Logging and errors

- Never log passwords, tokens, private keys, database URLs or evidence content.
- Exception messages must be safe to show a user.
- Log denied attempts and failures with IDs, so an auditor can follow them without seeing evidence.

## Dependencies and supply chain

- `requirements/constraints.txt` pins the exact version of every runtime and development dependency, for Windows, Linux and macOS. CI and the Docker images install with it.
- The build backend (hatchling) is pinned in `pyproject.toml`. Its own dependencies are not pinned, and no file hashes are checked yet. Hash-checked installs are a Semester 2 step.
- Docker base images are pinned by digest. GitHub Actions and pre-commit hooks are pinned by commit SHA, with the version in a comment.
- New dependencies need a reason in the pull request and a license check.
- The name `eviseal` is not registered on PyPI. Never run `pip install eviseal` without a path; install from the repository checkout (`pip install .`) or from a wheel built from a tagged commit, or pip may fetch an unrelated package published under that name.

## Containers

- Containers run as an unprivileged user (UID 10001), with `no-new-privileges` set. The backend and frontend drop all Linux capabilities.
- `.dockerignore` keeps `.env`, keys, evidence and test data out of images.
- The frontend image installs only the frontend's dependencies: no database driver, FastAPI or uvicorn. The server code is present in the package but cannot run there.

## Data handling

- The pilot uses only synthetic files and public test images such as NIST CFReDS DFR-15. No real case data, ever.
- Keep untouched reference copies of fixtures apart from working copies.
- Share sanitized results and public keys only. Remove temporary copies and test secrets when the test setup is retired (A4 Appendix D.1).

## Before merging, check

- No secret, key, password or real evidence in the diff.
- Every new permission path denies by default, logs the denial and is tested for both outcomes.
- Every new read of untrusted input has a size limit.
- No new path is built from user input or ZIP contents.
- No raw SQL built from strings.
- Error messages reveal nothing internal.
