# Architecture

eviSeal has two programs that share one core. The central server manages cases for every user: it keeps evidence, records custody, handles approvals and builds formal export ZIPs. The companion CLI runs on the receiving team's computer and decides whether to accept an exported ZIP. Both use the same record formats and algorithms from `eviseal.core`, and each has its own keys and its own state.

This page maps the A4 design onto the code. The A4 views it cites are in the A4 technical design document.

## Components

```mermaid
flowchart LR
  subgraph server["Central server (Docker Compose)"]
    fe["Streamlit frontend<br/>eviseal.frontend"] -->|"HTTP via eviseal.client"| api["HTTP API<br/>eviseal.server.api"]
    admin["Admin commands<br/>eviseal.server.cli"] --> svc
    api --> svc["Services<br/>eviseal.server.services"]
    svc --> db[("Case database<br/>eviseal.server.db")]
    svc --> store[("Evidence store<br/>eviseal.server.storage")]
    svc --> core1["Shared core<br/>eviseal.core"]
  end
  svc -. "signed ZIP<br/>(handoff folder)" .-> cli
  svc -. "signed checkpoint<br/>(separate channel)" .-> cli
  subgraph receiver["Receiving computer"]
    cli["Companion CLI<br/>eviseal.cli"] --> core2["Shared core<br/>eviseal.core"]
    cli --> rstore[("Receiver store")]
  end
```

| Package | A4 component | Owner |
| --- | --- | --- |
| `eviseal.core` | Sender core, the five interfaces of view 07, receipts | Faisal (ext4 module: Adel; check functions: Saeed) |
| `eviseal.server.services` | Central backend, +2 item approval, export authorization, package and release, case checkpoint | Faisal |
| `eviseal.server.services.intake`, `.indexing`, `eviseal.server.storage` | Intake, +1 ext4 index, evidence store | Adel |
| `eviseal.server.api`, `eviseal.server.cli` | HTTP layer and admin commands over the services | Faisal |
| `eviseal.contracts`, `eviseal.client` | Request and response shapes, and the HTTP client | Faisal |
| `eviseal.frontend` | Basic Streamlit frontend (A1 objective O4) | Adel |
| `eviseal.cli` | Archive screen, core verifier, +3 receiver decision, report, receiver store | Saeed |

Faisal reviews every pull request whatever the area; `.github/CODEOWNERS` requests his review.

## Layers and import rules

Each layer may import only the layers below it. CI runs import-linter with the contracts in `pyproject.toml` and fails the build if a rule breaks.

| Layer | May import | Must never import |
| --- | --- | --- |
| `eviseal.core` | Standard library, `cryptography`, `rfc8785`, `pydantic` | Any other eviSeal package, web or database libraries |
| `eviseal.cli` | `eviseal.core` | Server, client, frontend, contracts, web or database libraries |
| `eviseal.contracts` | `pydantic` | Server, CLI, client, frontend |
| `eviseal.client` | `eviseal.contracts`, `eviseal.core`, `httpx` | Server, CLI, frontend |
| `eviseal.frontend` | `eviseal.client`, `eviseal.contracts`, `eviseal.core`, `streamlit` | Server, CLI, `sqlalchemy` |
| `eviseal.server` | `eviseal.core`, `eviseal.contracts`, web and database libraries | CLI, client, frontend |

Two of these rules protect security. The frontend cannot open the database or call a service directly, so every user action passes through the backend's checks. The CLI cannot depend on the server, so a receiving team can verify a ZIP offline with only the base package installed (`pip install .` from the repository, with no extras).

## Inside the server

The backend has one place where permission decisions happen: `eviseal.server.services`.

| Part | Path | What it does |
| --- | --- | --- |
| HTTP API | `server/api` | FastAPI routes authenticate the caller, parse the request into a model from `eviseal.contracts.api`, call one service function and return a contract model. A route holds no business rule. |
| Admin commands | `server/cli.py` | The `eviseal-server` program sets up the pilot's users, cases and keys, runs migrations and starts the API. It calls the same services as the API. |
| Services | `server/services` | Every role check, grant check and custody rule. The header of `server/services/__init__.py` lists the rules every service follows. |
| Case database | `server/db` | SQLAlchemy ORM models, one module per area, with Alembic migrations. SQLite for tests and local work, PostgreSQL in Docker, MySQL supported; CI tests all three (D11). |
| Evidence store | `server/storage` | Read-only originals, separate working copies, export ZIPs, and a staging area for unfinished uploads. |

Services take a `RequestContext` (`server/services/context.py`) that carries the acting user and a clock. They never read the time from the system directly, which keeps age checks testable.

### HTTP endpoints

Every endpoint except `/health` and sign-in needs `Authorization: Bearer <token>`. The client in `eviseal.client` has one method per endpoint.

| Method and path | What it does | Task |
| --- | --- | --- |
| `GET /health` | Report that the backend is up | FAI-0 |
| `POST /api/v1/sessions` | Sign in with a username and password and get a session token | FAI-3 |
| `DELETE /api/v1/sessions/current` | Sign out, ending the caller's session | FAI-3 |
| `GET /api/v1/me` | The caller's account details | FAI-3 |
| `GET /api/v1/cases` | The cases the caller is assigned to, with the caller's roles | FAI-3 |
| `GET /api/v1/cases/<case_id>/custody` | The case's signed custody log with entry hashes, the latest checkpoint and `chain_check`, the receiver's `check_chain` run over the whole log (the frontend's chain status); `?item_id=` keeps one item's entries. Any role on the case | FAI-2, FAI-10 |
| `POST /api/v1/cases/<case_id>/checkpoints` | Sign a checkpoint for the case's current log tip. Team lead (`leader`) on the case only | FAI-2 |
| `POST /api/v1/cases/<case_id>/items` | Register the caller's finished upload (`upload_id`, optional `acquisition_details` up to 4 KiB) as version 1 of a new item. Intake hashes every byte, refuses a declared SHA-256 that differs, stores the original read-only and returns the signed intake certificate. Seizing officer on the case only | ADL-2 |
| `GET /api/v1/cases/<case_id>/items` | The case's stored item versions, oldest intake first. Seizing officer, investigator or team lead on the case; listing gives no access to content | ADL-2 |
| `GET /api/v1/cases/<case_id>/items/<item_id>/versions/<version>` | One item version and its signed intake certificate. The same people who may list. The server checks the certificate's signature and that it names this item version before sending it. It holds what intake measured, never content, and the inventory's file list is not returned | ADL-5 |
| `POST /api/v1/cases/<case_id>/requests` | Ask for one action (`access`, `download` or `export`) on one item version, with a reason. Investigator or team lead on the case | FAI-5 |
| `GET /api/v1/cases/<case_id>/requests` | One request list: `?view=mine` (default) for your own requests, `waiting` or `decided` for a team lead. `waiting` includes the team lead's own pending requests, which the screen shows without buttons | FAI-5 |
| `POST /api/v1/cases/<case_id>/requests/<request_id>/decision` | Approve, with an optional note, or refuse, with a reason. A team lead on the case who did not make the request; an approval returns the signed grant | FAI-5 |
| `POST /api/v1/cases/<case_id>/approvals/<approval_id>/revocation` | Withdraw an approved grant, with a reason. Any team lead on the case; logged as a `refuse` entry naming the approval | FAI-6 |
| `POST /api/v1/cases/<case_id>/items/<item_id>/versions/<version>/download` | Release a working copy under the caller's download grant (`approval_id` in the body) and send its bytes, with `X-Eviseal-Release-Id` and `X-Eviseal-Content-SHA256` | FAI-6 |
| `GET /api/v1/cases/<case_id>/recipients` | The receiving teams the case's exports may go to, and whether each may receive the full log. Any role on the case | FAI-8 |
| `POST /api/v1/cases/<case_id>/exports` | Export item versions to a named recipient as one signed ZIP, each under the caller's export grant. Investigator or team lead on the case; the reply names the transfer, the ZIP's SHA-256, the handoff location and the signed checkpoint | FAI-8 |
| `OPTIONS /api/v1/uploads` | The tus version, extensions and size limit (no session needed) | FAI-4 |
| `POST /api/v1/cases/<case_id>/upload-tokens` | Issue an upload token for the browser's upload component: upload routes only, one case, expires when idle and with the session. Seizing officer on the case, signed in with the session | FAI-4 |
| `POST /api/v1/uploads` | Open a resumable upload for a case (tus creation) | FAI-4 |
| `HEAD /api/v1/uploads/<id>` | How many bytes of an upload have arrived | FAI-4 |
| `PATCH /api/v1/uploads/<id>` | Send the next chunk of an upload | FAI-4 |
| `DELETE /api/v1/uploads/<id>` | Cancel an upload and delete its bytes (tus termination) | FAI-4 |

Add a row here when you add an endpoint.

## Two ways evidence leaves the server

A4 keeps working copies and formal exports apart.

### Working copy

An investigator asks for a download of one item version (A4 view 13). The request stays Pending until the assigned leader approves or refuses it. At download time the backend rechecks the user, grant, item, version and action (`approvals.verify_grant`), copies the original through the evidence store, checks the copy against the item's signed intake certificate and logs the release. A team lead can revoke a grant; release then refuses it. There is no ZIP and no Accept, Hold or Reject decision.

### Formal export

The export actor picks items and names a recipient (A4 views 04 and 08). The pilot has no export role: the export actors are the case's investigators and team leads, and every exported item needs an export grant that names the exporter as its requester. An administrator names each case's recipients (`eviseal-server recipients add`) and says whether each may receive the full case log. In one unit of work, with the case row locked, the backend (`server/services/export.py`) then:

1. Checks the export actor and an export grant for every item (`approvals.verify_grant` with the export action). A download or access grant does not authorize an export (scenario A3), and a revoked grant is refused.
2. Confirms the recipient is named for the case and may receive the full case log.
3. Appends the export event and freezes the case log through that entry.
4. Builds the package rows, signs the manifest with the member list, count, root and log tip, writes the ZIP into the evidence store's exports folder and hashes the finished file.
5. Rechecks every grant and stages a copy of the ZIP for the handoff folder.
6. Signs a checkpoint at the export entry and stages it for `checkpoints/<case_id>/`, a separate folder.
7. After the unit of work commits, publishes the checkpoint, then the ZIP into `handoff/<recipient_id>/` under the data folder, each by an atomic rename from a `.staging` folder no recipient reads. A recipient never sees a partial ZIP, or one whose export rolled back. The pilot simulates the handoff folder's access restriction with owner-only permissions.

If any right is unconfirmed, the backend logs the refusal and releases no ZIP bytes: every file the export wrote, staged copies included, is deleted and the export entry rolls back.

## Inside the companion CLI

`eviseal verify <zip> --policy <file> --signing-key <file> --store <dir> [--checkpoint <file>]` runs the receiver flow from A4 views 05, 06 and 09. The signing key is the receiving team's private key for receipts, and the store keeps the receiver's state, archives and audit log.

1. Freeze the exact ZIP within the input limit and record its SHA-256 and length. A missing, unreadable or oversized input ends with an input error and no decision.
2. Read the trusted inputs: the local policy, pinned public keys, the separate checkpoint and saved history.
3. Screen paths and limits. Unsafe structure stops the reading of that member and is recorded as a failed check, so the decision is Reject (S1 to S3).
4. Verify signatures, the member list and count, the package root, the member hashes and the custody chain.
5. Check the sender, case, transfer, recipient, items and versions, then grants, roles, history and image claims.
6. Decide. Reject if any required check failed, otherwise Hold if any is unresolved, otherwise Accept.
7. Hash the report, sign the receipt with the receiving team's key, and commit the archive reference, report, receipt and audit entry together.
8. Publish the report and receipt only after the commit succeeds. Exit 0 for Accept, 3 for Hold, 4 for Reject.

The ZIP cannot change the receiver's rules. Keys, expected IDs, the roster and the required checks come from the local policy file only, and a key found inside a ZIP is never trusted.

### Receiver store

`eviseal.cli.store` keeps the receiver's state in the `--store` folder, in a SQLite database (standard library `sqlite3`) with the frozen ZIPs beside it. It holds, per case, the highest trusted checkpoint, the last accepted checkpoint and the entry hash of every trusted checkpoint, which the history check uses to prove a conflict (F5) or a step backwards (F4). It also keeps every committed run, its report and receipt, and an append-only audit entry for each.

A commit writes all of these in one transaction and rechecks the state the run read. If anything changed in between, or the commit fails, the store is left as it was and the run ends with exit 1.

Any committed run whose sender and transfer ID are authenticated reserves that pair, whatever the decision. The same pair later with the same archive hash gives the saved result (X1). With another hash it is a conflict (X2): a signed Reject with a Failed `transfer_context` row, committed without reserving the pair again, so the pair keeps its first result. A transfer that was rejected or held must therefore be sent again under a new transfer ID. Unauthenticated IDs never reserve a transfer.

## Trust boundaries

| Input | Trusted? | Why |
| --- | --- | --- |
| Uploaded evidence bytes | No | Hashed and preserved as received; never executed or parsed outside an isolated read-only copy |
| Acquisition details from the officer | No | Recorded as supplied claims, kept apart from eviSeal's own observations |
| An exported ZIP at the receiver | No | Screened with bounded reads, then checked against local policy |
| A checkpoint file at the receiver | Only after verification | Must match the expected case, a pinned key, the issuer and the age limit |
| Keys or addresses inside a ZIP | Never | A package cannot vouch for itself (A4 section A.4) |
| Receiver policy and pinned keys | Yes | Set up locally by the receiving team |
| Session tokens | After validation | Checked on every request; only their hashes are stored |

The pilot assumes that the endpoints, the private keys and the local trust settings are protected (A4 section 7). Assurance starts at intake.

## Keys

| Key | Held by | Signs |
| --- | --- | --- |
| System signing key | Central server | Intake certificates, inventories, approvals, custody entries, manifests |
| Checkpoint key | Central server | Case checkpoints. A separate key, so a receiver can trust it for checkpoints only |
| Receiver signing key | Receiving team | Receipts |

Public keys are shared with whoever must verify. Private keys stay outside the repository. docs/security.md has the handling rules.

## Deployment

`docker-compose.yml` runs three containers: PostgreSQL, the backend and the frontend. Ports bind to 127.0.0.1 only and the database has no published port. The containers run as an unprivileged user with Linux capabilities dropped. Large uploads go from the browser straight to the backend (docs/uploads.md).

The companion CLI is not part of the stack. It installs on the receiving computer with `pip install` and needs no server.

HTTPS, hosted access and public key discovery through `/jwks.json` are Semester 2 work (A4 section A.6).

## Extension points for Semester 2

A4 view 12 proposes three optional interfaces: `ImageProcessor` for more filesystem readers, `StorageProvider` for a second evidence store, and `ToolConnector` for passing approved copies to forensic tools. The pilot does not build them. Keep the evidence store and the ext4 indexer behind small interfaces so these can be added without touching the services that make permission decisions. Services use the store through the `EvidenceStore` protocol in `server/storage/evidence_store.py`, so a `StorageProvider` can implement it. Optional modules can never skip a required check.
