# Decision log

Short records of choices that shape the repository, with the reason for each. Add an entry when the team makes a choice that a new member would otherwise question. Change an entry only by adding a new one that replaces it.

## D1. One Python repository with optional extras

Date: 5 December 2026. Decided by: Faisal.

The server, the CLI and the shared core live in one Python package with a `src/` layout. The base install contains only the core and the companion CLI. Extras add the server, the HTTP client and the frontend.

Why: one package means one copy of the record formats and algorithms (A4 view 07), and the extras let a receiving team install the verifier without the web stack. A4 names Python libraries for canonical JSON, Ed25519 and Streamlit, and A3's harness was already in Python.

## D2. All permission checks in one service layer

Date: 5 December 2026. Decided by: Faisal.

Every role check, grant check and custody rule lives in `eviseal.server.services`. A thin FastAPI layer and the `eviseal-server` admin commands both call those services. The Streamlit frontend runs in its own container and reaches the backend only over HTTP through `eviseal.client`.

Why: there is exactly one place where access is decided, so the frontend and the admin tools cannot bypass it. It is also the fastest route to the 10 December build freeze, and the same API can be put behind HTTPS in Semester 2 (A4 section A.6).

## D3. Layer rules enforced in CI

Date: 5 December 2026. Decided by: Faisal.

import-linter contracts in `pyproject.toml` stop the core and the CLI from importing the server or web libraries, and stop the frontend from importing the server or the database.

Why: the offline verifier must not depend on the server, and the frontend must not reach the database. A review can miss a stray import; a failing build cannot.

## D4. SQLAlchemy ORM with Alembic; SQLite for tests, PostgreSQL in Docker

Date: 5 December 2026. Decided by: Faisal.

Why: the team asked for a database-agnostic backend. The ORM keeps queries portable and parameterized, Alembic keeps schema changes reviewed, SQLite keeps tests fast and setup-free, and PostgreSQL gives the containers a real multi-user database.

## D5. Resumable uploads with a tus 1.0 subset

Date: 5 December 2026. Decided by: Faisal.

Large evidence goes from the browser straight to the backend in chunks, using the tus core protocol with the creation and termination extensions (docs/uploads.md).

Why: evidence images reach several GiB, and the team asked for uploads that resume after a break. Streamlit's own uploader holds files in memory and stops at 200 MB. tus has maintained browser and Python clients, so the frontend does not need its own upload code.

## D6. Shared core split between build and check sides

Date: 5 December 2026. Decided by: Faisal.

Faisal writes the primitives (canonical JSON, signing, entry hash, Merkle root) and the build side of each interface. Saeed writes the check side (`check_chain`, `check_members`) in the same modules by calling those primitives. Adel owns the ext4 inventory module. Faisal writes `ApprovalScope` in full because grants are his task, and the receiver calls the same functions.

Why: this follows the split in A4 section 8 while keeping each algorithm in one place.

## D7. Hex encoding and whole-second UTC timestamps

Date: 5 December 2026. Decided by: Faisal. Status: settled in FAI-1.

Digests and signatures are lowercase hex. Timestamps are UTC strings with whole seconds and a trailing `Z`. Optional fields are always present, as `null` when empty.

Why: one text form per value means the same record always has the same canonical bytes on both ends. Hex is easy to read in reports and matches the SHA-256 values already recorded in A3.

## D8. Pinned base images, actions, hooks and dependencies

Date: 5 December 2026. Decided by: Faisal.

Docker base images are pinned by digest, GitHub Actions and pre-commit hooks by commit SHA, and Python packages by exact version in `requirements/constraints.txt`.

Why: A3 saw `rust:1.100-bookworm` resolve to a different compiler between two builds. A4 requires pinned builds for the paired comparison, and pinning also limits supply-chain changes we did not review.

## D9. Our own core; ProofTrail stays separate

Date: 5 December 2026. Decided by: the team, in A4 section 4.

eviSeal implements its own hashing, signing and logging and does not wrap ProofTrail. The ProofTrail baseline and its harness stay in the A3 repository (`kwmx/eviSeal-A3`, tag `a3-submission`).

Why: wrapping ProofTrail would couple the two implementations. Separate code lets the evaluation compare them under identical conditions.

## D10. A separate checkpoint key, and roles assigned by the verifier

Date: 5 December 2026. Decided by: Faisal, in FAI-1.

The central server holds two keys: the system key for records inside the ZIP and a checkpoint key for case checkpoints. Public key files carry no roles; the verifier's policy says which roles each trusted key holds.

Why: the checkpoint is the receiver's independent reference for freshness (A4 view 06). A separate key lets the receiver trust it for that purpose alone, and keeps the two signing duties apart if one key is exposed. Leaving roles out of key files means a key cannot claim more authority than the receiving team gave it.

## D11. SQLite, PostgreSQL and MySQL, each tested in CI

Date: 6 December 2026. Decided by: Faisal, in FAI-0.

The backend supports SQLite, PostgreSQL 17 and MySQL 8.4 through `EVISEAL_DATABASE_URL`. CI applies the migrations and runs every database test on each. Compose stays on PostgreSQL, with no MySQL profile. Shared column types in `server/db/base.py` hide MySQL's differences: the `utf8mb4_0900_bin` collation for IDs, `DATETIME(6)` for timestamps and `LONGTEXT` for large JSON. Server connections use `READ COMMITTED`, and MySQL connections set a strict `sql_mode` and refuse a database that is not utf8mb4.

Why: SQLite-only CI passed a `VARCHAR(255)` column that PostgreSQL would reject for longer IDs (found reviewing #16), and the team may host on MySQL. On MySQL the code also misbehaved without raising any error: IDs matched regardless of case, timestamps lost their microseconds, the sign-in lock check read stale data, and accounts locked one wrong password early. SQLite cannot show differences like these, so each database gets its own CI job.

## D12. Users see an image's file count and root, not its file list

Date: 8 December 2026. Decided by: Faisal, with Adel (#81).

In the pilot, the evidence list shows each image's coverage, and its item page shows the profile, the number of files listed and the Merkle root, all from the signed intake certificate. The file list itself is the signed inventory, with every path, size and hash. Neither the web app nor the API shows it. An operator with Docker access can print it with `scripts/show_inventory.py`. Showing the list to users is Semester 2 work. It would go only to someone with an approved access grant on that item version, checked with `approvals.verify_grant`, and each view would be logged in the custody log.

Why: file names inside an image are evidence content. Everyone on a case's team can list its items, and seeing an item in a list never grants access to its content (`docs/security.md`). The certificate's count and root describe what intake measured without revealing a single name. An operator who can run commands in the backend container already controls the server, as with the admin commands, so the script grants no new access.
