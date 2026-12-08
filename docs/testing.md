# Testing

A4 judges the pilot on whether every mandatory scenario gives its expected outcome, so tests are part of each feature from the first pull request. This page says where tests go, how scenarios are tracked and how fixtures are made.

## Layout

| Path | What goes there | Runs in CI |
| --- | --- | --- |
| `tests/unit/<package>/` | Fast tests of one module or function, mirroring `src/eviseal/` | Yes |
| `tests/integration/` | Tests that cross layers: API with database, intake with storage, server export read by the CLI | Yes |
| `tests/scenarios/` | One test per A4 Appendix B scenario, built from fixtures | Yes, except tests marked slow |
| `tests/support/` | Helpers several test folders share, imported as `from support.<module> import ...` | Used by the tests above |
| `tests/test_conventions.py` | Repository rules: file headers, scenario catalogue counts, and that migrations match the models | Yes |
| `evaluation/` | Paired runs against ProofTrail, repetitions, timings and raw results | No, run by hand (owner: Saeed) |

Run everything with `pytest`. Run one area with `pytest tests/unit/core`. CI runs `pytest -m "not slow"`. The suite uses `--import-mode=importlib`, so test folders need no `__init__.py` and test file names may repeat across folders.

## Markers

| Marker | Use |
| --- | --- |
| `@pytest.mark.scenario("T1")` | The test checks an A4 scenario. Use the exact ID from the catalogue. |
| `@pytest.mark.slow` | The test takes more than a few seconds, for example the 318 MiB CFReDS image. Skip with `-m "not slow"`. |
| `@pytest.mark.needs_sleuthkit` | The test needs `fls` and `icat`. It is skipped automatically when they are not on PATH, as in CI. |
| `database` | The test uses the test database. Added automatically to every test that uses the `database_url` fixture, directly or through `database`, `server_settings` or `server_env`. Do not add it by hand. |

`--strict-markers` is on, so a misspelled marker fails the run.

## Database engines

Backend tests get their database from the `database_url` fixture in `tests/conftest.py`. By default it is a new SQLite file in the test's temporary folder, so `pytest` needs no setup.

Set `EVISEAL_TEST_DATABASE_URL` to run the same tests on PostgreSQL or MySQL. Every test starts by dropping all tables in that database, so its name must contain `test`; pytest refuses to start otherwise. CI's `postgresql` and `mysql` jobs run `alembic upgrade head` and then `pytest -m "database and not slow"` this way, which also covers the migration tests. They also set `EVISEAL_TEST_DATABASE_DIALECT` to `postgresql` or `mysql`, and pytest stops if the URL names another database or is missing. A few tests check MySQL-only behavior, such as strict mode and the utf8mb4 guard, and are skipped elsewhere.

To run them locally:

1. Start a throwaway server. Use a password that exists only for this container.

   ```bash
   docker run -d --rm --name eviseal-test-postgres -e POSTGRES_DB=eviseal_test -e POSTGRES_USER=eviseal -e POSTGRES_PASSWORD=<test password> -p 127.0.0.1:5432:5432 postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73
   ```

   ```bash
   docker run -d --rm --name eviseal-test-mysql -e MYSQL_DATABASE=eviseal_test -e MYSQL_USER=eviseal -e MYSQL_PASSWORD=<test password> -e MYSQL_RANDOM_ROOT_PASSWORD=yes -p 127.0.0.1:3306:3306 mysql:8.4@sha256:dda33f32f0a2dce4cdbf3ffc3ea4db2a99d8f3fa4f22ad41986995f5b9fa46e5
   ```

   These are the images and digests CI uses. MySQL takes about 30 seconds to accept connections the first time.

2. Point the tests at it and run the database tests.

   ```bash
   EVISEAL_TEST_DATABASE_URL="postgresql+psycopg://eviseal:<test password>@127.0.0.1:5432/eviseal_test" pytest -m database
   ```

   ```bash
   EVISEAL_TEST_DATABASE_URL="mysql+pymysql://eviseal:<test password>@127.0.0.1:3306/eviseal_test?charset=utf8mb4" pytest -m database
   ```

   In PowerShell, set the variable first with `$env:EVISEAL_TEST_DATABASE_URL = "<URL>"`, then run `pytest -m database`.

3. Stop the container with `docker stop eviseal-test-postgres` or `docker stop eviseal-test-mysql`. `--rm` deletes it.

A new test that uses the `database` fixture joins these runs on its own. A test that only makes sense on SQLite, such as one that reads a SQLite pragma, builds its own `sqlite:///` URL instead of using the fixture.

## Scenario catalogue

`evaluation/expected/scenarios.csv` lists the 51 pilot scenarios from A4 Appendix B with their stage, group, expected outcome, requirements (RQ1 to RQ14) and condition. It is the single source of expected outcomes for both the scenario tests and the evaluation runs. `tests/test_conventions.py` checks that it still holds 51 unique IDs and the counts from A4 section 5.1: 44 receiver decisions (5 Accept, 11 Hold, 28 Reject), 1 sender case, 4 receipt cases and 2 retry cases.

The expected outcomes were fixed before testing, following NIST CFTT practice (A4 section 5.1). Change a row only by team agreement, recorded in the pull request. Never change a row to match what the code does.

| Group | Scenarios | Test owner |
| --- | --- | --- |
| Valid transfers | N1, N2, V1 | Saeed |
| Integrity | T1 to T7, C1 to C3 | Saeed |
| ZIP screening | S1 to S3 | Saeed |
| Freshness | P1, P2a, P2b, P3, F0 to F5 | Saeed |
| Transfer context | P4 to P8 | Saeed |
| Approvals | A1, A2, A4 to A7, A3r | Saeed, with fixtures from Faisal |
| Sender export | A3 | Faisal, in `tests/unit/server/test_export.py` because it needs the export service |
| Image claims | N3, I1a, I1b, I2 to I4 | Adel |
| Receipts | R0 to R3 | Faisal |
| Retries | X1, X2 | Saeed |

A scenario that cannot run yet is marked Not run in the results, never left out (A4 section 5.4).

## Building scenario inputs

Most scenarios start from the valid transfer N1 and change one condition (A4 Appendix B.2). Scenario tests apply one mutation each, so a mutation never hides a second difference.

`tests/support/transfers.py` builds N1 with the real package builder (`server/services/packaging.py`):

```python
from support.transfers import build_n1

transfer = build_n1(tmp_path)
transfer.zip_path  # the export ZIP: one 1 KiB exhibit, its certificate, an export grant, a four-entry log
transfer.trusted_keys  # the receiver's key ring: the system key and the checkpoint key
transfer.checkpoint  # a signed checkpoint at the export event
transfer.request  # the PackageRequest, for tests that change one input and rebuild
```

- The keys come from fixed test seeds (`seeded_key`), so every run builds the same ZIP bytes on every machine. Never use them outside tests.
- Approval scenarios A1 to A7 and A3r pass `approval_changes`, which edits the export grant before it is signed, for example `build_n1(tmp_path, approval_changes={"approver": "investigator.one"})`.
- To change the ZIP itself (T1, T2, C3, S1 to S3), copy `transfer.zip_path` and edit the copy with `zipfile`; read members back with `codec.parse_record` and `package.parse_custody_log`.

Receipt scenarios R0 to R3 start from `tests/support/receipts.py` instead: `write_receipt_case(folder)` writes a valid receipt, its report, a ZIP and the receiver's public key file, and `case.cli_args()` gives the `eviseal check-receipt` command line for them.

Scenario tests read their expected outcome with `support.scenarios.expected_outcome("<id>")` rather than writing it into the test.

## Controls

A4 section 5.3 pairs each addition with a control run that switches off one part of an addition. Controls run only in isolated test runs and can never authorize a real release. Implement them as test parameters or flags inside test code, never as a setting a deployed server reads.

## Held-out cases H1 to H8

The exact H1 to H8 inputs and answers stay out of the repository until after the 10 December build freeze. Saeed seals them, and the team publishes the SHA-256 of the sealed set on 6 December. On 11 December the team checks the digest and runs one blinded batch. Nobody tunes code on these cases.

## Fixtures

fixtures/README.md explains how each input is produced. The rules:

- Generate synthetic inputs with a script in `fixtures/`, so anyone can rebuild them. Outputs go to `fixtures/generated/`, which Git ignores.
- Never commit disk images or other large binaries. The pre-commit hook blocks files over 1 MiB.
- Download the NIST CFReDS DFR-15 image from NIST and check the extracted partition against its recorded SHA-256 before using it.
- Check reference listings against a second parser (debugfs) and resolve any disagreement before using the rows as answers (A4 section 5.1).

## What each pull request needs

- Unit tests for every new function, covering both the passing case and each way it can fail.
- A scenario test for every scenario the change makes runnable, marked with its ID.
- Tests that check a denied action is refused and logged, for every permission path.
- No test that depends on the current time. Use `FixedClock`.
- No network access in tests. Use `httpx.MockTransport` for the client and FastAPI's `TestClient` for the API.
