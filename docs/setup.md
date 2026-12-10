# Development setup

This page gets a working eviSeal environment on Windows, Fedora or macOS. The team develops on all three, and A4 runs the evaluation on Windows and Fedora.

## Requirements

- Python 3.12 or later
- Git
- Docker Desktop (Windows, macOS) or Docker Engine (Fedora), for the full stack
- The Sleuth Kit and e2fsprogs, only if you work on ext4 indexing outside Docker. The backend image already includes both.

## First-time setup

1. Clone the repository and enter it.

   ```bash
   git clone https://github.com/kwmx/EviSeal.git
   cd EviSeal
   ```

2. Create and activate a virtual environment.

   ```bash
   python -m venv .venv
   source .venv/bin/activate
   ```

   On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1` instead.

3. Install eviSeal with all extras, pinned to the tested versions.

   ```bash
   pip install -c requirements/constraints.txt -e ".[server,frontend,dev]"
   ```

4. Install the Git hooks.

   ```bash
   pre-commit install
   ```

   Commit from a terminal where the virtual environment is active. The import-layer hook runs `lint-imports` from it.

5. Check that everything works.

   ```bash
   pytest
   ruff check .
   mypy
   lint-imports
   ```

## Running the backend and frontend locally

With the virtual environment active, start the backend. It uses SQLite under `./var` by default.

```bash
eviseal-server db upgrade
eviseal-server serve --reload
```

In a second terminal, start the frontend:

```bash
streamlit run src/eviseal/frontend/app.py
```

The backend listens on http://127.0.0.1:8000 (interactive API docs at `/docs`) and the frontend on http://localhost:8501.

## Creating the server's signing keys

The central server signs with two keys: the system key (certificates, approvals, custody entries, manifests) and the checkpoint key (case checkpoints). One passphrase file decrypts both. Create them once per machine; the commands never overwrite an existing file.

1. Create the key folder and a random passphrase file. `var/` is ignored by Git.

   ```bash
   python -c "import pathlib, secrets; p = pathlib.Path('var/keys/server-keys.passphrase'); p.parent.mkdir(parents=True, exist_ok=True); p.write_text(secrets.token_urlsafe(32))"
   ```

2. Generate the system key.

   ```bash
   eviseal-server keys generate --role system --key-id system-2026 --out var/keys/system.key --public-out var/keys/system.pub.json --passphrase-file var/keys/server-keys.passphrase
   ```

3. Generate the checkpoint key.

   ```bash
   eviseal-server keys generate --role checkpoint --key-id checkpoint-2026 --out var/keys/checkpoint.key --public-out var/keys/checkpoint.pub.json --passphrase-file var/keys/server-keys.passphrase
   ```

4. On Linux and macOS, make the passphrase file readable only by you.

   ```bash
   chmod 600 var/keys/server-keys.passphrase
   ```

5. To run the backend outside Docker, point it at the files:

   ```bash
   export EVISEAL_SYSTEM_KEY_FILE=var/keys/system.key EVISEAL_CHECKPOINT_KEY_FILE=var/keys/checkpoint.key EVISEAL_KEY_PASSPHRASE_FILE=var/keys/server-keys.passphrase
   ```

   In PowerShell, set each one with `$env:NAME = "value"` instead, for example `$env:EVISEAL_SYSTEM_KEY_FILE = "var/keys/system.key"`.

Share `system.pub.json` and `checkpoint.pub.json` with the receiving team. Never share the `.key` files or the passphrase file.

The receiving team creates its own key with `eviseal keys generate --key-id <receiver key ID> --out <private file> --public-out <public file>`, which asks for a passphrase. That key never goes on the central server.

Anyone holding the receiving team's public key file can later check a receipt against the ZIP and report it names, offline:

```bash
eviseal check-receipt <receipt file> --zip <ZIP file> --report <report file> --receiver-key <receiver public key file>
```

Add `--case-id <case ID>` or `--transfer-id <transfer ID>` to also require the receipt to name them. The command exits with 0 for a valid receipt, 4 for an invalid one and 2 when an input is missing, unreadable, too large or malformed.

## Running the full stack in Docker

1. Copy `.env.example` to `.env` and set `POSTGRES_PASSWORD` to the output of `python -c "import secrets; print(secrets.token_hex(32))"`.
2. Create the server keys as described above. Compose mounts `var/keys/system.key`, `var/keys/checkpoint.key` and `var/keys/server-keys.passphrase` as secrets, and refuses to start without them. On a Linux host the container user (UID 10001) must be able to read them, so give it the files and keep them private: run `sudo chown 10001:10001 var/keys/system.key var/keys/checkpoint.key var/keys/server-keys.passphrase` and leave the mode at 600. Your own user can no longer read them after that; to run the backend outside Docker on the same machine, create a separate set of keys for it.
3. Build and start the containers.

   ```bash
   docker compose up --build
   ```

4. Apply migrations inside the backend container.

   ```bash
   docker compose exec backend eviseal-server db upgrade
   ```

Ports bind to 127.0.0.1 only. Data persists in the `db-data` and `evidence-data` volumes; `docker compose down -v` deletes them.

## A demo in one step

For a pilot demo or a manual test, one script runs the steps above and sets up a case with its team. [demo.md](demo.md) is the short version for running and showing the demo; this section has the details. Run it from the repository root with any Python 3.12 or later:

```bash
python scripts/demo_setup.py
```

If that Python lacks eviSeal, the script creates `.venv` (with another Python 3.12 or later if it must, such as `py -3` on Windows), installs eviSeal into it with `requirements/constraints.txt`, and runs itself again there. Later runs go straight to `.venv`.

It creates `.env` and the server keys if they are missing, checks Docker, builds and starts the stack, and applies the migrations. Before building, it starts Docker Desktop if it is stopped, and it gets around a credential helper Docker can't find. It puts Docker's tools folder first on PATH for the run, and if that isn't enough, it runs Docker with a copy of its settings that names no helper. If Docker still fails, it reports what went wrong, what it tried and how to fix it, and asks whether to run the demo without Docker (`--local`). Without a terminal to ask in, it stops and names `--local`. Then it creates four demo accounts with random passwords (an administrator, a seizing officer, a team lead and an investigator), the case `case-demo-001` with the last three on its team, and the recipient `receiving-lab`, allowed the full log. The usernames and passwords go to `var/demo/accounts.md`, which Git ignores and only you can read; the script never prints them. Sign in at http://localhost:8501 when it finishes.

Last, the seizing officer registers two test images in the case, so they show in the evidence list:

| Image | Where it comes from | What eviSeal lists |
| --- | --- | --- |
| `synthetic-8mib.ext4` | Built from fixtures/ext4_image.py in the backend image | 12 paths |
| `dfr-15-ext.dd` | The ext4 partition of NIST CFReDS DFR-15. The script downloads `dfr-15-ext.dd.bz2` (2.2 MB) from NIST, checks its size and SHA-256, and keeps the partition only if its SHA-256 matches `fixtures/dfr15.py` | 7 paths |

It also builds `var/demo/images/try-me.ext4` (scripts/try_me_image.py) without registering it, so you can register it yourself as `officer.one` on the **Register evidence** screen. `try-me.expected.txt` beside it lists the 11 paths eviSeal should find: names with spaces and in Arabic, a hard link, a duplicate photo, symbolic links (one dangling), a hidden file and an empty one. One file is deleted after the image is built, and the listing should leave it out.

The evidence list shows whether an image was indexed, and the item page adds its profile, file count and Merkle root. The files themselves are not shown to users in the pilot (`docs/decisions.md`, D12). To see the files eviSeal listed inside each image, which is the signed inventory from intake, run:

```bash
python scripts/show_inventory.py --case-id case-demo-001
```

Add `--item-id <item ID>` for one item. A file that is not a raw ext4 image, such as a ZIP or a disk image with a partition table, shows as Not indexed with nothing listed.

Running it again is safe. It keeps everything that exists, including the passwords it set before and the images the case already holds, and it downloads DFR-15 only once.

- `--case-id` and `--title` name another case.
- `--no-start` uses the stack as it runs now, without rebuilding it.
- `--no-images` skips the images, and with them the download from NIST.
- `--local` runs the demo without Docker. It creates the server keys, applies the migrations and creates the accounts and the case on the database `EVISEAL_DATABASE_URL` names (SQLite under `var` by default). Then it starts `eviseal-server serve` and the web app, registers DFR-15, and keeps both running until Ctrl+C. It sets the three key settings for the run unless you set them already. Its passwords go to `var/demo/accounts-local.md` and the programs' logs to `var/demo/logs`. With `--no-start`, it only sets up.

On a Linux host, the first run stops after it creates the keys and prints the `chown` command from step 2. Run it, then run the script again.

To start over, run `docker compose down -v`, which deletes the demo data and its accounts, then run the script again. The demo accounts are for test data only.

## Choosing a database

The backend runs on SQLite, PostgreSQL 17 or MySQL 8.4, and CI runs every database test on all three. MariaDB is not tested. `EVISEAL_DATABASE_URL` picks the database; no other setting or code changes.

| Database | Use it for | `EVISEAL_DATABASE_URL` |
| --- | --- | --- |
| SQLite | Local development and tests. The default. | `sqlite:///var/eviseal.db` |
| PostgreSQL 17 | Docker Compose and shared deployments | `postgresql+psycopg://<user>:<password>@<host>:5432/<database>` |
| MySQL 8.4 | A host that already runs MySQL | `mysql+pymysql://<user>:<password>@<host>:3306/<database>?charset=utf8mb4` |

Both drivers come with the `server` extra and are in the backend image: psycopg for PostgreSQL and PyMySQL for MySQL. PyMySQL is pure Python, so it installs on Windows without a compiler.

To move the backend to another database:

1. Create an empty database and a user that owns it.
   - PostgreSQL: create it with `ENCODING 'UTF8' LOCALE 'C' TEMPLATE template0`, so lists sorted by ID come out in the same order as on SQLite and MySQL. Equality is case-sensitive on any PostgreSQL; only the sort order depends on the locale. The Compose image already sorts this way.
   - MySQL: create it with `CHARACTER SET utf8mb4`, the MySQL 8 default, and leave its collation at the default. Names, case titles and record JSON can hold characters only utf8mb4 stores, so the backend refuses to connect to a database with another character set. ID columns set their own collation and work either way. The server needs the settings under MySQL server settings below.
2. Generate the password with `python -c "import secrets; print(secrets.token_hex(32))"`, so it needs no escaping in the URL.
3. Set `EVISEAL_DATABASE_URL` to the database's URL.
4. Apply the migrations.

   ```bash
   eviseal-server db upgrade
   ```

5. Create the accounts and cases again with the admin commands below. eviSeal has no tool to copy records from one database to another, so start the new database empty.

The models make the three databases behave the same; the shared column types are in `src/eviseal/server/db/base.py`:

- MySQL compares text without regard to case by default, so `Case-1` and `case-1` would be one ID. ID and hash columns use `utf8mb4_0900_bin` there, which compares byte for byte, counting case and trailing spaces, as SQLite and PostgreSQL do. The older `utf8mb4_bin` ignores trailing spaces, so `ab` and `ab ` would still be one key.
- MySQL's plain `DATETIME` rounds microseconds away. Timestamps are `DATETIME(6)` there.
- MySQL's `TEXT` holds at most 64 KiB. Signed record JSON is `LONGTEXT` there.
- A MySQL server configured without strict mode cuts over-long values short and stores characters it cannot hold as `?`, which silently changes signed records. The backend sets a strict `sql_mode` on every connection itself, whatever the server's setting.
- MySQL starts transactions in `REPEATABLE READ`, where a transaction keeps seeing the data as it was when it first read. The backend asks PostgreSQL and MySQL for `READ COMMITTED`, PostgreSQL's default, because sign-in rereads an account's lock to catch one set by a parallel request.

To try PostgreSQL or MySQL outside Compose, start a throwaway server in Docker. The test database steps in docs/testing.md use the same containers.

### MySQL server settings

- `binlog_format` must be `ROW` (the MySQL 8.4 default) or `MIXED`. With `STATEMENT`, every write fails with error 1665, because the backend uses `READ COMMITTED`.
- `max_allowed_packet` must be larger than the largest document the backend stores. Image inventories reach 16 MiB, so the 8.4 default of 64 MiB is enough; do not lower it.

### Docker Compose and MySQL

Compose runs PostgreSQL only, and there is no optional MySQL profile. A Compose profile can add services but cannot swap the database the backend depends on, so MySQL would need a second Compose file kept in step with this one, and the main file would still insist on `POSTGRES_PASSWORD`. CI covers MySQL instead.

To run the backend image against a MySQL server you already have:

1. Write the URL to a file that Git ignores, for example `var/mysql.env`, with one line: `EVISEAL_DATABASE_URL=mysql+pymysql://<user>:<password>@host.docker.internal:3306/<database>?charset=utf8mb4`. On Linux and macOS, run `chmod 600 var/mysql.env`.
2. Apply the migrations from the image.

   ```bash
   docker run --rm --env-file var/mysql.env eviseal-backend eviseal-server db upgrade
   ```

Pass the URL with `--env-file`, not `-e`, so the password stays out of your shell history and the process list. Anyone who can run `docker inspect` on the container can still read it, as with Compose's own settings. On Docker Desktop (Windows, macOS), `host.docker.internal` reaches a MySQL server that listens on 127.0.0.1, so MySQL never needs to listen on 0.0.0.0. On Linux, add `--network host` and use `127.0.0.1` in the URL instead.

## Creating accounts and a case

Accounts, cases and case roles are set up with admin commands. Run `eviseal-server db upgrade` first. Each `users create` asks for the password twice; `--password-file` reads it from a file instead. Passwords are 12 to 256 characters.

1. Create an administrator account, then the pilot's team.

   ```bash
   eviseal-server users create --username <admin username> --display-name "<full name>" --admin
   ```

   ```bash
   eviseal-server users create --username <username> --display-name "<full name>"
   ```

2. Create the case.

   ```bash
   eviseal-server cases create --case-id <case ID> --title "<case title>"
   ```

3. Give each team member their role on the case: `seizing_officer`, `investigator` or `leader`. A user can hold more than one role.

   ```bash
   eviseal-server cases assign --case-id <case ID> --username <username> --role investigator
   ```

`cases unassign` takes the same options and removes a role at once. In Docker, prefix each command with `docker compose exec backend`.

To give a receiving team a checkpoint by hand, sign one for the current tip of a case's custody log. Deliver the file apart from any ZIP. A team lead on the case can also issue one through the API (`POST /api/v1/cases/<case_id>/checkpoints`). Each export also signs a checkpoint at its export entry and publishes it in `checkpoints/<case_id>/` under `EVISEAL_DATA_DIR`, apart from the ZIP in `handoff/<recipient_id>/`.

```bash
eviseal-server checkpoints issue --case-id <case ID> --out <file to create>
```

Before a case can export, an administrator names its recipients. Add `--full-log` only for a recipient allowed to see the full case log, which every export carries; an export to any other recipient is refused:

```bash
eviseal-server recipients add --case-id <case ID> --recipient-id <recipient ID> --name "<recipient name>" --full-log
```

Expired upload sessions are deleted whenever someone opens a new upload. To delete them and their staged bytes on a schedule as well, run this from cron or a systemd timer:

```bash
eviseal-server uploads cleanup
```

## Environment variables

The backend reads these settings (`src/eviseal/server/config.py`):

| Variable | Default | Meaning |
| --- | --- | --- |
| `EVISEAL_DATABASE_URL` | `sqlite:///var/eviseal.db` | SQLAlchemy database URL for SQLite, PostgreSQL or MySQL (see Choosing a database). Treated as a secret. |
| `EVISEAL_DATA_DIR` | `var` | Root for the evidence store, upload staging, the handoff folder (`handoff/`) and published checkpoints (`checkpoints/`) |
| `EVISEAL_SYSTEM_KEY_FILE` | unset | Private key file of the system signing key |
| `EVISEAL_CHECKPOINT_KEY_FILE` | unset | Private key file of the checkpoint signing key |
| `EVISEAL_KEY_PASSPHRASE_FILE` | unset | File holding the passphrase for both server keys |
| `EVISEAL_LOG_LEVEL` | `INFO` | DEBUG, INFO, WARNING or ERROR |
| `EVISEAL_SERVER_ID` | `eviseal-central` | This server's name as checkpoint issuer and manifest sender |
| `EVISEAL_EXPORT_POLICY_VERSION` | `export-policy-1` | The sender's export policy version, signed into every manifest |
| `EVISEAL_SESSION_TTL_SECONDS` | 28,800 | Session lifetime |
| `EVISEAL_PASSWORD_HASH_COST` | 17 | scrypt cost as a power of two (10 to 18) |
| `EVISEAL_LOGIN_MAX_FAILURES` | 5 | Wrong passwords in a row before an account locks |
| `EVISEAL_LOGIN_LOCKOUT_SECONDS` | 900 | How long a locked account stays locked |
| `EVISEAL_UPLOAD_MAX_BYTES` | 64 GiB | Largest single upload |
| `EVISEAL_UPLOAD_CHUNK_MAX_BYTES` | 64 MiB | Largest upload chunk |
| `EVISEAL_UPLOAD_SESSION_TTL_SECONDS` | 86,400 | Idle time before an upload session expires |
| `EVISEAL_UPLOAD_TOKEN_IDLE_SECONDS` | 600 | Idle time before an upload token for the browser's upload component stops working |
| `EVISEAL_UPLOAD_FREE_SPACE_MARGIN_BYTES` | 1 GiB | Disk space that must stay free once every open upload finishes |
| `EVISEAL_REQUEST_MAX_BYTES` | 1 MiB | Largest request body outside the upload API |
| `EVISEAL_ALLOWED_ORIGINS` | `["http://localhost:8501"]` | Browser origins allowed to call the API (JSON list) |
| `EVISEAL_API_DOCS_ENABLED` | `true` | Serve interactive docs at `/docs` |

The frontend reads `EVISEAL_API_URL` (the backend address its server calls) and `EVISEAL_PUBLIC_API_URL` (the address the browser uses for uploads).

## Database migrations

After changing a model in `src/eviseal/server/db/models/`:

```bash
alembic revision --autogenerate -m "<what changed>"
```

Read the generated file in `migrations/versions/`, fill in its header, and commit it with the model change. Apply it with `eviseal-server db upgrade`.

In `downgrade()`, delete the `drop_index` calls that autogenerate writes before a `drop_table`. Dropping a table removes its indexes anyway, and MySQL refuses to drop an index that a foreign key still uses (error 1553). `test_migrations_downgrade_to_empty_and_upgrade_again` runs every downgrade on each database in CI.

Autogenerate against any of the three databases. It writes `UtcDateTime`, `id_string` and `long_text` columns with their MySQL variants, for example `sa.String(length=128).with_variant(mysql.VARCHAR(collation='utf8mb4_0900_bin', length=128), 'mysql')`, so the same migration builds the right columns everywhere. On MySQL, `alembic check` also compares collations and fractional seconds (`src/eviseal/server/db/migration_hooks.py`), which Alembic skips on its own.

## Platform notes

### Windows

- Line endings are handled by `.gitattributes`; every text file checks out with LF. Leave Git's `core.autocrlf` at its default.
- The Sleuth Kit is easiest to use through the backend Docker image.
- If PowerShell refuses to run the activation script, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.

### Fedora

- Install the tools with `sudo dnf install python3 git sleuthkit e2fsprogs`.
- With SELinux enforcing, add `:Z` to any bind mount you add to a `docker run` command, as A3 did. The Compose file uses named volumes, which need no label.
- Podman works with the same Compose file through `podman compose`.

### macOS

- Install Python and the tools with Homebrew: `brew install python sleuthkit e2fsprogs`.

## Updating dependencies

Change the range in `pyproject.toml`, then regenerate the pinned versions in a fresh virtual environment as the header of `requirements/constraints.txt` explains. Commit both files together and say why in the pull request.
