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
   git clone git@github.com:kwmx/eviSeal.git
   cd eviSeal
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

To give a receiving team a checkpoint by hand, sign one for the current tip of a case's custody log. Deliver the file apart from any ZIP. A team lead on the case can also issue one through the API (`POST /api/v1/cases/<case_id>/checkpoints`), and from FAI-8 the export flow publishes checkpoints itself.

```bash
eviseal-server checkpoints issue --case-id <case ID> --out <file to create>
```

Expired upload sessions are deleted whenever someone opens a new upload. To delete them and their staged bytes on a schedule as well, run this from cron or a systemd timer:

```bash
eviseal-server uploads cleanup
```

## Environment variables

The backend reads these settings (`src/eviseal/server/config.py`):

| Variable | Default | Meaning |
| --- | --- | --- |
| `EVISEAL_DATABASE_URL` | `sqlite:///var/eviseal.db` | SQLAlchemy database URL. Treated as a secret. |
| `EVISEAL_DATA_DIR` | `var` | Root for the evidence store and upload staging |
| `EVISEAL_SYSTEM_KEY_FILE` | unset | Private key file of the system signing key |
| `EVISEAL_CHECKPOINT_KEY_FILE` | unset | Private key file of the checkpoint signing key |
| `EVISEAL_KEY_PASSPHRASE_FILE` | unset | File holding the passphrase for both server keys |
| `EVISEAL_LOG_LEVEL` | `INFO` | DEBUG, INFO, WARNING or ERROR |
| `EVISEAL_SERVER_ID` | `eviseal-central` | This server's name as checkpoint issuer and manifest sender |
| `EVISEAL_SESSION_TTL_SECONDS` | 28,800 | Session lifetime |
| `EVISEAL_PASSWORD_HASH_COST` | 17 | scrypt cost as a power of two (10 to 18) |
| `EVISEAL_LOGIN_MAX_FAILURES` | 5 | Wrong passwords in a row before an account locks |
| `EVISEAL_LOGIN_LOCKOUT_SECONDS` | 900 | How long a locked account stays locked |
| `EVISEAL_UPLOAD_MAX_BYTES` | 64 GiB | Largest single upload |
| `EVISEAL_UPLOAD_CHUNK_MAX_BYTES` | 64 MiB | Largest upload chunk |
| `EVISEAL_UPLOAD_SESSION_TTL_SECONDS` | 86,400 | Idle time before an upload session expires |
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
