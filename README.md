# eviSeal

eviSeal records digital evidence from intake to handoff and lets a receiving team check an evidence transfer on its own computer. It is the CS299 MEng Cybersecurity Capstone project of Faisal Alhisan, Adel Alrashdi and Saeed Alzahrani.

The central server keeps each original unchanged, signs an intake certificate for it and logs every action in a signed, hash-linked custody chain. Items leave the server only with the assigned leader's approval. For a formal handoff the server builds a signed ZIP and publishes a signed case checkpoint through a separate channel. The companion CLI checks that ZIP against the receiving team's own keys, rules and history, decides Accept, Hold or Reject, and signs a receipt.

This repository holds the Semester 1 pilot described in the A4 technical design. The pilot covers one case, one team, ordinary files and one raw ext4 profile, and it uses synthetic or public test data only.

## Repository map

| Path | What it holds |
| --- | --- |
| `src/eviseal/core/` | Record formats and algorithms shared by the server and the CLI |
| `src/eviseal/server/` | Central backend: services, database, HTTP API and admin commands |
| `src/eviseal/contracts/` | Request and response shapes shared by the API and its client |
| `src/eviseal/client/` | HTTP client the frontend uses to call the backend |
| `src/eviseal/frontend/` | Streamlit web frontend |
| `src/eviseal/cli/` | Companion CLI that verifies exported ZIPs and signs receipts |
| `migrations/` | Alembic database migrations |
| `tests/` | Unit, integration and scenario tests |
| `evaluation/` | Expected scenario outcomes, baseline runs and raw results |
| `fixtures/` | How test inputs are generated and checked |
| `scripts/` | Helper scripts, such as the one-step demo setup (docs/setup.md) |
| `schemas/` | JSON Schema exports of the record formats |
| `docker/`, `docker-compose.yml` | Container images and the local stack |
| `docs/` | Design, conventions, security baseline and the pilot plan |

## Quick start

You need Python 3.12 or later and Git. Docker is needed only for the full stack.

```bash
python -m venv .venv
source .venv/bin/activate   # PowerShell: .venv\Scripts\Activate.ps1
pip install -c requirements/constraints.txt -e ".[server,frontend,dev]"
pre-commit install
pytest
```

Run the backend and the frontend in two terminals:

```bash
eviseal-server serve
streamlit run src/eviseal/frontend/app.py
```

Or run the whole stack in containers after copying `.env.example` to `.env` and setting a password:

```bash
docker compose up --build
```

For a demo, one script sets up `.env`, the server keys, the stack, four demo accounts, a case with its team and two test images, and writes the passwords to `var/demo/accounts.md`:

```bash
python scripts/demo_setup.py
```

Then `python scripts/show_inventory.py` lists the files eviSeal found inside each image. [docs/demo.md](docs/demo.md) walks through the demo step by step.

docs/setup.md covers Windows, Fedora and macOS in more detail.

## Documentation

Start with [docs/README.md](docs/README.md). New team members should read the architecture, conventions and plan before opening a first pull request. [CONTRIBUTING.md](CONTRIBUTING.md) describes the branch, commit and review workflow, and [SECURITY.md](SECURITY.md) explains how to handle keys and report a security problem.

## Status

This is the repository base. The infrastructure runs, and the shared record formats are drafted. Most functions are typed stubs that raise `NotBuiltError` and name the task that will build them; `git grep NotBuiltError` lists what is left. [docs/plan.md](docs/plan.md) has the tasks, owners and dates.
