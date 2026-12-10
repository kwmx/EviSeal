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

For a demo, one script sets up `.env`, the server keys, the stack, four demo accounts, a case with its team and two test images, and writes the passwords to `var/demo/accounts.md`. It needs no setup first: run it with any Python 3.12 or later, and the first run installs eviSeal into `.venv` itself. If Docker fails, it says how to fix it and offers to run the demo without Docker instead:

```bash
python scripts/demo_setup.py
```

Then `python scripts/show_inventory.py` lists the files eviSeal found inside each image. [docs/demo.md](docs/demo.md) walks through the demo step by step.

docs/setup.md covers Windows, Fedora and macOS in more detail.

## Documentation

Start with [docs/README.md](docs/README.md). New team members should read the architecture, conventions and plan before opening a first pull request. [CONTRIBUTING.md](CONTRIBUTING.md) describes the branch, commit and review workflow, and [SECURITY.md](SECURITY.md) explains how to handle keys and report a security problem.

eviSeal is released under the MIT license in [LICENSE](LICENSE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) lists the licenses of the packages, tools and test data it uses.

## Status

The pilot build is complete. Every task in [docs/plan.md](docs/plan.md) is merged, and no stub that raises `NotBuiltError` is left. CI runs the tests on Linux and Windows, and the database tests on SQLite, PostgreSQL 17 and MySQL 8.4.

Each of the 51 A4 scenarios has a marked test. Two are reported as Not run, each with its reason: P2b, because no record format proves that one transfer replaced another (#41), and P6, because every pilot package carries its exhibits inside the ZIP (#30).

The build was frozen at the tag `a4-build-freeze`. The paired runs against ProofTrail, the timing runs and the blinded H1 to H8 batch are in [evaluation/runs](evaluation/runs) (#87), and the Fedora repeat is in #88. The summaries are [summary-windows.md](evaluation/runs/summary-windows.md), [summary-heldout-windows.md](evaluation/runs/summary-heldout-windows.md) and [summary-fedora.md](evaluation/runs/summary-fedora.md). To try the pilot, see [docs/demo.md](docs/demo.md).
