# Third-party notices

eviSeal's own code is under the MIT license in [LICENSE](LICENSE).

The tables below list the third-party software and test data eviSeal uses, with each one's license as the project's own license file, source headers or official page states it.

## Python packages

The direct dependencies in `pyproject.toml`, including every extra. Versions are the pins in `requirements/constraints.txt`, which also pins the packages these depend on, including those pulled in by the `uvicorn[standard]`, `psycopg[binary]` and `pymysql[rsa]` extras. Licenses come from each package's own metadata: the installed package, or for hatchling, its published wheel.

| Package | Used by | Version | License |
| --- | --- | --- | --- |
| cryptography | base install | 51.0.1 | Apache-2.0 OR BSD-3-Clause |
| rfc8785 | base install | 0.1.4 | Apache License 2.0 |
| pydantic | base install | 2.14.4 | MIT |
| httpx | `client` extra | 0.29.0 | BSD-3-Clause |
| fastapi | `server` extra | 0.165.2 | MIT |
| uvicorn | `server` extra | 0.55.0 | BSD-3-Clause |
| sqlalchemy | `server` extra | 2.1.10 | MIT |
| alembic | `server` extra | 1.20.1 | MIT |
| psycopg | `server` extra | 3.3.9 | LGPL-3.0-only |
| pymysql | `server` extra | 1.2.4 | MIT |
| pydantic-settings | `server` extra | 2.16.4 | MIT |
| streamlit | `frontend` extra | 1.68.0 | Apache-2.0 |
| pytest | `dev` extra | 9.2.0 | MIT |
| ruff | `dev` extra | 0.17.6 | MIT |
| mypy | `dev` extra | 2.4.1 | MIT |
| import-linter | `dev` extra | 2.17 | BSD 2-Clause License |
| pre-commit | `dev` extra | 4.7.0 | MIT |
| hatchling | build backend (`[build-system]`) | 1.33.0, pinned in `pyproject.toml` | MIT |

## Tools used outside Python

| Tool | Where it is used | License | Source |
| --- | --- | --- | --- |
| The Sleuth Kit 4.12.1 (`fls`, `icat`, `istat`) | Backend image, Debian trixie package `sleuthkit` 4.12.1, run by `src/eviseal/core/ext4.py` | Each tool's source header in 4.12.1 states its license: `fls` and `istat` are under the Common Public License 1.0, and `icat` is under the IBM Public License. TSK's README says the file system tools in `tools/fstools` are released under the IBM open source license and the Common Public License. | 4.12.1 headers: [fls.cpp](https://github.com/sleuthkit/sleuthkit/blob/sleuthkit-4.12.1/tools/fstools/fls.cpp), [icat.cpp](https://github.com/sleuthkit/sleuthkit/blob/sleuthkit-4.12.1/tools/fstools/icat.cpp), [istat.cpp](https://github.com/sleuthkit/sleuthkit/blob/sleuthkit-4.12.1/tools/fstools/istat.cpp); [TSK README, License](https://github.com/sleuthkit/sleuthkit/blob/develop-4.1x/README.md#license) |
| e2fsprogs (`debugfs`) | Backend image, Debian package `e2fsprogs` | GNU General Public License version 2, except the `lib/ext2fs` and `lib/e2p` libraries (GNU Library General Public License version 2) and a few other libraries listed in the NOTICE | [e2fsprogs NOTICE](https://github.com/tytso/e2fsprogs/blob/master/NOTICE) |
| Python image `python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | `docker/backend.Dockerfile`, `docker/frontend.Dockerfile` | Python is under the Python Software Foundation License Version 2. The image also contains other software under other licenses. | [Python license](https://docs.python.org/3/license.html), [image page](https://hub.docker.com/_/python) |
| PostgreSQL image `postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73` | `docker-compose.yml` | PostgreSQL is under the PostgreSQL License. The image also contains other software under other licenses. | [PostgreSQL license](https://www.postgresql.org/about/licence/), [image docs](https://github.com/docker-library/docs/blob/master/postgres/README.md) |
| MySQL image `mysql:8.4@sha256:dda33f32f0a2dce4cdbf3ffc3ea4db2a99d8f3fa4f22ad41986995f5b9fa46e5` | `.github/workflows/ci.yml`, CI only | MySQL Community is under the GNU General Public License version 2, with the additional permissions set out in its LICENSE file. The image also contains other software under other licenses. | [MySQL 8.4 LICENSE](https://github.com/mysql/mysql-server/blob/8.4/LICENSE), [image docs](https://github.com/docker-library/docs/blob/master/mysql/README.md) |
| Rust, image `rust:1.100-bookworm` | ProofTrail baseline image, evaluation only | Rust is generally dual-licensed under the MIT license and the Apache License, Version 2.0. | [Rust licenses](https://www.rust-lang.org/policies/licenses) |
| ProofTrail 0.2.0 and pt-verify 0.2.0 (crates `prooftrail` and `prooftrail-verify`) | ProofTrail baseline image, evaluation only | MIT OR Apache-2.0, as declared in each crate's published metadata. The crates include no license file. | [prooftrail](https://crates.io/crates/prooftrail/0.2.0), [prooftrail-verify](https://crates.io/crates/prooftrail-verify/0.2.0) |

## Test data

| Data | Where it is used | Source | Terms |
| --- | --- | --- | --- |
| NIST CFReDS DFR-15 (ext4 partition) | `fixtures/dfr15.py` and the evaluation runs. The image is not in the repository; each user downloads it. | [CFReDS DFR test images](https://cfreds-archive.nist.gov/dfr-test-images.html) | NIST's [Fair Use of Other NIST Data/Works](https://www.nist.gov/open/copyright-fair-use-and-licensing-statements-srd-data-software-and-technical-series-publications#data) terms apply. They grant the right to "print, publish, prepare derivative works and distribute the NIST data", and to modify it. Modified works should note the date and nature of the change, and users must explicitly acknowledge NIST as the source. Credit: NIST CFReDS. |
