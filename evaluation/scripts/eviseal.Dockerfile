# eviSeal side of the SAE-8 paired runs (issue #46).
#
# run_pairs.py builds this from a clean export of the build freeze tag, never
# from a working tree:
#   docker build -t eviseal-eval:latest -f evaluation/scripts/eviseal.Dockerfile <export>
#
# Same pinned base as docker/backend.Dockerfile. GNU time measures the verifier
# as it does ProofTrail's (A4 section 5.4). faketime runs the unchanged
# eviseal verify CLI at the clock time each scenario test uses (FixedClock),
# since the inputs carry fixed dates and the receiver policy limits checkpoint
# age. Sleuth Kit reads the DFR-15 partition for the image scenarios and for
# indexing in the performance runs (eviseal_perf.py); icat reads the claimed
# files when eviseal_inputs.py builds the image inputs. The tests and their
# support builders come with the source export; eviseal_inputs.py builds each
# scenario's inputs with them.
#
# Owner: Saeed Alzahrani (@salza93), task SAE-8
# Design: A4 sections 5.2 to 5.4, issue #46

FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

RUN apt-get update \
    && apt-get install --yes --no-install-recommends time faketime sleuthkit e2fsprogs \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TZ=UTC

# The one cost optimization A4 section 5.4 allows before the freeze (#75). The
# base image ships the standard library without bytecode, so each new
# container compiled it again on its first Python start: about 0.36 s on every
# verify in the PF dry run. It is compiled once here; eviSeal's code is not
# changed.
RUN python -m compileall -q -x '/(site-packages|test|idle_test)/' /usr/local/lib/python3.12

WORKDIR /opt/eviseal
COPY . .
# The server extra gives the real indexing service (its module imports SQLAlchemy).
RUN pip install -c requirements/constraints.txt ".[server]"

CMD ["bash"]
