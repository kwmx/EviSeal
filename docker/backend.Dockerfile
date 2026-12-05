# Container image for the central eviSeal backend (HTTP API and admin commands).
#
# Build from the repository root:
#   docker compose build backend
#
# The base image is pinned by digest because tags move. A3 saw rust:1.100-bookworm
# resolve to a different compiler between two builds. To update the base image,
# look up the new digest and change it in this file and in frontend.Dockerfile.

FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# Sleuth Kit (fls, icat) reads ext4 images without mounting them (A4 section 3.4).
# e2fsprogs provides debugfs, the second parser used to check reference listings.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends sleuthkit e2fsprogs \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    EVISEAL_DATA_DIR=/var/lib/eviseal

# Run as an unprivileged user that owns only the data directory.
RUN groupadd --system --gid 10001 eviseal \
    && useradd --system --uid 10001 --gid eviseal --home-dir /nonexistent --shell /usr/sbin/nologin eviseal \
    && mkdir -p /var/lib/eviseal \
    && chown eviseal:eviseal /var/lib/eviseal

WORKDIR /app
COPY pyproject.toml README.md ./
COPY requirements/constraints.txt requirements/constraints.txt
COPY src ./src
COPY migrations ./migrations
COPY alembic.ini ./
RUN pip install -c requirements/constraints.txt ".[server]"

USER eviseal
VOLUME ["/var/lib/eviseal"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]

CMD ["eviseal-server", "serve", "--host", "0.0.0.0", "--port", "8000"]
