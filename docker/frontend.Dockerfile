# Container image for the Streamlit web frontend.
#
# Build from the repository root:
#   docker compose build frontend
#
# The frontend installs only the HTTP client and Streamlit. The server code is in
# the package, but without a database driver, FastAPI or uvicorn it cannot run
# here, so the frontend can only act through the backend API.

FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/tmp

RUN groupadd --system --gid 10001 eviseal \
    && useradd --system --uid 10001 --gid eviseal --home-dir /nonexistent --shell /usr/sbin/nologin eviseal

WORKDIR /app
COPY pyproject.toml README.md ./
COPY requirements/constraints.txt requirements/constraints.txt
COPY src ./src
RUN pip install -c requirements/constraints.txt ".[frontend]"

USER eviseal
EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=3)"]

# Usage statistics are off so the frontend sends nothing to outside services.
CMD ["streamlit", "run", "src/eviseal/frontend/app.py", \
     "--server.address=0.0.0.0", "--server.port=8501", \
     "--server.headless=true", "--browser.gatherUsageStats=false"]
