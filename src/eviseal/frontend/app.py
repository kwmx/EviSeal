"""Streamlit entry point for the eviSeal web frontend.

Run locally with:
    streamlit run src/eviseal/frontend/app.py

This first version only checks that the backend answers. Task ADL-5 adds
sign-in, assigned cases, item lists, requests, approvals, export requests and
the resumable upload component.

Settings:
    EVISEAL_API_URL         backend address the frontend server calls
    EVISEAL_PUBLIC_API_URL  backend address the user's browser calls (uploads)

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: A4 view 13, docs/uploads.md
"""

import os

import streamlit as st

from eviseal.client.api_client import ApiError, BackendUnavailableError, EvisealClient

DEFAULT_API_URL = "http://127.0.0.1:8000"


def main() -> None:
    """Render the page."""
    st.set_page_config(page_title="eviSeal", layout="wide")
    st.title("eviSeal")
    st.caption("Evidence intake, approvals and formal handoff")

    api_url = os.environ.get("EVISEAL_API_URL", DEFAULT_API_URL)
    try:
        with EvisealClient(api_url) as client:
            health = client.health()
    except (BackendUnavailableError, ApiError) as exc:
        st.error(f"The backend is not responding. {exc}")
        return

    st.success(f"Connected to the eviSeal backend, version {health.version}.")
    st.info("Sign-in, case lists, requests and uploads are not built yet.")


if __name__ == "__main__":
    main()
