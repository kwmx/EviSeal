"""HTTP client for the eviSeal backend API.

The Streamlit frontend and any scripted caller use this client instead of
calling the backend's services or database directly. Every action therefore goes
through the backend's role and grant checks.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (layers)
"""
