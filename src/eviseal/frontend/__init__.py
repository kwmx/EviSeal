"""Streamlit web frontend for officers, investigators and leaders.

The frontend shows what the backend allows and sends user actions to it through
eviseal.client. It holds no business rules and has no database access; CI fails
if it imports server code. Large uploads go from the browser straight to the
backend's resumable upload API (docs/uploads.md), because Streamlit's own file
uploader keeps the whole file in memory.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: A4 views 08 and 13, docs/architecture.md (frontend)
"""
