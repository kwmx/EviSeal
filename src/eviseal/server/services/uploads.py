"""Resumable upload sessions for large evidence files (planned).

Planned responsibilities (task FAI-4, protocol in docs/uploads.md):
    Open an upload session for an authenticated officer on an assigned case.
    Append chunks only at the current offset, flush each chunk to disk before
    confirming the new offset, and let the client resume after a break.
    Enforce upload_max_bytes and upload_chunk_max_bytes.
    Expire idle sessions and delete their staged bytes.
    Hand a completed upload to intake (eviseal.server.services.intake), which
    hashes, stores and certifies it.

Owner: Faisal Alhisan (@kwmx), task FAI-4
Design: docs/uploads.md, docs/security.md (uploads)
"""
