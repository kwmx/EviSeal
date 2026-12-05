"""Filesystem evidence store (planned).

Planned responsibilities (task ADL-1):
    Move a completed upload into originals/ and make it read-only.
    Confirm the stored copy (size and digest) before intake signs anything.
    Copy an original into working/ for an approved release.
    Write export ZIPs into exports/ once; never overwrite.
    Keep this behind a small interface so Semester 2 can add the
    StorageProvider extension from A4 view 12.

Owner: Adel Alrashdi (@adel14saad), task ADL-1
Design: A4 views 12 and 13, docs/security.md (evidence storage)
"""
