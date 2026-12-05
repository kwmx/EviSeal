"""Evidence store: where evidence bytes live on the server.

Layout under Settings.evidence_dir (draft, finalized in task ADL-1):
    originals/  one read-only file per item version, never modified
    working/    working copies released to investigators
    exports/    finished export ZIPs, written once
Unfinished uploads stay in Settings.upload_dir until intake moves them.

Paths are built from validated IDs only, never from user-supplied file names.

Owner: Adel Alrashdi (@adel14saad), task ADL-1
Design: A4 view 13 (server storage), docs/security.md (evidence storage)
"""
