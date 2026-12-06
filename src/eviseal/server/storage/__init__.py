"""Evidence store: where evidence bytes live on the server.

Layout under Settings.evidence_dir:
    originals/<case_id>/<item_id>-v<version>   one read-only file per item version
    working/<case_id>/<copy_id>                 working copies released to investigators
    exports/<case_id>/<transfer_id>.zip         finished export ZIPs, written once
Unfinished uploads stay in Settings.upload_dir until intake moves them.

Paths are built from validated IDs only, never from user-supplied file names.
evidence_store.py holds the EvidenceStore interface and the filesystem store.

Owner: Adel Alrashdi (@adel14saad), task ADL-1
Design: A4 view 13 (server storage), docs/security.md (evidence storage)
"""
