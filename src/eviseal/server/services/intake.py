"""Evidence intake: preserve, hash and register an item (planned).

Planned responsibilities (task ADL-2):
    Take a completed upload from eviseal.server.services.uploads.
    Move the bytes into the evidence store as a read-only original and confirm
    the stored copy before going further (A4 section 3.2).
    Hash every byte of the stored original with eviseal.core.codec.digest_stream.
    Record case, item, version, size, officer, time and the supplied acquisition
    details.
    For a supported raw ext4 image, request indexing (eviseal.server.services
    .indexing); keep the original whatever indexing does.
    Ask the sender core to sign the intake certificate and log the intake event.

Owner: Adel Alrashdi (@adel14saad), task ADL-2
Design: A4 sections 3.2 and 3.4, view 08, docs/architecture.md (intake)
"""
