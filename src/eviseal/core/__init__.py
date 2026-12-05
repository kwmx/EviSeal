"""Shared core used by both the central server and the companion CLI.

The core holds everything both sides must agree on byte for byte: the record
formats, canonical JSON, Ed25519 signatures, the custody chain, the Merkle tree
rules and the five interfaces from A4 view 07. Writing each of these once, here,
is how the server and the verifier stay compatible.

The core never touches the database, the network or the web frameworks. CI checks
this with import-linter (see pyproject.toml), so a receiving team can install the
core and the CLI without the server stack.

Interface map (A4 view 07 name, then module):
    RecordCodec       -> eviseal.core.codec
    CustodyChain      -> eviseal.core.custody
    Ext4Inventory     -> eviseal.core.ext4
    ApprovalScope     -> eviseal.core.approval
    PackageInventory  -> eviseal.core.package
Supporting modules: records, results, errors, constants, keys, merkle, receipt.

Owner: Faisal Alhisan (@kwmx)
Design: A4 view 07, docs/architecture.md, docs/records.md
"""
