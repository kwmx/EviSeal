"""Durable receiver store: transfers, checkpoints and audit (planned).

Planned responsibilities (task SAE-6, A4 view 03):
    ReceiverState: per case, highest_trusted_checkpoint and
    last_accepted_checkpoint, kept across restarts.
    TransferRecord: look up by authenticated sender and transfer ID only.
    Unauthenticated IDs never reserve a transfer. Different bytes under the same
    authenticated IDs are a conflict (X2). Keep earlier attempts.
    Commit the archive reference, report, receipt and audit entry together, and
    recheck state at commit. Accept also needs the archive saved.
    Report a failed commit so the CLI publishes nothing.

Owner: Saeed Alzahrani (@salza93), task SAE-6
Design: A4 views 03 and 05, sections A.3 and A.4
"""
