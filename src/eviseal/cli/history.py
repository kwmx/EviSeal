"""Checkpoint and history checks (planned).

Planned responsibilities (task SAE-4, flow in A4 view 06):
    Validate the separate checkpoint: expected case, pinned key, issuer,
    signature, sequence and age from 0 to max_checkpoint_age_s inclusive.
    Compare authenticated hashes for the same case and sequence across saved
    state, the checkpoint and the signed log. A conflict proves a fork (F5).
    Return Inconclusive for a missing, unusable or backwards checkpoint (F0 to
    F4, P1 to P3) and Verified only when the full verified log reaches it (N2).
    Save a trusted advance even after Hold or Reject. Only a committed Accept
    moves last_accepted_checkpoint.

The check name is defined here, where the check is built, and
eviseal.cli.policy imports it. This module takes policy values as arguments and
never imports the policy module, which would be an import cycle.

Owner: Saeed Alzahrani (@salza93), task SAE-4
Design: A4 view 06 and section A.4
"""

from typing import Final

# Check name in a VerificationReport (docs/records.md, checks in a report).
HISTORY_CHECK: Final = "history"
