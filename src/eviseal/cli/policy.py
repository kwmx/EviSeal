"""Receiver policy and trusted keys (planned).

Planned responsibilities (task SAE-2):
    Load the ReceiverPolicy file (A4 view 03): policy_version, required_checks,
    expected case, sender, recipient, transfer, items and versions, leader
    roster, export actors, trusted key files and roles, checkpoint key IDs,
    profiles, ZIP limits and max_checkpoint_age_s.
    Build the KeyRing (eviseal.core.keys) and the Roster (eviseal.core.approval)
    from that file only. Nothing inside a ZIP can change the policy or add a key.
    Provide requiredFor(item): the checks that must pass for one item.

Owner: Saeed Alzahrani (@salza93), task SAE-2
Design: A4 view 03 and section A.4
"""
