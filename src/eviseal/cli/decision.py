"""Receiver decision rule (+3, planned).

Planned responsibilities (task SAE-5):
    Reject if any required check failed. Otherwise Hold if any required check is
    Inconclusive or was skipped. Otherwise Accept (A4 view 03).
    Explain the decision with reasons that name the failed or missing proof.
    Treat every decision as provisional until the store confirms the commit.

Owner: Saeed Alzahrani (@salza93), task SAE-5
Design: A4 views 03, 05 and 09
"""
