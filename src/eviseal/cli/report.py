"""Verification report (planned).

Planned responsibilities (task SAE-5):
    Build the VerificationReport (eviseal.core.records) with every CheckResult,
    the inapplicable checks, the decision and its reasons.
    Fill report_sha256 with eviseal.core.receipt.report_digest; do not hash the
    report any other way.

Owner: Saeed Alzahrani (@salza93), task SAE-5
Design: A4 views 03 and 09
"""
