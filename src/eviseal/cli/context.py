"""Transfer context check: compare the manifest with the expected transfer (planned).

Planned responsibilities (task SAE-3):
    Compare the authenticated manifest with the receiver policy: the expected
    case, sender, recipient and transfer ID, and the expected items and
    versions. Fail with P4 or P7 when they differ (A4 Appendix B.7).
    Run only after the manifest signature verifies, so every value compared
    here is authenticated.

The check name is defined here, where the check is built, and
eviseal.cli.policy imports it. The check lives apart from eviseal.cli.verifier
because the verifier imports the policy module, and the policy module imports
this name. This module takes policy values as arguments and never imports the
policy module.

Owner: Saeed Alzahrani (@salza93), task SAE-3
Design: A4 views 03 and 05, Appendix B.7, docs/records.md (checks in a report)
"""

from typing import Final

# Check name in a VerificationReport (docs/records.md, checks in a report).
CONTEXT_CHECK: Final = "transfer_context"
