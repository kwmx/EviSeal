"""Archive screen: freeze, measure and safety-check a received ZIP (planned).

Planned responsibilities (task SAE-1):
    Copy the ZIP once into the receiver store within the input size limit, then
    hash and measure that frozen copy. Every later check reads the frozen copy.
    Raise UnsafeInputError only when the input is absent, unreadable or over the
    input limit; that run ends with no decision (exit 2).
    In a fully read ZIP, report absolute paths, '..' segments, drive letters,
    backslashes, colliding names, links, encrypted members and excessive
    expansion as Failed CheckResults with reasons S1, S2 or S3. Stop reading the
    unsafe member; the decision becomes Reject and a receipt is still signed.
    Enforce entry count, expanded size and time limits while streaming.
    Never extract to a path chosen by the ZIP and never run anything in it.
    Return ObservedFile rows (eviseal.core.package) for the core checks.

Owner: Saeed Alzahrani (@salza93), task SAE-1
Design: A4 section 3.5 and Appendix B.7, view 09, docs/security.md (ZIP handling)
"""
