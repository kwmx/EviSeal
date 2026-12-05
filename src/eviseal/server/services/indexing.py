"""ext4 indexing of stored images (planned).

Planned responsibilities (task ADL-3):
    Run eviseal.core.ext4.enumerate_files on an isolated read-only copy, with
    time and resource limits.
    Bind profile, leaf count and Merkle root to the item, either in the intake
    certificate or in a later linked Inventory record.
    Record incomplete coverage instead of failing the intake when parsing fails.

Owner: Adel Alrashdi (@adel14saad), task ADL-3
Design: A4 section 3.4, Appendix B.7, view 08
"""
