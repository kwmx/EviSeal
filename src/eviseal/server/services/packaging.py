"""Package builder: turn approved items and a frozen log into one signed ZIP (planned).

Planned responsibilities (task FAI-7):
    Collect the members: exhibits, intake certificates, grants, the full case
    log from entry 1 and any inventory an image claim needs.
    Build one PackageMember row per ZIP path with eviseal.core.package, then
    sign a Manifest binding the rows, member_count, package_root and log tip.
    Write the ZIP once with the layout in docs/records.md, then hash the
    finished file. Never edit a ZIP after writing it.
    Provide a test helper that builds a valid N1 transfer, which the 8 December
    integration test and the scenario tests start from (docs/testing.md).
This module does not decide whether an export is allowed. The export service
(task FAI-8) checks grants and the recipient first and only then calls it.

Owner: Faisal Alhisan (@kwmx), task FAI-7
Design: A4 section 3.4, Appendix A.2, views 04 and 08, docs/records.md (ZIP layout)
"""
