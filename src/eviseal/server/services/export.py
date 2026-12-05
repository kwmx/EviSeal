"""Export authorization, package build and release of formal ZIPs (planned).

Planned responsibilities (task FAI-8):
    Check the export actor and an export grant for every item. A download grant
    never authorizes an export (scenario A3).
    Confirm the named recipient may receive the items and the full case log.
    Block and log any request outside that scope; release no ZIP bytes.
    Append the export event and freeze the case log through that entry.
    Build the ZIP with the package builder from task FAI-7 (package rows,
    signed manifest, ZIP written once, finished file hashed).
    Recheck access, then place the ZIP in the simulated handoff folder.
    Publish the case checkpoint separately (eviseal.server.services.checkpoints).

Owner: Faisal Alhisan (@kwmx), task FAI-8
Design: A4 sections 3.3 to 3.5, views 04 and 08, docs/records.md (ZIP layout)
"""
