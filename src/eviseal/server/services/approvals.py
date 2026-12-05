"""Item requests and leader decisions (+2 item approval, planned).

Planned responsibilities (task FAI-5):
    Record an investigator's request for access, download or export of one item
    version. Each action needs its own request.
    Keep the request Pending until the assigned leader approves or refuses it.
    Refuse self-approval and approvals from anyone who is not a current leader
    of the case.
    On approval, sign a grant naming the request, requester, leader, case, item,
    version and action, and log the decision in the custody chain.
    Use eviseal.core.approval for every check so the receiver applies the same
    rules.

Owner: Faisal Alhisan (@kwmx), task FAI-5
Design: A4 section 3.3, views 07 and 08
"""
