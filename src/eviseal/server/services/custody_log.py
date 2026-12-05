"""Storing and reading each case's custody log (planned).

Planned responsibilities (task FAI-2):
    Append events with eviseal.core.custody.append inside the same database
    transaction as the change they record, so the log and the data never
    disagree.
    Serialize appends per case so two requests cannot claim the same entry
    number.
    Return the full ordered log of a case for exports and checkpoints.

Owner: Faisal Alhisan (@kwmx), task FAI-2
Design: A4 section 3.2, views 07 and 08
"""
