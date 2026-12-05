"""Issuing and publishing signed case checkpoints (planned).

Planned responsibilities (task FAI-2, publication in FAI-8):
    Sign a checkpoint for the case log's current tip with the checkpoint key.
    Write it to a channel separate from the ZIP. In the pilot this is a second
    folder the receiving team reads independently.

Owner: Faisal Alhisan (@kwmx), tasks FAI-2 and FAI-8
Design: A4 section 3.2, views 06 and 08
"""
