"""Sign-in, sessions, roles and case assignments (planned).

Planned responsibilities (task FAI-3):
    Hash passwords with scrypt and verify them in constant time (A4 section 3.3).
    Issue random session tokens, store only their hashes, expire them after
    session_ttl_seconds and revoke them on sign-out.
    Resolve a token to an Actor for the API.
    Answer "is this user assigned to this case, and in which role?" for the
    other services.
    Create users, cases and assignments for the pilot's predefined accounts.

Owner: Faisal Alhisan (@kwmx), task FAI-3
Design: A4 sections 3.3 and A.5, view 13, docs/security.md (authentication)
"""
