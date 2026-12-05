"""Central eviSeal backend.

One backend serves every user. Its parts, from the outside in:

    api/       Thin HTTP layer (FastAPI). Parses requests, calls one service,
               returns a contract model. No business rules.
    cli.py     Admin commands (eviseal-server). Call the same services directly.
    services/  Every role check, grant check and custody rule lives here.
    db/        SQLAlchemy models and sessions for the case database.
    storage/   The evidence store: originals, working copies, uploads, exports.
    config.py  Settings read from EVISEAL_* environment variables.

Both the API and the admin commands go through services/, so there is exactly
one place where a permission decision is made.

Owner: Faisal Alhisan (@kwmx)
Design: A4 views 08 and 13, docs/architecture.md
"""
