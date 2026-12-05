"""API routers, one module per area.

Add a router module per area (for example cases, uploads, requests, exports),
include it in eviseal.server.api.app.create_app, and keep each route to: check
the session, call one service, return a contract model.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (HTTP API)
"""
