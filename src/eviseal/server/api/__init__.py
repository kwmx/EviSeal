"""HTTP API for the central backend (FastAPI).

Routes stay thin: authenticate the caller, parse the request into a contract
model, call one service function, and return a contract model. Business rules and
permission checks belong in eviseal.server.services, never in a route.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (HTTP API)
"""
