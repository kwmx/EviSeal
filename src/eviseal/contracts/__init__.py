"""Request and response shapes shared by the HTTP API and its client.

The backend's routes and the frontend's client both import these models, so each
shape is defined once. This package holds data shapes only. It never imports the
server, so the client and frontend cannot reach server internals through it.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (layers)
"""
