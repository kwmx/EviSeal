"""Backend services: every permission check and custody rule lives here.

Rules for every service function:

1. Take a RequestContext (who is acting, which clock) as the first argument.
2. Check the actor's current role and case assignment before touching content.
   Seeing an item in a list never grants access to it (A4 view 14).
3. Deny by default. When a check fails, record the denied attempt in the
   custody log in its own session_scope and let that scope commit, then raise
   AuthorizationError. The request's main session_scope rolls back when the
   error passes through it, so a denial written there would be lost.
4. Recheck grants at the moment of release, not only when they were issued.
5. Build signed records only through eviseal.core. A service never hashes or
   signs anything its own way.
6. Do the request's own changes inside one session_scope, so a failure leaves
   no half-written state. The denial record in rule 3 is the one exception.

The HTTP routes and the admin commands both call these functions. Neither
repeats a check that belongs here.

Owner: Faisal Alhisan (@kwmx)
Design: A4 sections 3.3 and A.5, views 08 and 13, docs/architecture.md
"""
