"""Backend services: every permission check and custody rule lives here.

Rules for every service function:

1. Entry points take the Database and a RequestContext (who is acting, which
   clock) and open their own unit of work with Database.scope(). Helpers
   that run inside another service's transaction, such as
   cases.roles_on_case, take that transaction's Session instead. Sign-in and
   session checks take no RequestContext, because no one is signed in yet.
2. Check the actor's current role and case assignment before touching content.
   Seeing an item in a list never grants access to it (A4 view 14).
3. Deny by default. When a check fails, record the denied attempt with
   custody_log.record_denial, which commits in its own unit of work, then
   raise AuthorizationError. The request's main unit of work rolls back when
   the error passes through it, so a denial written there would be lost. Make
   the checks before the request writes or logs anything: SQLite allows one
   writer at a time, and an earlier append holds the case's row lock.
4. Recheck grants at the moment of release, not only when they were issued.
5. Build signed records only through eviseal.core. A service never hashes or
   signs anything its own way.
6. Do the request's own changes inside one unit of work, so a failure leaves
   no half-written state. The denial record in rule 3 is the one exception.
7. Admin actions call context.require_admin first. Admin rights cover users
   and cases only; they grant no access to evidence.

The HTTP routes and the admin commands both call these functions. Neither
repeats a check that belongs here.

Owner: Faisal Alhisan (@kwmx)
Design: A4 sections 3.3 and A.5, views 08 and 13, docs/architecture.md
"""
