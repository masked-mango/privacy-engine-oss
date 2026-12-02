"""FastAPI surface -- PHASE_6_PLAN.md section 2 / step 5.

api/app.py's create_app() wires together everything else in this
package: api/auth.py (authn/authz), api/rate_limit.py (the trigger
endpoint's token bucket), api/schemas.py (request/response models, field-
allowlisted by tests/architecture/test_api_response_allowlist.py),
api/readiness.py (/ready's checks), and api/settings.py (server
configuration). See docs/adr/0034 for the design decisions: two
non-overlapping roles, no detokenise endpoint (unchanged from Phase 5's
own decision), force/override staying CLI-only, and the sync
`?wait=true` trigger mode.
"""

from __future__ import annotations
