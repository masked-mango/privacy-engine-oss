"""GET /ready's checks -- PHASE_6_PLAN.md section 2.4: "can this instance
actually do work? Vault reachable, domain packs valid,
redaction_benchmarks.json loadable, HMAC key resolvable."

Every domain pack under domains_root (excluding domains/_base, which is
cross-domain defaults, not a pack itself) is validated with
orchestrator.validate_domain_pack_startup() -- the SAME function a real
run's startup validation calls, not a second, drift-prone copy of the
same checks (docs/adr/0034). That single call already covers three of
the plan's four criteria per pack: taxonomy/policy validity, HMAC key
resolvability, and -- only for a pack that actually routes something to
reversible_encrypt -- Vault reachability via the startup canary check.
The fourth criterion (redaction_benchmarks.json loadable) is checked once
independently too, so an empty domains_root still reports a useful
reason rather than silently reporting "ready" for lack of anything to
check.

Never raises: every PrivacyEngineError this module's checks can produce
is caught and converted into a reason code in the response
(api/schemas.py's ReadyResponse) -- a readiness probe that crashes is
worse than one that reports not_ready, since a crash gives an operator no
signal about which check failed.
"""

from __future__ import annotations

from pathlib import Path

from privacy_engine.api.schemas import ReadyResponse
from privacy_engine.core.errors import PrivacyEngineError
from privacy_engine.orchestrator import validate_domain_pack_startup
from privacy_engine.transforms.redact import load_redaction_benchmarks

_EXCLUDED_PACK_DIRS = frozenset({"_base"})


def check_readiness(*, domains_root: Path, redaction_benchmarks_path: Path) -> ReadyResponse:
    reasons: list[str] = []

    try:
        load_redaction_benchmarks(redaction_benchmarks_path)
    except PrivacyEngineError:
        reasons.append("redaction_benchmarks_unloadable")

    if not domains_root.is_dir():
        reasons.append("domains_root_missing")
        return ReadyResponse(status="not_ready", reasons=reasons)

    pack_dirs = sorted(
        p.name for p in domains_root.iterdir() if p.is_dir() and p.name not in _EXCLUDED_PACK_DIRS
    )
    if not pack_dirs:
        reasons.append("no_domain_packs_configured")

    for pack_name in pack_dirs:
        try:
            validate_domain_pack_startup(
                pack_name,
                domains_root=domains_root,
                redaction_benchmarks_path=redaction_benchmarks_path,
            )
        except PrivacyEngineError:
            reasons.append(f"domain_pack_invalid:{pack_name}")

    status = "ready" if not reasons else "not_ready"
    return ReadyResponse(status=status, reasons=reasons)
