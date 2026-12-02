"""Fail-closed access gate -- PHASE_7_PLAN.md section 2.3:

    localhost-only        -> usable without separate auth (operator-local)
    network-exposed        -> MUST have authentication and authorization

Streamlit ships with no authentication of its own. A privacy-ops dashboard
showing run history, risk scores, gate decisions, --force overrides with
operator identities, and DSAR/erasure events is sensitive operational
data -- the same "authenticated and authorised from the first commit, not
retrofitted" standard Phase 6 held api/auth.py to, applied here.

**Why the gate reads Streamlit's OWN `server.address` config, not a
second custom setting.** An earlier version of this module took a
`bind_host` field on DashboardSettings, resolved independently from a
PRIVACY_ENGINE_DASHBOARD_* env var. That is a real footgun: Streamlit's
actual network binding is controlled by ITS OWN `--server.address` flag
(or `.streamlit/config.toml`), a completely separate mechanism. An
operator could set the custom env var to "127.0.0.1" (satisfying the
gate) while actually launching `streamlit run ... --server.address
0.0.0.0` (the real, unguarded bind) -- two settings that LOOK connected
but are not, and the gate would wave through exactly the network-exposed
deployment it exists to catch. Fixed by deleting the second setting
entirely: `dashboard/app.py` reads `st.get_option("server.address")` --
Streamlit's own resolved value, after CLI flags and config.toml are
already applied -- so there is one source of truth, not two that can
drift.

Confirmed empirically: Streamlit's `server.address` default is `None`
(unset), which is Streamlit's own "listen on all interfaces" case, not a
localhost default. So `None` is treated here as network-exposed, not as
localhost -- the fail-closed direction. An operator gets a working,
unauthenticated dashboard only by explicitly passing `--server.address
127.0.0.1` (or a documented localhost alias); leaving it unset requires a
token, same as explicitly binding to 0.0.0.0. Binding to 0.0.0.0 -- or to
nothing explicit at all -- must never be the easy, silent path.
"""

from __future__ import annotations

import hmac
import os

from privacy_engine.core.errors import ConfigurationError

_AUTH_TOKEN_ENV_VAR = "PRIVACY_ENGINE_DASHBOARD_AUTH_TOKEN"

LOCALHOST_ADDRESSES = frozenset({"127.0.0.1", "localhost", "::1"})
"""Binding to exactly one of these, explicitly, is operator-local by
definition -- PHASE_7_PLAN.md section 2.3's "usable without separate
auth" case. Anything else, INCLUDING an unset (None) server address, is
network-exposed and falls under the auth-required branch."""


def resolve_dashboard_auth_token() -> str | None:
    """None means unset -- valid for a localhost-only deployment, which
    requires no token at all. A network-exposed deployment resolves this
    through require_auth_if_network_exposed() below instead, which turns
    an unset token into a startup failure rather than silently proceeding
    unauthenticated."""
    return os.environ.get(_AUTH_TOKEN_ENV_VAR) or None


def require_auth_if_network_exposed(server_address: str | None) -> str | None:
    """The fail-closed gate itself. `server_address` is Streamlit's own
    resolved `server.address` config value (`st.get_option`), read by the
    caller -- never a second, independently-configured setting (see this
    module's docstring for why). Returns the configured token when
    `server_address` is not an explicit localhost alias and a token IS
    configured -- the caller (dashboard/app.py) must then check every
    viewer's supplied token against it before rendering anything. Returns
    None when `server_address` is an explicit localhost alias -- no auth
    required. Raises ConfigurationError, refusing to start, when
    `server_address` is network-exposed (including unset/None) and no
    token is configured -- the same "refuses to start otherwise" shape as
    Phase 4's benchmark lookup, Phase 5's convergent-mode check, and Phase
    6's key-scheme guard."""
    if server_address in LOCALHOST_ADDRESSES:
        return None
    token = resolve_dashboard_auth_token()
    if token is None:
        raise ConfigurationError(
            key=_AUTH_TOKEN_ENV_VAR,
            reason=(
                f"server.address {server_address!r} is not an explicit localhost "
                f"alias -- a network-exposed dashboard requires {_AUTH_TOKEN_ENV_VAR} "
                "to be set. Pass --server.address 127.0.0.1 explicitly for a "
                "localhost-only deployment that needs no token."
            ),
        )
    return token


def token_is_valid(candidate: str | None, *, required_token: str) -> bool:
    """Constant-time comparison -- CLAUDE.md section 10: "constant-time
    comparison for any token or key material," api/auth.py's own
    resolve_role_from_api_key() precedent, applied here. candidate is
    None when the viewer supplied no token at all (never reaches
    hmac.compare_digest, which requires two strings)."""
    if candidate is None:
        return False
    return hmac.compare_digest(candidate, required_token)
