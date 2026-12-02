"""Per-domain-pack HMAC key resolution.

Keys are secrets: environment-only, never a --config YAML value, CLI flag,
code default, or random per-run fallback (CLAUDE.md rule 3). Naming:
PRIVACY_ENGINE_HMAC_KEY__<PACK> (pack uppercased) -- the double underscore
distinguishes this namespace from config/loader.py's single-underscore
PRIVACY_ENGINE_<FIELD> convention for ordinary Settings fields, so grepping
env for one namespace never confuses it with the other.

Scoped per domain pack (not global, not per-recipient) so the same
real-world identifier pseudonymised in two unrelated domain extracts does
not produce a linkable, identical token -- see docs/adr/0007.
"""

from __future__ import annotations

import os

from privacy_engine.core.errors import ConfigurationError

_HMAC_KEY_ENV_PREFIX = "PRIVACY_ENGINE_HMAC_KEY__"
MIN_KEY_BYTES = 16  # 128-bit floor for the key itself -- docs/adr/0007.
# Unrelated to pseudonymise's *token* length default (64 bits, see
# transforms/pseudonymise.py) -- a short token is an accepted, documented
# collision trade-off; a short KEY is a straightforward brute-force risk
# and is rejected outright.


def hmac_key_env_var(domain_pack: str) -> str:
    return f"{_HMAC_KEY_ENV_PREFIX}{domain_pack.upper()}"


def resolve_hmac_key(domain_pack: str) -> bytes:
    """Fails loudly at startup if absent -- never a default, never a
    random per-run fallback. Raises ConfigurationError naming the ENV VAR
    NAME, never the key value."""
    return _resolve_key(
        hmac_key_env_var(domain_pack), purpose=f"HMAC key for domain pack {domain_pack!r}"
    )


_SUBJECT_KEY_NAMING_ENV_PREFIX = "PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__"
"""A DIFFERENT purpose from _HMAC_KEY_ENV_PREFIX above, and therefore a
DIFFERENT key, resolved separately (docs/adr/0027): pseudonymise's HMAC
key turns a value into a one-way token; this key turns a subject
identifier into a Vault transit key NAME for reversible_encrypt
(transforms/tokenize.py). Mixing the two purposes under one key would
violate ordinary key-separation hygiene -- a compromise or rotation of
one must never affect the other -- so this gets its own env var
namespace and its own ConfigurationError, scoped per domain pack for the
same reason resolve_hmac_key is (docs/adr/0007): the same real-world
subject id appearing in two unrelated domain extracts must not derive the
same Vault key name."""


def subject_key_naming_key_env_var(domain_pack: str) -> str:
    return f"{_SUBJECT_KEY_NAMING_ENV_PREFIX}{domain_pack.upper()}"


def resolve_subject_key_naming_key(domain_pack: str) -> bytes:
    """Fails loudly at startup if absent -- same discipline as
    resolve_hmac_key. Only called when a domain pack's policy actually
    routes a rule to reversible_encrypt (orchestrator.py); a pack that
    never uses reversible_encrypt never needs this env var set."""
    return _resolve_key(
        subject_key_naming_key_env_var(domain_pack),
        purpose=f"subject-key-naming key for domain pack {domain_pack!r}",
    )


def _resolve_key(env_var: str, *, purpose: str) -> bytes:
    raw = os.environ.get(env_var)
    if not raw:
        raise ConfigurationError(key=env_var, reason=f"required {purpose} is not set")
    key = raw.encode("utf-8")
    if len(key) < MIN_KEY_BYTES:
        raise ConfigurationError(
            key=env_var, reason=f"{purpose} must be at least {MIN_KEY_BYTES} bytes"
        )
    return key


_DATABASE_URL_ENV_PREFIX = "PRIVACY_ENGINE_DATABASE_URL__"
"""PHASE_7_PLAN.md section 3.2: "credentials follow config/keys.py's
pattern: environment or secret manager, resolved once at startup, absent
=> fail loudly." A database source's `database:` config field is a
logical connection NAME (io/sources/database.py), not a hostname -- this
env var holds the ENTIRE SQLAlchemy connection URL (host, port, real
database name, user, password), so no infrastructure detail ever lives in
tracked YAML config, the same separation resolve_hmac_key already
enforces between "which pack" (config) and "what secret" (environment).
A plain str, not bytes like the HMAC/naming keys above -- a connection
URL is not cryptographic key material, so MIN_KEY_BYTES's floor does not
apply; only presence is required."""


def database_url_env_var(database_name: str) -> str:
    return f"{_DATABASE_URL_ENV_PREFIX}{database_name.upper()}"


def resolve_database_url(database_name: str) -> str:
    """Fails loudly at startup if absent -- same discipline as
    resolve_hmac_key. Never logged or included in any exception message
    by any caller (io/sources/database.py) -- the value itself embeds a
    password."""
    env_var = database_url_env_var(database_name)
    raw = os.environ.get(env_var)
    if not raw:
        raise ConfigurationError(
            key=env_var,
            reason=f"required database connection URL for {database_name!r} is not set",
        )
    return raw
