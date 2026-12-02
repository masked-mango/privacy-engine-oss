"""Server-level configuration for the FastAPI app -- PHASE_6_PLAN.md
section 2.5 / step 5.

Deliberately NOT config.settings.Settings and NOT resolved through
config.loader.resolve_settings(): that precedence chain (defaults < a
--config YAML file < env < CLI flags) exists because a CLI invocation has
CLI flags to layer in. A server process has no per-invocation flags at
all, and standing up a YAML-file layer for a handful of server-level
values would duplicate that machinery for a caller it does not have.
ApiSettings is resolved from environment variables only -- twelve-factor,
matching CLAUDE.md section 10's own configuration rule for secrets, applied
here to the whole settings surface since there is no CLI layer to justify
anything richer.

Secrets are NOT fields on this model. API keys are resolved by
api/auth.py's own resolve_api_key(), mirroring config/keys.py's HMAC-key
pattern exactly: a secret that is never a Settings field can never be
accidentally logged by a blanket settings.model_dump() the way a field
would be.
"""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from privacy_engine.core.errors import ConfigurationError

_ENV_PREFIX = "PRIVACY_ENGINE_API_"


class ApiSettings(BaseModel):
    model_config = ConfigDict(frozen=True)

    domains_root: Path = Path("domains")
    jobs_root: Path
    audit_log_path: Path
    """Required here, unlike config.settings.Settings.audit_log_path
    (optional, opt-in for a CLI invocation) -- that field's own docstring
    already commits to this: "a future FastAPI server (Step 5) always
    configures a real path." A server run with no audit trail configured
    is a configuration error, not a silently degraded run."""
    redaction_benchmarks_path: Path = Path("tests/fixtures/redaction_benchmarks.json")
    max_quarantine_rate: float = 0.5
    rate_limit_requests_per_minute: int = 60
    """Applied only to the trigger endpoint (api/rate_limit.py) -- the one
    endpoint that spends real resources per call. In-process and
    per-instance: PHASE_6_PLAN.md section 6.5 decision 2 states this
    explicitly rather than leaving it implicit -- behind a load balancer
    with N instances, the effective ceiling is N times this number, and
    an ingress-level limiter is the correct control this codebase does not
    implement (see docs/adr/0034 and the Step 8 runbook)."""

    @model_validator(mode="after")
    def _validate_domains_root(self) -> ApiSettings:
        if not self.domains_root.is_dir():
            raise ValueError(f"domains_root {self.domains_root} does not exist")
        return self

    @model_validator(mode="after")
    def _validate_jobs_root(self) -> ApiSettings:
        if not self.jobs_root.is_dir():
            raise ValueError(f"jobs_root {self.jobs_root} does not exist")
        return self

    @model_validator(mode="after")
    def _validate_audit_log_path(self) -> ApiSettings:
        resolved = self.audit_log_path.resolve()
        if not resolved.parent.is_dir():
            raise ValueError(
                f"audit_log_path {self.audit_log_path}'s parent directory does not exist"
            )
        object.__setattr__(self, "audit_log_path", resolved)
        return self

    @model_validator(mode="after")
    def _validate_max_quarantine_rate(self) -> ApiSettings:
        if not (0.0 <= self.max_quarantine_rate <= 1.0):
            raise ValueError(
                f"max_quarantine_rate {self.max_quarantine_rate} must be between 0.0 and 1.0"
            )
        return self

    @model_validator(mode="after")
    def _validate_rate_limit(self) -> ApiSettings:
        if self.rate_limit_requests_per_minute <= 0:
            raise ValueError("rate_limit_requests_per_minute must be positive")
        return self


def resolve_api_settings() -> ApiSettings:
    """Reads PRIVACY_ENGINE_API_* environment variables for every
    ApiSettings field (uppercased field name), constructs and validates
    the model, and raises ConfigurationError (naming the offending key,
    never a raw pydantic.ValidationError) on any failure -- config.loader.
    resolve_settings()'s own error-translation discipline, applied here
    since a server that cannot resolve its own configuration must fail
    loudly at startup, before it binds a port."""
    values: dict[str, str] = {}
    for field_name in ApiSettings.model_fields:
        env_var = f"{_ENV_PREFIX}{field_name.upper()}"
        if env_var in os.environ:
            values[field_name] = os.environ[env_var]
    try:
        return ApiSettings(**values)
    except ValidationError as exc:
        first = exc.errors()[0]
        key = ".".join(str(part) for part in first["loc"]) or "<api settings>"
        raise ConfigurationError(key=key, reason=first["msg"]) from exc
