"""Dashboard server settings -- PHASE_7_PLAN.md section 2.2/2.3.

Deliberately narrow: two paths in, nothing else -- a manifest root and the
audit log. Mirrors api/settings.py's env-only, resolve-once-at-startup,
fail-loudly discipline -- no --config YAML layer, since a dashboard
process has no per-invocation CLI flags to justify one, the identical
reasoning api/settings.py's own docstring already states for the API
server.

This model has none of a run's other artefact-path fields -- not merely
unset, but structurally absent, because the dashboard must never construct
one (PHASE_7_PLAN.md section 2.2: "the dashboard is configured with ONLY a
manifest root and an audit log path. It never receives the raw output,
raw input, or a quarantine location, and cannot construct one.")  # noqa: dashboard-boundary

Deliberately NO bind-host field here either -- see dashboard/auth.py's
docstring for why a second, custom bind-host setting would itself be the
footgun this module exists to avoid.
"""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from privacy_engine.core.errors import ConfigurationError

_ENV_PREFIX = "PRIVACY_ENGINE_DASHBOARD_"


class DashboardSettings(BaseModel):
    model_config = ConfigDict(frozen=True)

    manifests_root: Path
    """A directory of *.manifest.json files (manifest.py's own
    write_manifest_atomically() output) -- read, never written."""
    audit_log_path: Path
    """observability/audit.py's append-only JSONL log -- read, never
    written."""

    @model_validator(mode="after")
    def _validate_manifests_root(self) -> DashboardSettings:
        if not self.manifests_root.is_dir():
            raise ValueError(f"manifests_root {self.manifests_root} does not exist")
        return self

    @model_validator(mode="after")
    def _validate_audit_log_path(self) -> DashboardSettings:
        resolved = self.audit_log_path.resolve()
        if not resolved.parent.is_dir():
            raise ValueError(
                f"audit_log_path {self.audit_log_path}'s parent directory does not exist"
            )
        object.__setattr__(self, "audit_log_path", resolved)
        return self


def resolve_dashboard_settings() -> DashboardSettings:
    """Reads PRIVACY_ENGINE_DASHBOARD_* environment variables for every
    DashboardSettings field, constructs and validates the model, and
    raises ConfigurationError (naming the offending key, never a raw
    pydantic.ValidationError) on any failure -- api/settings.py's
    resolve_api_settings() pattern, applied here."""
    values: dict[str, str] = {}
    for field_name in DashboardSettings.model_fields:
        env_var = f"{_ENV_PREFIX}{field_name.upper()}"
        if env_var in os.environ:
            values[field_name] = os.environ[env_var]
    try:
        return DashboardSettings(**values)
    except ValidationError as exc:
        first = exc.errors()[0]
        key = ".".join(str(part) for part in first["loc"]) or "<dashboard settings>"
        raise ConfigurationError(key=key, reason=first["msg"]) from exc
