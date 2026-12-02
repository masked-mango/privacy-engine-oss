"""The resolved configuration shape for a classify run.

Settings is a plain pydantic BaseModel, deliberately NOT pydantic-settings'
BaseSettings. Automatic env-var absorption lives in exactly one place --
config.loader.resolve_settings() -- so there is no second, implicit
resolution path that could silently reintroduce environment values in a
different order than the one documented there. Construct Settings only via
resolve_settings(); calling Settings(...) directly bypasses the documented
defaults -> file -> env -> CLI precedence chain.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True)

    input_path: Path
    input_format: Literal["csv", "parquet", "database"] = "csv"
    """"database" (PHASE_7_PLAN.md section 3): input_path then points at a
    structured database-source config file (io/sources/_database_config.py),
    never a data file itself -- the same "a path the user provides fully
    describes the input" contract input_path already has, extended to a
    connection description rather than a table dump."""
    domain_pack: str
    domains_root: Path = Path("domains")
    log_level: str = "INFO"

    # Phase 1 fields -- the `run` command. `k`, `quasi_id_rules`, and
    # `strategy` deliberately stay OUT of Settings: they are domain-pack-
    # owned policy data in transform_config.yaml, not engine-operational
    # config. `reference_date` also stays out: it is resolved once in
    # cli.py from `--reference-date` or the system clock, a CLI-only value
    # that would go stale if baked into a --config file.
    sink_format: Literal["parquet", "csv"] = "parquet"
    output_path: Path | None = None
    manifest_path: Path | None = None
    max_quarantine_rate: float = 0.5
    redaction_benchmarks_path: Path = Path("tests/fixtures/redaction_benchmarks.json")
    """The committed release artifact policy/validator.py's
    min_redaction_recall startup check consults (PHASE_4_PLAN.md section
    0.1) -- CWD-relative, matching domains_root's own convention, since a
    pack routing no rule to redact_free_text never reads this path at
    all."""
    audit_log_path: Path | None = None
    """observability/audit.py's append-only, cross-run log (PHASE_6_PLAN.md
    section 3, docs/adr/0030) -- deliberately NOT auto-derived from
    output_path the way manifest_path is: the audit log is one growing
    file shared across every run for a deployment, not a per-run artefact,
    so there is no sensible per-invocation default. None (unset) means no
    audit entry is written for this run -- opt-in for now, matching where
    Phase 6 Step 1 actually is; a future FastAPI server (Step 5) always
    configures a real path."""

    @model_validator(mode="after")
    def _validate_and_resolve_input_path(self) -> Settings:
        resolved = self.input_path.resolve()
        if not self.input_path.is_absolute():
            cwd = Path.cwd().resolve()
            if resolved != cwd and not resolved.is_relative_to(cwd):
                raise ValueError(
                    f"input_path {self.input_path} resolves outside the working directory"
                )
        if not resolved.exists():
            raise ValueError(f"input_path {self.input_path} does not exist")
        if not resolved.is_file():
            raise ValueError(f"input_path {self.input_path} is not a file")
        object.__setattr__(self, "input_path", resolved)
        return self

    @model_validator(mode="after")
    def _validate_domain_pack_exists(self) -> Settings:
        pack_dir = self.domains_root / self.domain_pack
        if not pack_dir.is_dir():
            raise ValueError(
                f"domain_pack {self.domain_pack!r} not found under {self.domains_root}"
            )
        taxonomy_file = pack_dir / "taxonomy.yaml"
        if not taxonomy_file.is_file():
            raise ValueError(
                f"taxonomy.yaml not found for domain_pack {self.domain_pack!r} "
                f"at {taxonomy_file}"
            )
        return self

    @model_validator(mode="after")
    def _validate_output_path(self) -> Settings:
        """output_path is a write DESTINATION, unlike input_path -- the
        file itself must not be required to pre-exist, but its parent
        directory must, so a typo doesn't silently write nowhere."""
        if self.output_path is None:
            return self
        resolved = self.output_path.resolve()
        if not resolved.parent.is_dir():
            raise ValueError(f"output_path {self.output_path}'s parent directory does not exist")
        object.__setattr__(self, "output_path", resolved)
        return self

    @model_validator(mode="after")
    def _default_manifest_path(self) -> Settings:
        """Defaults to <output_path>.manifest.json when output_path is set
        and manifest_path was not explicitly given."""
        if self.manifest_path is None and self.output_path is not None:
            default = self.output_path.with_name(self.output_path.name + ".manifest.json")
            object.__setattr__(self, "manifest_path", default)
        elif self.manifest_path is not None:
            resolved = self.manifest_path.resolve()
            if not resolved.parent.is_dir():
                raise ValueError(
                    f"manifest_path {self.manifest_path}'s parent directory does not exist"
                )
            object.__setattr__(self, "manifest_path", resolved)
        return self

    @model_validator(mode="after")
    def _validate_audit_log_path(self) -> Settings:
        """Same "parent must exist, file need not" contract as output_path/
        manifest_path -- catches a typo at config-resolution time, before
        a run starts, rather than only much later at the actual write
        (observability/audit.py's own mkdir(parents=True) would otherwise
        silently create an unintended directory tree)."""
        if self.audit_log_path is None:
            return self
        resolved = self.audit_log_path.resolve()
        if not resolved.parent.is_dir():
            raise ValueError(
                f"audit_log_path {self.audit_log_path}'s parent directory does not exist"
            )
        object.__setattr__(self, "audit_log_path", resolved)
        return self

    @model_validator(mode="after")
    def _validate_max_quarantine_rate(self) -> Settings:
        if not (0.0 <= self.max_quarantine_rate <= 1.0):
            raise ValueError(
                f"max_quarantine_rate must be in [0, 1], got {self.max_quarantine_rate}"
            )
        return self
