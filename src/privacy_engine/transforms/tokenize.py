"""reversible_encrypt -- per-subject Vault transit encryption (docs/adr/
0025, docs/adr/0026, docs/adr/0027). Filename stays tokenize.py per
CLAUDE.md section 5's reserved layout (the business capability is
reversible pseudonymisation for DSAR/erasure); the action name is
reversible_encrypt because that is the mechanism actually running --
ADR 0025's naming decision.

The third (and, per CLAUDE.md section 5 as amended by docs/adr/0027,
last-documented) exception to "transforms are pure Polars expressions".
Unlike pseudonymise (row-wise because Polars has no native HMAC) and
redact_free_text (batched because Presidio needs a whole column at once),
this transform is both: network-bound like redact_free_text (there is no
Polars-native Vault client), AND its batching key is not the whole column
but a value DERIVED per row (each row's subject id selects a different
Vault key) -- so a `pl.struct` combining the subject-id column and the
target column, passed through `pl.Expr.map_batches`, is the shape that
keeps the transform inside the lazy expression graph while still letting
the callback group rows by derived key before making one Vault call per
group, not per row. Batching is mandatory, not an optimisation
(PHASE_5_PLAN.md section 1.1): a per-row round trip to Vault over 200k
rows sharing a handful of repeat subjects would be needlessly
network-bound.

**A Vault connection failure must never be caught here.** It propagates
out of the batch callback, out of map_batches, out of collect(), and
aborts the whole run with no data and no manifest (CLAUDE.md section 1
rule 5, PHASE_5_PLAN.md section 1.2) -- the existing lazy-graph
architecture gives this for free, and the one thing that would break it
is adding a try/except around a Vault call inside this module. The ONLY
condition this transform catches locally is a missing/blank subject
identifier for a given row, which is a value-level, per-row condition
(CLAUDE.md section 1 rule 5's quarantine side of the distinction) that
never reaches Vault at all -- excluded from the batch before any network
call is made, exactly like redact_free_text excludes null/empty text.
"""

from __future__ import annotations

import polars as pl

from privacy_engine.core.models import Classification
from privacy_engine.core.types import VaultClient
from privacy_engine.transforms._quarantine import quarantine_column_name
from privacy_engine.vault.erasure import ensure_subject_key
from privacy_engine.vault.subject_keys import derive_subject_key_name

_RESULT_STRUCT_DTYPE = pl.Struct({"value": pl.Utf8, "reason": pl.Utf8})
_MISSING_SUBJECT_ID_REASON = "missing_subject_id"


def _canonical_subject_id(raw: object) -> str | None:
    """None for a null or blank subject id; str() of anything else --
    mirrors transforms/pseudonymise.py's own scalar-coercion stance
    (an identifier column is sometimes stored as a numeric dtype).
    Blank-after-strip is folded into "missing", not passed through to
    derive_subject_key_name (whose own ValueError on blank input exists
    to catch a programming bug reaching it directly, not a data-quality
    condition arriving over the wire from real data)."""
    if raw is None:
        return None
    text = raw if isinstance(raw, str) else str(raw)
    return text if text.strip() else None


def _encrypt_batch(
    rows: list[dict[str, object]],
    *,
    field_name: str,
    client: VaultClient,
    naming_key: bytes,
    context: bytes,
) -> tuple[list[str | None], list[str | None]]:
    """rows are {'subject_id': object, 'value': str | None} dicts, same
    order as the input column. Returns (ciphertexts, quarantine_reasons),
    same length and order as `rows`.

    Null VALUES (not subject ids) are never sent to Vault -- null in,
    null out (CLAUDE.md section 9), same convention every other transform
    in this package follows.
    """
    ciphertexts: list[str | None] = [None] * len(rows)
    reasons: list[str | None] = [None] * len(rows)

    groups: dict[str, list[int]] = {}
    for i, row in enumerate(rows):
        value = row["value"]
        if value is None:
            continue
        subject_id = _canonical_subject_id(row["subject_id"])
        if subject_id is None:
            reasons[i] = _MISSING_SUBJECT_ID_REASON
            continue
        key_name = derive_subject_key_name(subject_id, key=naming_key)
        groups.setdefault(key_name, []).append(i)

    for key_name, indices in groups.items():
        ensure_subject_key(client, key_name=key_name)
        plaintexts = [str(rows[i]["value"]).encode("utf-8") for i in indices]
        encrypted = client.encrypt_batch(name=key_name, plaintexts=plaintexts, context=context)
        for i, ct in zip(indices, encrypted, strict=True):
            ciphertexts[i] = ct

    return ciphertexts, reasons


class ReversibleEncryptTransform:
    """config: {'client': VaultClient (injected by orchestrator.py, only
    when the pack routes something to reversible_encrypt),
    'naming_key': bytes (injected, config/keys.py's
    resolve_subject_key_naming_key), 'subject_id_column': str (injected,
    the raw pre-transform subject id sidecar orchestrator.py captures --
    never the field being encrypted itself), 'context': bytes (optional,
    defaults to the field name -- see module docstring on the
    equality-leak scope this bounds)."""

    @property
    def name(self) -> str:
        return "reversible_encrypt"

    def apply(
        self,
        data: pl.LazyFrame,
        *,
        classifications: list[Classification],
        config: dict[str, object],
    ) -> pl.LazyFrame:
        client = config["client"]
        if not isinstance(client, VaultClient):
            raise TypeError(
                f"reversible_encrypt config['client'] must be a VaultClient, got {type(client)!r}"
            )
        naming_key = config["naming_key"]
        if not isinstance(naming_key, bytes):
            raise TypeError(
                f"reversible_encrypt config['naming_key'] must be bytes, got {type(naming_key)!r}"
            )
        subject_id_column = config["subject_id_column"]
        if not isinstance(subject_id_column, str):
            raise TypeError(
                "reversible_encrypt config['subject_id_column'] must be str, "
                f"got {type(subject_id_column)!r}"
            )

        exprs: list[pl.Expr] = []
        for c in classifications:
            context_raw = config.get("context", c.field_name.encode("utf-8"))
            if not isinstance(context_raw, bytes):
                raise TypeError(
                    f"reversible_encrypt config['context'] must be bytes, got {type(context_raw)!r}"
                )
            field_context: bytes = context_raw

            def _batch_callback(
                series: pl.Series,
                *,
                field_name: str = c.field_name,
                context: bytes = field_context,
            ) -> pl.Series:
                values, reasons = _encrypt_batch(
                    series.to_list(),
                    field_name=field_name,
                    client=client,
                    naming_key=naming_key,
                    context=context,
                )
                return pl.Series(
                    [{"value": v, "reason": r} for v, r in zip(values, reasons, strict=True)],
                    dtype=_RESULT_STRUCT_DTYPE,
                )

            struct_col = f"__reversible_encrypt_struct__{c.field_name}"
            exprs.append(
                pl.struct(
                    [
                        pl.col(subject_id_column).alias("subject_id"),
                        pl.col(c.field_name).alias("value"),
                    ]
                )
                .map_batches(_batch_callback, return_dtype=_RESULT_STRUCT_DTYPE)
                .alias(struct_col)
            )
        data = data.with_columns(exprs)

        unpack_exprs: list[pl.Expr] = []
        for c in classifications:
            struct_col = f"__reversible_encrypt_struct__{c.field_name}"
            unpack_exprs.append(pl.col(struct_col).struct.field("value").alias(c.field_name))
            unpack_exprs.append(
                pl.col(struct_col)
                .struct.field("reason")
                .alias(quarantine_column_name(c.field_name))
            )
        data = data.with_columns(unpack_exprs)
        return data.drop([f"__reversible_encrypt_struct__{c.field_name}" for c in classifications])
