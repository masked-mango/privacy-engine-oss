# 0051: Record why each column was suppressed

## Context

`ColumnOutcome` is built only for released columns, so the resolution behind a removed
column was computed and discarded. A column nothing recognised looked the same in the
manifest as one the policy removes on purpose (issue 1).

## Decision

Add `columns_suppressed_reasons` (column name to reason) to the manifest. The reason is
the winning resolution, except:

- `output_allowlist` for an allowlist drop. The resolution names the rule that would
  otherwise have applied, perhaps a pseudonymisation, which would mislead an auditor.
- `unknown_dtype_guard` for a type the engine cannot interpret.

`PIPELINE_VERSION` stays `"5"`. The change only adds a field with an empty default, so
earlier manifests still load. An empty mapping beside a non-empty `columns_suppressed`
means the manifest predates this field.

## Alternatives

- `ColumnOutcome` entries for removed columns: changes the meaning of `columns`.
- Bumping the version, as earlier phases did when adding fields: not needed to read
  either shape. A consumer that rejects unknown fields would need updating regardless.
