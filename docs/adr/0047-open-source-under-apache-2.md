# 0047 — Release as open source under Apache-2.0

## Context

ADR 0046 chose a proprietary license on the assumption that the engine would be
sold. The project is now to be published as open source.

## Decision

License the project under Apache-2.0. This supersedes Decision 1 of ADR 0046;
its version-number and release-workflow decisions still stand.

## Alternatives

- **MIT** — shorter, with no explicit patent grant.
- **AGPL-3.0** — requires operators of modified network services to share
  changes, at the cost of adoption.

## Consequences

Others may use, modify and redistribute the code, including commercially.
Dependencies keep their own licenses; see `THIRD_PARTY_NOTICES.md`.
