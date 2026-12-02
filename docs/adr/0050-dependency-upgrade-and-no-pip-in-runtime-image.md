# 0050: Upgrade vulnerable dependencies and ship the image without pip

## Context

The image scan in CI (docs/adr/0036) failed on fixable HIGH and CRITICAL findings in
Python packages. Two were held back by caps: `presidio-anonymizer` 2.2.364 required
`cryptography` below 49, and `streamlit` 1.62.0 required `pillow` below 13. Newer
releases of both lift the cap. One finding, `setuptools` 70.3.0, did not match the
lockfile; pip's own vendored software bill of materials lists that version.

## Decision

- Update the lock only: `certifi`, `cryptography`, `filelock`, `pillow`,
  `presidio-analyzer`, `presidio-anonymizer`, `streamlit`, `urllib3`.
- Uninstall pip from the runtime virtual environment. The service installs nothing at
  run time. The test-only image stage restores it with `ensurepip`.
- Add no scan exceptions.

## Alternatives

- Listing the findings in `.trivyignore`: rejected, because fixed versions exist.
- Upgrading pip: does not control which versions pip vendors.

## Consequences

- With `presidio-analyzer` 2.2.366 the regenerated `redaction_benchmarks.json` was
  byte-identical to the previous one.
- The benchmark lookup key does not include the Presidio version (model, model version,
  threshold and recognizer set only). **After any Presidio upgrade, rerun
  `scripts/sweep_redaction_thresholds.py` and compare**; startup will not notice.
- Anyone extending the runtime image must run `python -m ensurepip` before using pip.
