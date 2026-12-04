# Changelog

## 1.0.0 (not yet tagged)

First open-source release, under Apache-2.0.

- Classification and transformation rules defined in YAML domain packs.
- Suppression, keyed pseudonymisation, generalisation, free-text redaction and optional
  reversible encryption.
- Disclosure-risk checks, a release gate and a run manifest.
- CLI, HTTP API, read-only dashboard and Docker image.
- Example packs: insurance, HR, healthcare, Indian customer data.
- The run manifest records why each column was removed
  (`columns_suppressed_reasons`).
- Dependencies updated for known vulnerabilities; the Docker image ships without pip.

Known limits are listed in the [README](README.md#what-it-does-not-do) and
[security considerations](README.md#security-considerations).
