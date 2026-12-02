# 0049 — Indian free text: recognisers measured, redaction not enabled

## Context

The `india_customer` pack removes notes columns. Redacting them instead needs
recognisers for Indian identifiers and a language model that finds Indian names.

## Decision

Add recognisers for Aadhaar, PAN and mobile numbers, a synthetic labelled corpus
(`scripts/generate_redaction_corpus_india.py`) and benchmark entries. **Keep notes
columns removed.**

Pass marks were fixed before measuring, matching the insurance pack: overall
recall 0.85, `PERSON` 0.90, identifiers 0.95.

At threshold 0.4 (`en_core_web_sm` 3.8.0, 96 documents, 240 spans):

| Entity | Recall (right label) | Fully removed by any label |
|---|---|---|
| PERSON | 0.79 | 70 of 84 |
| IN_AADHAAR | 0.63 | 24 of 24 |
| IN_PAN | 1.00 | 36 of 36 |
| IN_MOBILE | 0.92 | 35 of 36 |
| EMAIL_ADDRESS | 1.00 | 12 of 12 |
| Overall | 0.73 | |

"Fully removed" means every letter and digit of the value was redacted. Reproduce
it with `scripts/report_india_redaction.py`.

Names and the overall figure miss their marks, so redaction stays off.

- Dotted Aadhaar numbers were removed under other labels; mobiles written 3-3-4
  are the mobile misses. The patterns were **not** adjusted to fit this corpus.
- Patterns match shape, not issuing rules, so they also remove unrelated numbers.
- Templated sentences overstate real-world performance.

## Consequences

A pack that enables redaction with these recognisers and declares those floors is
refused at startup. Revisit with a model that handles Indian names, measured on
held-out text.
