# 0001 — Domain-agnostic core, enforced mechanically

## Context

CLAUDE.md section 2 requires that no module under `src/privacy_engine/core/`
(and by extension `transforms/`, `validate/`, `io/`) contain a domain-specific
name, pattern, or threshold. Insurance is the first domain onboarded, not the
domain the engine knows about; HR and later domains must be addable via
configuration alone. This is the rule most likely to be violated by accident,
because every worked example in the design documents is insurance-shaped.

## Decision

- The canonical model (`core/models.py`: `Record`, `Field`, `Category`,
  `Classification`) uses only generic vocabulary. `Category` is a fixed,
  small enum (`direct_identifier`, `quasi_identifier`, `sensitive_attribute`,
  `free_text`, `non_sensitive`, `unclassified`) — never a domain-specific
  category name.
- All domain knowledge — field-name patterns, categories they map to, rule
  descriptions — lives in `domains/<pack>/taxonomy.yaml`, loaded as data by
  `classify/taxonomy.py`. `classify/matcher.py` and `classify/classifier.py`
  operate purely on the loaded `TaxonomyRule` objects; neither contains a
  literal domain term.
- The rule is enforced by a test, not by review discipline alone:
  `tests/architecture/test_no_domain_terms_in_core.py` greps `core/`,
  `transforms/`, `validate/`, and `io/` for a banned-term list (`policy_number`,
  `claim_id`, `salary`, `postcode`, `employee_id`, `department`, etc.) and
  fails the build on a hit. Domain terms are legal in `domains/`, in tests,
  and in docstring examples — but not in the four scanned directories.
- Proof of the rule, not just its enforcement: `domains/hr/taxonomy.yaml` is a
  second, independent pack that exercises the same underlying pattern types
  as insurance (exact-match direct identifier, exact-match quasi-identifier,
  regex-match sensitive attribute) under an unrelated vocabulary, classified
  by the exact same `TaxonomyClassifier` class with zero code differences
  (`tests/golden/test_golden_classification.py::
  test_insurance_and_hr_use_the_identical_classifier_implementation`).

## Alternatives considered

- **Review-only enforcement** (no grep test): rejected — CLAUDE.md is explicit
  that rules depending on someone noticing get violated in month three.
- **A single combined domain pack with conditional logic per domain**:
  rejected — this is exactly the anti-pattern the rule exists to prevent;
  conditionals on domain name would themselves be a domain-specific pattern
  living in code.

## Consequences

- Adding a third domain pack (healthcare, financial services) requires only
  a new `domains/<pack>/taxonomy.yaml` file — no change to `core/`,
  `classify/`, or `io/`. This is the acceptance test the roadmap specifies
  for Phase 2's domain-agnosticism proof, and Phase 0 already satisfies it
  for classification.
- The banned-term list in the architecture test must be extended whenever a
  new domain pack introduces a term that could plausibly leak into `core/`
  by accident (e.g. a healthcare pack would add `nhs_number`, `diagnosis`,
  `patient`). This is a small, ongoing maintenance cost, accepted because
  the alternative (an unbounded, unenforced rule) is worse.
