# Using Privacy Engine in a DPDP programme

How this tool can support work under India's Digital Personal Data Protection (DPDP)
Act, 2023, and where it cannot.

> **This is not legal advice, and using this tool does not make anyone compliant.**
> Obligations fall on organisations, not libraries. Nothing here has had legal review.

## Sources and their limits

- **Act:** section references below were checked against
  [this copy of the Act](https://prsindia.org/files/bills_acts/bills_parliament/2023/Digital_Personal_Data_Protection_Act,_2023.pdf)
  (checked December 2026).
- **Rules:** the DPDP Rules, 2025 were read only on a third-party site
  ([Rule 1](https://dpdpa.com/dpdparules/rule1.html),
  [Rule 6](https://dpdpa.com/dpdparules/rule6.html)), **not** checked against the Gazette.
- **Timing:** that site's Rule 1 starts most obligations 18 months after publication.
  Estimated from a November 2025 publication, that is about May 2027. Confirm the date
  and any later amendment.

## Three things to understand first

1. **Output is still personal data.** The Act defines personal data as data about an
   individual "who is identifiable by or in relation to such data" (section 2(t)). A
   keyed token can be linked back by whoever holds the key. Treat output as personal
   data unless your counsel concludes otherwise for a specific release.
2. **The Act's text has no anonymisation shortcut.** A search of the copy above found no
   mention of anonymisation or pseudonymisation. A low risk score from this tool is a
   measurement, not a legal status.
3. **Running the tool is itself processing** (section 2(x)). You need a lawful basis for
   it, and the raw input stays your responsibility.

## Where the tool can help

| Obligation | What the tool provides | What it does not do |
|---|---|---|
| Reasonable security safeguards (s. 8(5)). Rule 6(1)(a) names encryption, obfuscation, masking and virtual tokens | Removal, keyed tokens, generalisation; optional reversible encryption through your own Vault or OpenBao | Encrypt input or output files, provide TLS, secure your keys or servers |
| Technical and organisational measures (s. 8(4)) | Rules kept as versioned files; a release gate that withholds high-risk output | Decide your policy, or approve it |
| Showing what was done | A manifest per run: rule matched, action, counts, risk scores, gate decision, any override and who made it | Record why you were allowed to process the data |
| Logs and monitoring (Rule 6(1)(c), (e)) | An append-only run log when you set an audit log path | Monitor access to your systems, or manage how long logs are kept |
| Using less data (supports purpose limits) | `output_allowlist` releases only named columns | Decide what a purpose needs |
| Erasure (ss. 8(7), 12) | For `reversible_encrypt` fields only: `erase-subject` destroys that person's key | Delete source records, copies, files already shared, or tokens made by `pseudonymise` |
| Access requests (s. 11) | `detokenise`, for `reversible_encrypt` values you already hold | Find a person's data, or produce the summary s. 11 describes |

## What stays entirely with you

None of these is addressed by this tool:

- Notice and consent, or another permitted ground (ss. 4 to 7)
- Accuracy where data drives decisions or is disclosed (s. 8(3))
- Contracts with processors (s. 8(2))
- Breach notification to the Board and affected people (s. 8(6))
- Retention limits and erasure across your systems (s. 8(7))
- Publishing a contact and handling grievances (ss. 8(9), 8(10), 13)
- Correction and nomination requests (ss. 12, 14)
- Children: verifiable parental consent, and no tracking or targeted advertising (s. 9)
- Duties of a Significant Data Fiduciary (s. 10)
- Transfers outside India (s. 16)

## Research and statistical use

Section 17(2)(b) exempts processing needed for research, archiving or statistical
purposes only if the data is not used to take a decision specific to an individual
**and** the processing follows prescribed standards. Masking data with this tool does
not by itself meet either condition.

## Known gaps for Indian data

- Free-text redaction is not safe enough to enable: names were missed too often
  ([ADR 0049](../adr/0049-india-free-text-not-enabled.md)). The example pack removes
  notes columns.
- Identifiers are recognised by column name. A column the taxonomy does not know is
  removed, but a wrongly named one can be treated wrongly. Check `classify` output.
- No Aadhaar checksum or PAN format validation of column values.
- The example pack covers a few identifiers, not voter ID, passport, driving licence,
  UPI IDs or bank account numbers.

## Keep evidence for a run

```bash
export PRIVACY_ENGINE_HMAC_KEY__INDIA_CUSTOMER="$(openssl rand -hex 32)"
poetry run privacy-engine generate-synthetic --domain-pack india_customer --output-path /tmp/india.csv
poetry run privacy-engine run --input-path /tmp/india.csv --domain-pack india_customer \
  --output-path /tmp/india_safe.parquet --reference-date 2026-12-02 \
  --audit-log-path /tmp/audit.jsonl
```

This writes `/tmp/india_safe.parquet`, its `.manifest.json`, and one line in
`/tmp/audit.jsonl`. The key above is for a trial: in real use, keep it in a secret
manager, restrict who can read it, and keep the manifest and log somewhere they cannot be
quietly edited.

## Questions to answer before relying on a release

- What lawful ground covers this processing and this disclosure?
- Who receives the output, and what else do they hold that could re-identify people?
- Who can use the key, and what happens if it leaks?
- Is every column correctly classified?
- Have you read each risk check, not only the total? One high check can be
  [averaged away](../../README.md#what-the-score-does-not-tell-you).
- Does any direct identifier leave unchanged? (`direct_identifiers_released` in the
  manifest; it is recorded but not scored.)
- Who approved this policy version, and when is it reviewed?
