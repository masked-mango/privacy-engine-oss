#!/usr/bin/env python3
"""Phase 5 spike: establish Vault transit behaviour experimentally.

Answers the seven questions in PHASE_5_PLAN.md section 3.1 and writes
docs/spikes/0001-vault-key-destruction.md with REAL pasted output --
never a summary. The erasure architecture decision (PHASE_5_PLAN.md
section 2) is gated on this document.

This is spike code, not engine code. It lives in scripts/, imports
nothing from privacy_engine, and ships nothing to production. It is
committed so the evidence document is regenerable rather than a
one-off transcript someone pasted from a terminal.

Usage:
    vault server -dev -dev-root-token-id=dev-only-not-a-secret &
    export VAULT_ADDR=http://127.0.0.1:8200
    export VAULT_TOKEN=dev-only-not-a-secret
    python scripts/spike_vault_key_destruction.py
    python scripts/spike_vault_key_destruction.py --cardinality 1000

Never run against a Vault holding real key material: it creates,
rotates, trims and deletes keys.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import time
import traceback
from pathlib import Path
from typing import Any

try:
    import hvac
except ImportError:  # pragma: no cover - spike script
    sys.exit("hvac is not installed. `poetry add --group dev hvac` first.")

# Obviously-fake test material, per CLAUDE.md section 11.
KEY_PREFIX = "spike-not-a-real-key"
PLAINTEXT = b"subject-0001-test-value-not-real-data"
CONTEXT_A = b"subject-0001"
CONTEXT_B = b"subject-0002"

REPORT_PATH = Path("docs/spikes/0001-vault-key-destruction.md")


class Recorder:
    """Collects (step, request, raw response) triples so the report can
    paste real output rather than a paraphrase of it."""

    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    def record(self, step: str, request: str, response: Any, note: str = "") -> Any:
        self.entries.append(
            {
                "step": step,
                "request": request,
                "response": _render(response),
                "note": note,
            }
        )
        return response

    def record_error(self, step: str, request: str, exc: BaseException, note: str = "") -> None:
        self.entries.append(
            {
                "step": step,
                "request": request,
                "response": f"{type(exc).__name__}: {exc}",
                "note": note,
                "raised": True,
            }
        )


def _render(value: Any) -> str:
    if isinstance(value, dict | list):
        return json.dumps(value, indent=2, sort_keys=True, default=str)
    return str(value)


def _b64(raw: bytes) -> str:
    import base64

    return base64.b64encode(raw).decode()


def _client() -> hvac.Client:
    addr = os.environ.get("VAULT_ADDR")
    token = os.environ.get("VAULT_TOKEN")
    # Fail loudly on a missing required input -- CLAUDE.md rule 3's stance,
    # applied to a script. Never a default, never a guess.
    if not addr:
        sys.exit("VAULT_ADDR is not set.")
    if not token:
        sys.exit("VAULT_TOKEN is not set.")
    client = hvac.Client(url=addr, token=token)
    if not client.is_authenticated():
        sys.exit(f"Not authenticated to Vault at {addr}. (Token value never printed.)")
    return client


# --------------------------------------------------------------------------
# Experiments -- one function per question in PHASE_5_PLAN.md section 3.1
# --------------------------------------------------------------------------


def q1_convergent_key(c: hvac.Client, rec: Recorder, key: str) -> None:
    """Q1. Create a convergent key and read the setting back."""
    rec.record(
        "Q1a create key (convergent, derived)",
        f"POST transit/keys/{key}  convergent_encryption=true derived=true",
        c.secrets.transit.create_key(name=key, convergent_encryption=True, derived=True),
    )
    read = c.secrets.transit.read_key(name=key)
    rec.record(
        "Q1b read key config back",
        f"GET transit/keys/{key}",
        read,
        note=(
            "CHECK: convergent_encryption_version must be 3. Versions 1 and 2 are "
            "vulnerable to offline plaintext-confirmation attacks. If this is not 3, "
            "PHASE_5_PLAN.md section 3.2 branch 4 fires."
        ),
    )


def q2_q3_determinism(c: hvac.Client, rec: Recorder, key: str) -> str:
    """Q2. Same plaintext + same context twice. Q3. Different context."""
    ct1 = c.secrets.transit.encrypt_data(
        name=key, plaintext=_b64(PLAINTEXT), context=_b64(CONTEXT_A)
    )["data"]["ciphertext"]
    ct2 = c.secrets.transit.encrypt_data(
        name=key, plaintext=_b64(PLAINTEXT), context=_b64(CONTEXT_A)
    )["data"]["ciphertext"]
    rec.record(
        "Q2 same plaintext + same context, encrypted twice",
        f"POST transit/encrypt/{key} (x2, identical inputs)",
        {"ciphertext_1": ct1, "ciphertext_2": ct2, "identical": ct1 == ct2},
        note=(
            "CHECK: identical must be true. CLAUDE.md section 4 requires "
            "byte-identical output for identical input. If false, transit cannot "
            "meet the determinism contract and section 3.2 branch 4 fires."
        ),
    )

    ct3 = c.secrets.transit.encrypt_data(
        name=key, plaintext=_b64(PLAINTEXT), context=_b64(CONTEXT_B)
    )["data"]["ciphertext"]
    rec.record(
        "Q3 same plaintext, different context",
        f"POST transit/encrypt/{key} context=<subject-0002>",
        {"ciphertext_context_a": ct1, "ciphertext_context_b": ct3, "differ": ct1 != ct3},
        note="CHECK: differ must be true, or context does not actually separate subjects.",
    )
    return ct1


def q4_rotation(c: hvac.Client, rec: Recorder, key: str, old_ct: str) -> str:
    """Q4. Rotate; confirm new version used and old ciphertext still decrypts."""
    rec.record(
        "Q4a rotate", f"POST transit/keys/{key}/rotate", c.secrets.transit.rotate_key(name=key)
    )
    rec.record(
        "Q4b read key after rotate", f"GET transit/keys/{key}", c.secrets.transit.read_key(name=key)
    )

    new_ct = c.secrets.transit.encrypt_data(
        name=key, plaintext=_b64(PLAINTEXT), context=_b64(CONTEXT_A)
    )["data"]["ciphertext"]
    rec.record(
        "Q4c encrypt after rotate",
        f"POST transit/encrypt/{key}",
        {"old_v1_ciphertext": old_ct, "new_ciphertext": new_ct},
        note="CHECK: new ciphertext should carry a higher vault:vN: prefix.",
    )

    try:
        out = c.secrets.transit.decrypt_data(name=key, ciphertext=old_ct, context=_b64(CONTEXT_A))
        rec.record(
            "Q4d decrypt v1 ciphertext after rotation",
            f"POST transit/decrypt/{key}",
            {"decrypted_matches_original": out["data"]["plaintext"] == _b64(PLAINTEXT)},
            note="CHECK: should be true -- the key ring keeps old versions decryptable.",
        )
    except Exception as exc:
        rec.record_error(
            "Q4d decrypt v1 ciphertext after rotation", f"POST transit/decrypt/{key}", exc
        )
    return new_ct


def q6_min_decryption_version(c: hvac.Client, rec: Recorder, key: str, v1_ct: str) -> None:
    """Q6. Is min_decryption_version an API refusal or material destruction?

    THIS IS THE DISTINCTION THAT DECIDES THE ERASURE CLAIM. If raising the
    floor merely refuses at the API and lowering it restores decryption, the
    key material still exists and NO cryptographic-erasure claim can be made
    from it. Run before the trim so the two mechanisms are not conflated.
    """
    rec.record(
        "Q6a raise min_decryption_version to 2",
        f"POST transit/keys/{key}/config min_decryption_version=2",
        c.secrets.transit.update_key_configuration(name=key, min_decryption_version=2),
    )
    try:
        c.secrets.transit.decrypt_data(name=key, ciphertext=v1_ct, context=_b64(CONTEXT_A))
        rec.record(
            "Q6b decrypt v1 with floor raised",
            f"POST transit/decrypt/{key}",
            "SUCCEEDED (unexpected)",
            note="Decryption below the floor succeeded -- investigate.",
        )
    except Exception as exc:
        rec.record_error(
            "Q6b decrypt v1 with floor raised",
            f"POST transit/decrypt/{key}",
            exc,
            note="Expected: refused.",
        )

    rec.record(
        "Q6c LOWER min_decryption_version back to 1",
        f"POST transit/keys/{key}/config min_decryption_version=1",
        c.secrets.transit.update_key_configuration(name=key, min_decryption_version=1),
    )
    try:
        out = c.secrets.transit.decrypt_data(name=key, ciphertext=v1_ct, context=_b64(CONTEXT_A))
        rec.record(
            "Q6d decrypt v1 after lowering the floor again",
            f"POST transit/decrypt/{key}",
            {"decrypted_matches_original": out["data"]["plaintext"] == _b64(PLAINTEXT)},
            note=(
                "DECISIVE: if this succeeds, min_decryption_version is an ACCESS "
                "CONTROL, not erasure. The key material survived. No cryptographic "
                "erasure claim may rest on it -- PHASE_5_PLAN.md section 3.2 branch 3."
            ),
        )
    except Exception as exc:
        rec.record_error(
            "Q6d decrypt v1 after lowering the floor again", f"POST transit/decrypt/{key}", exc
        )


def q5_destroy_version(c: hvac.Client, rec: Recorder, key: str, v1_ct: str) -> None:
    """Q5. Actually destroy old key material (trim) and test decryptability.

    In transit, `trim` -- not min_decryption_version -- is what removes key
    material. Whether it is genuinely irrecoverable is what this establishes.
    """
    # Verified against a real dev Vault (`vault path-help
    # transit/keys/<name>/trim` and `.../config`), and every constraint
    # below is enforced server-side, not documented in one place:
    #   - min_available_version is a /trim-ONLY parameter -- hvac's typed
    #     update_key_configuration() has no such kwarg (it only POSTs to
    #     /config), so /trim is called via the raw c.write() fallback.
    #   - /trim refuses to run while EITHER min_encryption_version or
    #     min_decryption_version is 0.
    #   - min_encryption_version must be 0 OR strictly greater than
    #     min_decryption_version (hvac validates this client-side).
    #   - min_available_version (here, 2) cannot exceed min_decryption_
    #     version, so min_decryption_version must be raised to 2 too --
    #     Q6c above left it back at 1.
    #   - min_encryption_version cannot exceed latest_version, so with
    #     min_decryption_version=2 and min_encryption_version needing to
    #     exceed it, one more rotation is required first (Q4 only
    #     rotated once, giving latest_version=2; trim needs 3).
    rec.record(
        "Q5a0 rotate again so latest_version=3 (needed for the version math below)",
        f"POST transit/keys/{key}/rotate",
        c.secrets.transit.rotate_key(name=key),
    )
    rec.record(
        "Q5a1 raise min_decryption_version to 2 (>= the version being trimmed)",
        f"POST transit/keys/{key}/config min_decryption_version=2",
        c.secrets.transit.update_key_configuration(name=key, min_decryption_version=2),
    )
    rec.record(
        "Q5a2 set min_encryption_version=3 (required before trim, > min_decryption_version)",
        f"POST transit/keys/{key}/config min_encryption_version=3",
        c.secrets.transit.update_key_configuration(name=key, min_encryption_version=3),
    )
    try:
        resp = c.write(f"transit/keys/{key}/trim", min_available_version=2)
        rec.record("Q5b trim key versions below 2", f"POST transit/keys/{key}/trim", resp)
    except Exception as exc:
        rec.record_error("Q5b trim key versions below 2", f"POST transit/keys/{key}/trim", exc)

    rec.record(
        "Q5c read key after trim", f"GET transit/keys/{key}", c.secrets.transit.read_key(name=key)
    )

    try:
        c.secrets.transit.decrypt_data(name=key, ciphertext=v1_ct, context=_b64(CONTEXT_A))
        rec.record(
            "Q5d decrypt v1 ciphertext after trim",
            f"POST transit/decrypt/{key}",
            "SUCCEEDED -- key material survived the trim",
            note="If this succeeds, trim is not erasure either. Branch 3 fires.",
        )
    except Exception as exc:
        rec.record_error(
            "Q5d decrypt v1 ciphertext after trim",
            f"POST transit/decrypt/{key}",
            exc,
            note=(
                "DECISIVE: refusal here, plus an attempt to restore the floor below, "
                "is the evidence for a cryptographic-erasure claim."
            ),
        )

    try:
        c.secrets.transit.update_key_configuration(name=key, min_decryption_version=1)
        rec.record(
            "Q5e try to lower the floor back to 1 AFTER trim",
            f"POST transit/keys/{key}/config min_decryption_version=1",
            "ACCEPTED",
            note="Then re-attempt decrypt below to see whether material really went.",
        )
        try:
            c.secrets.transit.decrypt_data(name=key, ciphertext=v1_ct, context=_b64(CONTEXT_A))
            rec.record(
                "Q5f decrypt after re-lowering floor",
                "POST transit/decrypt",
                "SUCCEEDED -- NOT erased",
            )
        except Exception as exc2:
            rec.record_error(
                "Q5f decrypt after re-lowering floor",
                "POST transit/decrypt",
                exc2,
                note="Material is gone: trim is irreversible. Branch 1 or 2 fires.",
            )
    except Exception as exc:
        rec.record_error("Q5e try to lower the floor back to 1 AFTER trim", "POST config", exc)


def q5b_blast_radius(c: hvac.Client, rec: Recorder, key: str) -> None:
    """Q5 (second half). Does destruction hit only that version, or others?"""
    ct_v2 = c.secrets.transit.encrypt_data(
        name=key, plaintext=_b64(PLAINTEXT), context=_b64(CONTEXT_B)
    )["data"]["ciphertext"]
    try:
        out = c.secrets.transit.decrypt_data(name=key, ciphertext=ct_v2, context=_b64(CONTEXT_B))
        rec.record(
            "Q5g blast radius: another subject on a surviving version",
            f"POST transit/decrypt/{key}",
            {"still_decryptable": out["data"]["plaintext"] == _b64(PLAINTEXT)},
            note=(
                "CHECK: must be true. If a trim killed unrelated subjects on surviving "
                "versions, shared keys are unusable for per-subject erasure."
            ),
        )
    except Exception as exc:
        rec.record_error("Q5g blast radius", f"POST transit/decrypt/{key}", exc)


def q7_cardinality(c: hvac.Client, rec: Recorder, n: int) -> None:
    """Q7. Is one key per data subject feasible? Feeds the crypto-shredding option."""
    names = [f"{KEY_PREFIX}-card-{i:06d}" for i in range(n)]
    started = time.monotonic()
    failures = 0
    for name in names:
        try:
            c.secrets.transit.create_key(name=name, convergent_encryption=True, derived=True)
        except Exception:
            failures += 1
    create_elapsed = time.monotonic() - started

    list_started = time.monotonic()
    try:
        listed = c.secrets.transit.list_keys()
        listed_count = len(listed["data"]["keys"])
    except Exception as exc:
        listed_count = f"list failed: {exc}"
    list_elapsed = time.monotonic() - list_started

    rec.record(
        f"Q7 key cardinality at n={n}",
        f"POST transit/keys/<name> x{n}, then LIST transit/keys",
        {
            "keys_requested": n,
            "create_failures": failures,
            "create_seconds_total": round(create_elapsed, 2),
            "create_ms_per_key": round(create_elapsed * 1000 / max(n, 1), 2),
            "list_seconds": round(list_elapsed, 3),
            "list_returned": listed_count,
        },
        note=(
            "Feeds PHASE_5_PLAN.md section 2.2 (crypto-shredding). Extrapolate to the "
            "real subject count before treating per-subject keys as viable."
        ),
    )

    for name in names:
        try:
            c.secrets.transit.update_key_configuration(name=name, deletion_allowed=True)
            c.secrets.transit.delete_key(name=name)
        except Exception:
            pass


# --------------------------------------------------------------------------


def render_report(rec: Recorder, vault_version: str, key: str, cardinality: int | None) -> str:
    stamp = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    lines = [
        "# Spike 0001 — Vault transit: determinism, rotation, and key destruction",
        "",
        "> **Generated by `scripts/spike_vault_key_destruction.py`. Do not hand-edit.**",
        "> Every block below is real output from a live Vault. Regenerate rather than",
        "> amend. Cited by ADR 0025; gates `PHASE_5_PLAN.md` section 2.",
        "",
        f"- Generated: `{stamp}`",
        f"- Vault version: `{vault_version}`",
        f"- Test key: `{key}`",
        f"- Cardinality test: {'n=' + str(cardinality) if cardinality else 'skipped'}",
        "",
        "## Findings to fill in after reading the output",
        "",
        "Answer these in prose, then map to `PHASE_5_PLAN.md` section 3.2's branches:",
        "",
        "1. Convergent encryption version: ____ (must be 3)",
        "2. Deterministic for same plaintext+context: ____",
        "3. Context separates subjects: ____",
        "4. Old ciphertext decryptable after rotation: ____",
        "5. `min_decryption_version` is access control or destruction: ____",
        "6. `trim` makes ciphertext permanently undecryptable: ____",
        "7. Destruction blast radius (only that version?): ____",
        "8. Per-subject key cardinality viable: ____",
        "",
        "**Selected branch from section 3.2:** ____",
        "",
        "---",
        "",
        "## Transcript",
        "",
    ]
    for i, e in enumerate(rec.entries, 1):
        lines += [
            f"### {i}. {e['step']}",
            "",
            f"**Request:** `{e['request']}`",
            "",
            "```",
            e["response"],
            "```",
            "",
        ]
        if e.get("note"):
            lines += [f"> {e['note']}", ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cardinality", type=int, default=0, help="Run Q7 with N keys (e.g. 1000).")
    ap.add_argument("--out", type=Path, default=REPORT_PATH)
    args = ap.parse_args()

    c = _client()
    rec = Recorder()
    key = f"{KEY_PREFIX}-{int(time.time())}"

    try:
        vault_version = c.sys.read_health_status(method="GET").get("version", "unknown")
    except Exception:
        vault_version = "unknown"

    try:
        q1_convergent_key(c, rec, key)
        v1_ct = q2_q3_determinism(c, rec, key)
        q4_rotation(c, rec, key, v1_ct)
        q6_min_decryption_version(c, rec, key, v1_ct)  # access control, before destruction
        q5_destroy_version(c, rec, key, v1_ct)
        q5b_blast_radius(c, rec, key)
        if args.cardinality:
            q7_cardinality(c, rec, args.cardinality)
    except Exception:
        rec.record("FATAL", "spike aborted", traceback.format_exc())

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render_report(rec, vault_version, key, args.cardinality or None))
    print(f"Wrote {args.out} ({len(rec.entries)} recorded steps).")
    print("Read it, fill in the Findings section, then lock PHASE_5_PLAN.md section 2.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
