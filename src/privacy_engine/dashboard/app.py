"""Streamlit entrypoint -- `streamlit run src/privacy_engine/dashboard/app.py`.

Read-only privacy-ops dashboard: run history, risk scores, gate decisions,
and the audit log (PHASE_7_PLAN.md section 2). This module's only imports
from privacy_engine, outside dashboard/ itself, are manifest.py and
observability/audit.py (both reached through dashboard/data.py) --
mechanically enforced by tests/architecture/test_dashboard_boundary.py.
Never validate/, policy/, transforms/, vault/, classify/, or
orchestrator.py, and never a computed number that is not already sitting
in a manifest or an audit entry exactly as the pipeline wrote it (section
2.1: "the dashboard never recomputes, only displays").

Filter option lists (domain packs, gate decisions) below are built from
values ALREADY PRESENT on the loaded manifests -- never by importing an
enum class from validate/ or elsewhere to enumerate "every possible
value." That would be a second, harmless-looking import of exactly the
kind section 2.1 rules out.
"""

from __future__ import annotations

import streamlit as st

from privacy_engine.dashboard.auth import require_auth_if_network_exposed, token_is_valid
from privacy_engine.dashboard.data import list_manifests, read_audit_entries
from privacy_engine.dashboard.settings import resolve_dashboard_settings

st.set_page_config(page_title="Privacy Engine -- Ops Dashboard", layout="wide")

settings = resolve_dashboard_settings()
required_token = require_auth_if_network_exposed(st.get_option("server.address"))

if required_token is not None:
    supplied = st.query_params.get("token")
    if not token_is_valid(supplied, required_token=required_token):
        st.error("Unauthorized. Append `?token=<dashboard token>` to the URL.")
        st.stop()

st.title("Privacy Engine -- Ops Dashboard")
st.caption(
    "Read-only. Every number here is copied from a run manifest or the audit "
    "log, never recomputed."
)

manifests = list_manifests(settings.manifests_root)
audit_entries = read_audit_entries(settings.audit_log_path)

if not manifests:
    st.info(f"No manifests found under {settings.manifests_root}.")
    st.stop()

# --- Filters -----------------------------------------------------------------
domain_packs = sorted({m.domain_pack for m in manifests})
gate_decisions = sorted({m.gate_decision.value for m in manifests})

selected_packs = st.sidebar.multiselect("Domain pack", domain_packs, default=domain_packs)
selected_decisions = st.sidebar.multiselect("Gate decision", gate_decisions, default=gate_decisions)

filtered = [
    m
    for m in manifests
    if m.domain_pack in selected_packs and m.gate_decision.value in selected_decisions
]

# --- Summary metrics -----------------------------------------------------------
col1, col2, col3, col4 = st.columns(4)
col1.metric("Runs shown", len(filtered))
col2.metric("Approved", sum(1 for m in filtered if m.gate_decision.value == "approve"))
col3.metric("Held", sum(1 for m in filtered if m.gate_decision.value == "hold"))
col4.metric("Blocked", sum(1 for m in filtered if m.gate_decision.value == "block"))

# --- Run history table ---------------------------------------------------------
st.subheader("Run history")
run_rows = [
    {
        "run_id": m.run_id,
        "domain_pack": m.domain_pack,
        "gate_decision": m.gate_decision.value,
        "risk_level": m.risk_level.value if m.risk_level is not None else None,
        "composite_score": m.composite_score,
        "input_row_count": m.input_row_count,
        "output_row_count": m.output_row_count,
        "gate_overridden": m.gate_override is not None,
        "gate_override_operator": (
            m.gate_override.operator if m.gate_override is not None else None
        ),
        "started_at": m.started_at,
        "finished_at": m.finished_at,
    }
    for m in filtered
]
st.dataframe(run_rows, width="stretch")

# --- Composite score over time ---------------------------------------------------
st.subheader("Composite score over time")
scored_rows = [
    {"started_at": m.started_at, "composite_score": m.composite_score, "domain_pack": m.domain_pack}
    for m in filtered
    if m.composite_score is not None
]
if scored_rows:
    st.scatter_chart(scored_rows, x="started_at", y="composite_score", color="domain_pack")
else:
    st.caption("No scored runs among the current filter.")

# --- Audit log -------------------------------------------------------------------
st.subheader("Audit log")
st.caption(
    "run_completed entries reference their manifest by run_id and never "
    "duplicate its detail. detokenisation/erasure entries never carry a raw "
    "subject id -- only the derived Vault key name."
)
audit_rows = [
    {
        "recorded_at": e.recorded_at,
        "event_type": e.event_type.value,
        "run_id": e.run_id,
        "operator": e.operator,
    }
    for e in audit_entries
]
st.dataframe(audit_rows, width="stretch")
