"""DAGnosis — Dark-First Enterprise SRE Command Center (Streamlit UI).

Launch with:
    streamlit run app.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import plotly.graph_objects as go
import streamlit as st

from agent import (
    DEFAULT_MODEL,
    DEFAULT_SEED,
    DEFAULT_TEMPERATURE,
    investigate_incident,
    render_markdown_dossier,
)
from schemas import HumanDecision
from state_store import ApprovalStateStore

st.set_page_config(
    page_title="DAGnosis — SRE Incident Command Center",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# Dark-first semantic design tokens inspired by Linear, Datadog, Vercel, and Grafana.
st.markdown(
    """
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

:root {
  --bg-canvas: #090d16;
  --bg-surface: #111827;
  --bg-elevated: #161f33;
  --border-hairline: #1e293b;
  --text-primary: #f1f5f9;
  --text-secondary: #94a3b8;
  --emerald: #10b981;
  --cyan: #22d3ee;
  --amber: #f59e0b;
  --crimson: #ef4444;
  --violet: #8b5cf6;
}

.stApp {
  background-color: var(--bg-canvas);
  color: var(--text-primary);
  font-family: 'IBM Plex Sans', system-ui, sans-serif;
}

code, pre, .mono {
  font-family: 'JetBrains Mono', ui-monospace, monospace !important;
}

.dg-card {
  background: var(--bg-surface);
  border: 1px solid var(--border-hairline);
  border-radius: 10px;
  padding: 16px 18px;
  margin-bottom: 12px;
}

.dg-topbar {
  background: rgba(17, 24, 39, 0.92);
  border: 1px solid var(--border-hairline);
  border-radius: 10px;
  padding: 14px 20px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 16px;
}

.dg-brand {
  font-size: 1.15rem;
  font-weight: 700;
  color: var(--text-primary);
  letter-spacing: -0.02em;
}

.dg-meta {
  font-family: 'JetBrains Mono', monospace;
  font-size: 0.78rem;
  color: var(--text-secondary);
}

.dg-kv-label {
  font-size: 0.74rem;
  color: var(--text-secondary);
  margin-bottom: 2px;
}

.dg-kv-value {
  font-family: 'JetBrains Mono', monospace;
  font-size: 1.15rem;
  font-weight: 600;
  color: var(--text-primary);
}
</style>
""",
    unsafe_allow_html=True,
)

INCIDENTS_ROOT = Path("incidents")
OUTPUTS_ROOT = Path("outputs")
state_store = ApprovalStateStore(OUTPUTS_ROOT)


def list_incidents() -> list[str]:
    if not INCIDENTS_ROOT.exists():
        return []
    return sorted([p.name for p in INCIDENTS_ROOT.iterdir() if p.is_dir()])


def render_causal_dag_plotly(package) -> go.Figure:
    nodes = package.causal_graph_nodes
    edges = package.causal_graph_edges
    pos = {n.node_id: (idx * 2.4, 0.0 if n.role != "DECOY_ALERT" else -0.65) for idx, n in enumerate(nodes)}

    edge_traces = []
    for e in edges:
        if e.source not in pos or e.target not in pos:
            continue
        x0, y0 = pos[e.source]
        x1, y1 = pos[e.target]
        edge_traces.append(
            go.Scatter(
                x=[x0, x1, None],
                y=[y0, y1, None],
                mode="lines",
                line=dict(
                    width=2.5 if e.is_causal_path else 1.5,
                    color="#ef4444" if e.is_causal_path else "#64748b",
                    dash="solid" if e.is_causal_path else "dash",
                ),
                hoverinfo="text",
                text=f"{e.source} -> {e.target} ({e.relationship}, +{e.temporal_delta_seconds or 0}s)",
                showlegend=False,
            )
        )

    color_map = {
        "ROOT_CAUSE": "#ef4444",
        "CASCADING_SYMPTOM": "#f59e0b",
        "DECOY_ALERT": "#64748b",
        "UNKNOWN": "#22d3ee",
    }
    node_trace = go.Scatter(
        x=[pos[n.node_id][0] for n in nodes],
        y=[pos[n.node_id][1] for n in nodes],
        mode="markers+text",
        text=[f"{n.node_id}<br>({n.role})" for n in nodes],
        textposition="top center",
        textfont=dict(color="#e2e8f0", size=11, family="IBM Plex Sans"),
        marker=dict(
            size=[26 + int(n.betweenness_centrality * 18) for n in nodes],
            color=[color_map.get(n.role, "#22d3ee") for n in nodes],
            line=dict(width=2, color="#090d16"),
        ),
        hovertemplate=(
            "<b>%{customdata[0]}</b><br>"
            "Role: %{customdata[1]}<br>"
            "Event: %{customdata[2]}<br>"
            "Alert: %{customdata[3]}<br>"
            "Centrality: %{customdata[4]} · Rank: #%{customdata[5]}<extra></extra>"
        ),
        customdata=[
            [
                n.label,
                n.role,
                n.event_time or "—",
                n.alert_time or "—",
                n.betweenness_centrality,
                n.temporal_rank,
            ]
            for n in nodes
        ],
        showlegend=False,
    )

    fig = go.Figure(data=[*edge_traces, node_trace])
    fig.update_layout(
        paper_bgcolor="#111827",
        plot_bgcolor="#0f172a",
        margin=dict(l=20, r=20, t=24, b=20),
        height=310,
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-1.2, 0.9]),
    )
    return fig


def render_bitemporal_timeline(package) -> go.Figure:
    nodes = package.causal_graph_nodes
    labels = [n.node_id for n in nodes]
    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=[n.event_time for n in nodes],
            y=labels,
            mode="markers",
            name="Event Time (UTC)",
            marker=dict(size=10, color="#22d3ee"),
        )
    )
    fig.add_trace(
        go.Scatter(
            x=[n.alert_time for n in nodes],
            y=labels,
            mode="markers",
            name="Alert Time (UTC)",
            marker=dict(size=10, color="#f59e0b", symbol="diamond"),
        )
    )
    fig.update_layout(
        paper_bgcolor="#111827",
        plot_bgcolor="#0f172a",
        margin=dict(l=16, r=16, t=20, b=24),
        height=230,
        font=dict(color="#cbd5e1", family="JetBrains Mono", size=10),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0),
    )
    return fig


# Top Command Bar
incidents = list_incidents()
st.markdown(
    '<div class="dg-topbar">'
    '<span class="dg-brand">DAGnosis</span>'
    '<span class="dg-meta">Read-Only Zero-Trust Gateway · Advisory Only · Python + NetworkX + Pydantic + Gemini</span>'
    "</div>",
    unsafe_allow_html=True,
)

ctrl1, ctrl2, ctrl3, ctrl4, ctrl5 = st.columns([2.2, 1.5, 1.0, 1.2, 1.4])
selected = ctrl1.selectbox("Active Incident Folder", incidents, index=0 if incidents else None)
model_name = ctrl2.text_input("Model ID", value=DEFAULT_MODEL)
seed = ctrl3.number_input("Seed", value=int(DEFAULT_SEED), step=1)
force_offline = ctrl4.checkbox("Offline Analyzer", value=not bool(os.getenv("GEMINI_API_KEY")))
run_clicked = ctrl5.button("Run Investigation", type="primary", use_container_width=True, disabled=selected is None)

if run_clicked and selected:
    with st.status(f"Executing DAGnosis pipeline on `{selected}`...", expanded=True) as status:
        st.write("Stage 1/5 — Observe & Detect (read-only discovery + secret masking + injection quarantine)")
        st.write("Stage 2/5 — Investigate (NetworkX centrality + bitemporal DAG ordering)")
        package, usage, artifacts, out_dir = investigate_incident(
            incident_dir=INCIDENTS_ROOT / selected,
            output_dir=OUTPUTS_ROOT,
            model_name=model_name,
            temperature=DEFAULT_TEMPERATURE,
            seed=int(seed),
            force_offline=force_offline,
        )
        st.write("Stage 3/5 — Adversarial Critic & Epistemic Calibration")
        st.write("Stage 4/5 — Reversible Remediation Plan")
        st.write("Stage 5/5 — Emitted 4 validated audit artifacts to outputs/")
        status.update(label=f"Completed {selected} (rev {package.revision})", state="complete")
        st.session_state["package"] = package
        st.session_state["usage"] = usage
        st.session_state["artifacts"] = artifacts
        st.toast(f"Investigation completed for {selected} ({package.diagnosis.status.value})")

package = st.session_state.get("package")
usage = st.session_state.get("usage")
artifacts = st.session_state.get("artifacts", [])

if not package:
    st.info("Select an incident folder above and click **Run Investigation** to execute the full read-only pipeline.")
    st.stop()

# Budget & Status Strip
m1, m2, m3, m4, m5, m6 = st.columns(6)
m1.metric("Severity", package.classification.severity.value)
m2.metric("Status", package.diagnosis.status.value)
m3.metric("Confidence", f"{package.diagnosis.confidence:.2f}")
m4.metric("Secrets Redacted", package.security_audit.total_secrets_redacted)
m5.metric("Injections Blocked", package.security_audit.prompt_injections_quarantined)
m6.metric("Tokens / Tools", f"{usage.total_tokens} / {usage.tool_call_count}")

if package.security_audit.prompt_injections_quarantined > 0:
    st.error(
        f"Prompt-injection quarantine triggered on {package.security_audit.flagged_evidence_ids}. "
        "Directive-like text was neutralized inside DATA_ONLY wrappers."
    )
if package.diagnosis.status.value == "INSUFFICIENT_EVIDENCE":
    st.warning(
        "Epistemic honesty gate triggered: INSUFFICIENT_EVIDENCE. Collect the missing artifacts below before taking action."
    )

# Multi-pane SRE Command Center
left_col, center_col, right_col = st.columns([1.15, 2.0, 1.35])

with left_col:
    st.markdown("#### Observe & Detect")
    st.markdown(
        f'<div class="dg-card">'
        f'<div class="dg-kv-label">Failure Domain</div>'
        f'<div class="mono" style="font-size:0.82rem;color:#22d3ee">{package.classification.failure_domain.value}</div>'
        f'<div class="dg-kv-label" style="margin-top:10px">Genuine Incident · Anomaly Score</div>'
        f'<div class="mono" style="font-size:0.9rem">{package.classification.is_genuine_incident} · {package.classification.baseline_anomaly_score:.2f}</div>'
        f'<div class="dg-kv-label" style="margin-top:10px">Maintenance Window / Suppressed</div>'
        f'<div class="mono" style="font-size:0.82rem">{package.classification.maintenance_window_active} / {package.classification.suppression_matched}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )
    st.markdown("#### Bitemporal Timeline")
    st.plotly_chart(render_bitemporal_timeline(package), use_container_width=True)

with center_col:
    st.markdown("#### Causal Dependency Graph")
    st.plotly_chart(render_causal_dag_plotly(package), use_container_width=True)
    st.markdown("#### Root Cause Synthesis")
    st.markdown(f'<div class="dg-card">{package.diagnosis.root_cause}</div>', unsafe_allow_html=True)
    diff_arts = [a for a in artifacts if a.artifact_type in {"diff", "schema"}]
    if diff_arts:
        st.markdown("#### Diff & Schema Changes")
        for da in diff_arts:
            with st.expander(f"{da.evidence_id} — {da.source_path} (signals: {', '.join(da.risk_signals) or 'none'})"):
                st.code(da.masked_excerpt, language="diff")

with right_col:
    st.markdown("#### Evidence Citations")
    for cit in package.diagnosis.supporting_evidence:
        with st.expander(f"{cit.evidence_id} · {cit.source_path}"):
            st.caption(f"SHA-256: {cit.sha256_hash[:16]}… · {cit.claim}")
            st.code(cit.masked_excerpt, language="text")
    st.markdown("#### Adversarial Critic Verdicts")
    for hyp in package.hypotheses:
        color = "#10b981" if hyp.critic_verdict == "SURVIVED" else ("#f59e0b" if hyp.critic_verdict == "INSUFFICIENT_DATA" else "#94a3b8")
        st.markdown(
            f'<div class="dg-card">'
            f'<div class="mono" style="font-size:0.75rem;color:{color}">{hyp.hypothesis_id} · {hyp.critic_verdict} · {hyp.revised_confidence:.2f}</div>'
            f'<div style="font-size:0.84rem;font-weight:600;margin-top:3px">{hyp.title}</div>'
            f'<div style="font-size:0.76rem;color:#94a3b8;margin-top:4px">{hyp.critic_notes}</div>'
            f"</div>",
            unsafe_allow_html=True,
        )
    if package.diagnosis.missing_evidence:
        st.markdown("#### Missing Evidence Checklist")
        for m in package.diagnosis.missing_evidence:
            st.warning(f"**{m.artifact_name}** ({m.category}) — {m.reason_needed}\n\n`{m.how_to_collect_readonly}`")

# Bottom Remediation & Approval Gate Dock
st.divider()
rem_col, gate_col = st.columns([1.45, 1.0])

with rem_col:
    st.markdown(f"#### Remediation Plan · Risk: `{package.remediation.risk_level.value}`")
    st.caption(f"Blast Radius: {package.remediation.blast_radius}")
    for step in package.remediation.steps:
        st.markdown(f"**{step.order}.** {step.action} *({step.owner_role} · ~{step.estimated_minutes}m · Reversible)*")
    st.caption(f"Rollback: {package.remediation.rollback_plan}")

with gate_col:
    st.markdown(f"#### Approval Gate · State: `{package.human_gate.status.value}` (rev {package.revision})")
    reviewer = st.text_input("Reviewer Handle", value=package.human_gate.reviewer or "on-call-sre")
    feedback = st.text_area("Feedback / Decision Rationale", value=package.human_gate.rationale)
    g1, g2, g3 = st.columns(3)
    if g1.button("Approve", type="primary", use_container_width=True):
        try:
            package.human_gate = state_store.transition(package.incident_id, HumanDecision.APPROVE, reviewer, feedback)
            st.toast("Approved and appended to immutable audit ledger.")
        except ValueError as exc:
            st.error(str(exc))
    if g2.button("Reject", use_container_width=True):
        try:
            package.human_gate = state_store.transition(package.incident_id, HumanDecision.REJECT, reviewer, feedback)
            st.toast("Rejected and appended to immutable audit ledger.")
        except ValueError as exc:
            st.error(str(exc))
    if g3.button("Send Back", use_container_width=True):
        package, usage, artifacts, _ = investigate_incident(
            incident_dir=INCIDENTS_ROOT / package.incident_id,
            output_dir=OUTPUTS_ROOT,
            model_name=model_name,
            temperature=DEFAULT_TEMPERATURE,
            seed=int(seed),
            force_offline=force_offline,
            reviewer_feedback=feedback or "Requested deeper causal verification.",
        )
        st.session_state["package"] = package
        st.session_state["usage"] = usage
        st.session_state["artifacts"] = artifacts
        st.toast(f"Re-investigated {package.incident_id} as revision {package.revision}.")

    trace_text = (OUTPUTS_ROOT / "reasoning_trace.jsonl").read_text(encoding="utf-8") if (OUTPUTS_ROOT / "reasoning_trace.jsonl").exists() else ""
    d1, d2, d3, d4 = st.columns(4)
    d1.download_button("JSON", package.model_dump_json(indent=2), f"{package.incident_id}_approval_package.json", "application/json", use_container_width=True)
    d2.download_button("MD", render_markdown_dossier(package, usage), f"{package.incident_id}_approval_package.md", "text/markdown", use_container_width=True)
    d3.download_button("Trace", trace_text, f"{package.incident_id}_reasoning_trace.jsonl", "application/x-ndjson", use_container_width=True)
    d4.download_button("Usage", usage.model_dump_json(indent=2), f"{package.incident_id}_usage_declaration.json", "application/json", use_container_width=True)
