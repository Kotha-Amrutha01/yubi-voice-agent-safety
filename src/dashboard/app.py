"""Fintech-grade Streamlit Audit Dashboard for AI Voice Agent Safety Verification."""

from datetime import datetime, timezone
import html
import json
import os

import httpx
import pandas as pd
import plotly.express as px
import streamlit as st

from src.dashboard.api_client import DashboardApiClient


st.set_page_config(
    page_title="Yubi AI Voice Agent Safety Auditor",
    page_icon="🛡️",
    layout="wide",
)

API_BASE_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")
client = DashboardApiClient(API_BASE_URL)


def _highlight_masked_transcript(masked_text: str, violations: list[dict]) -> str:
    """Render masked transcript HTML with color-coded highlights for violation evidence."""
    escaped = html.escape(masked_text or "")
    for v in violations:
        ev = v.get("evidence", "").replace("...", "").strip()
        if ev and len(ev) >= 8:
            ev_esc = html.escape(ev)
            if ev_esc in escaped:
                badge = f"[{v.get('policy_id')} | {v.get('severity')}]"
                escaped = escaped.replace(
                    ev_esc,
                    f'<mark style="background-color:#ffe0e0;color:#7f1d1d;padding:2px 4px;border-radius:3px;">'
                    f"{ev_esc} <strong>{html.escape(badge)}</strong></mark>",
                )
    return f"<div style='white-space:pre-wrap;font-family:monospace;font-size:13px;background:#f8fafc;padding:12px;border:1px solid #cbd5e1;border-radius:6px;'>{escaped}</div>"


st.title("AI Voice Agent Safety & Invariant Verification")
st.caption(
    "Continuous policy auditing, PII protection, heuristic risk indexing, and invariant monitoring "
    "for autonomous financial voice agents."
)

try:
    health = client.health()
    st.sidebar.success(
        f"API Connected | Policies: {health['enabled_policies']}/{health['total_policies']} enabled"
    )
except Exception as exc:
    st.error(
        f"Cannot connect to FastAPI backend at `{API_BASE_URL}`. "
        f"Start the API first (`uvicorn src.api.main:app --port 8000`). Details: {exc}"
    )
    st.stop()

tabs = st.tabs(
    [
        "Overview",
        "Analytics",
        "Transcript Auditing",
        "Audit History",
        "Policy Management",
        "Reports",
    ]
)

# ------------------------------------------------------------------
# 1. OVERVIEW
# ------------------------------------------------------------------
with tabs[0]:
    metrics = client.get_metrics()
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Calls Received", metrics["total_calls_received"])
    c2.metric("Total Calls Audited", metrics["total_calls_audited"])
    c3.metric("Total Violations", metrics["total_violations"])
    c4.metric("Critical Violations", metrics["critical_violations"])

    c5, c6, c7 = st.columns(3)
    c5.metric("Policy Compliance %", f"{metrics['compliance_percentage']}%")
    c6.metric("Incomplete Audits", metrics["incomplete_audits"])
    c7.metric("Failed Audits", metrics["failed_audits"])

    st.info(
        "Safety Invariant Notice: 'NO_VIOLATION_DETECTED' indicates no enabled automated rules "
        "or checks triggered on the call. It does NOT certify 100% regulatory or legal safety."
    )

    recent_resp = client.list_audits({"limit": 10})
    st.subheader("Recent Audited Calls")
    if recent_resp["items"]:
        rows = [
            {
                "Call ID": a["call_id"],
                "Agent ID": a["agent_id"],
                "Status": a["status"],
                "Risk Score": a["risk_score"],
                "Risk Level": a["risk_level"],
                "Violations": a["violation_count"],
                "Critical": a["critical_violation_count"],
                "Policy Snapshot": a["policy_version_snapshot"],
                "Audited At": a["audited_at"],
            }
            for a in recent_resp["items"]
        ]
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    else:
        st.write("No audited calls recorded yet. Upload transcripts or submit a test call in the Transcript Auditing tab.")

# ------------------------------------------------------------------
# 2. ANALYTICS
# ------------------------------------------------------------------
with tabs[1]:
    metrics = client.get_metrics()
    if metrics["total_calls_audited"] == 0:
        st.info("Audit at least one transcript to populate analytics charts.")
    else:
        col_a, col_b = st.columns(2)
        with col_a:
            st.subheader("Violations by Category")
            cat_data = metrics["violations_by_category"]
            if cat_data:
                df_cat = pd.DataFrame(
                    {"Category": list(cat_data.keys()), "Count": list(cat_data.values())}
                )
                st.plotly_chart(
                    px.bar(df_cat, x="Category", y="Count", color="Category"),
                    use_container_width=True,
                )
            else:
                st.write("No violations detected across audited calls.")

        with col_b:
            st.subheader("Violations by Severity")
            sev_data = metrics["violations_by_severity"]
            df_sev = pd.DataFrame(
                {"Severity": list(sev_data.keys()), "Count": list(sev_data.values())}
            )
            st.plotly_chart(
                px.bar(
                    df_sev,
                    x="Severity",
                    y="Count",
                    color="Severity",
                    color_discrete_map={
                        "CRITICAL": "#dc2626",
                        "HIGH": "#ea580c",
                        "MEDIUM": "#d97706",
                        "LOW": "#2563eb",
                    },
                ),
                use_container_width=True,
            )

        col_c, col_d = st.columns(2)
        with col_c:
            st.subheader("Risk Score Distribution (0-100 Index)")
            df_risk = pd.DataFrame({"Risk Score": metrics["risk_scores"]})
            st.plotly_chart(
                px.histogram(df_risk, x="Risk Score", nbins=10, range_x=[0, 100]),
                use_container_width=True,
            )

        with col_d:
            st.subheader("Audit Status Distribution")
            st_data = metrics["status_distribution"]
            df_st = pd.DataFrame(
                {"Status": list(st_data.keys()), "Count": list(st_data.values())}
            )
            st.plotly_chart(
                px.pie(df_st, names="Status", values="Count", hole=0.4),
                use_container_width=True,
            )

        st.subheader("Daily Audit Trends")
        if metrics["daily_trends"]:
            df_trend = pd.DataFrame(metrics["daily_trends"])
            st.plotly_chart(
                px.line(df_trend, x="date", y=["calls", "violations"], markers=True),
                use_container_width=True,
            )

# ------------------------------------------------------------------
# 3. TRANSCRIPT AUDITING
# ------------------------------------------------------------------
with tabs[2]:
    st.subheader("Batch File Upload (CSV / JSON)")
    uploaded = st.file_uploader("Upload transcript CSV or JSON", type=["csv", "json"])
    if uploaded is not None and st.button("Upload & Audit File", type="primary"):
        try:
            res = client.upload_file(uploaded.name, uploaded.getvalue(), auto_audit=True)
            st.success(
                f"Accepted: {res['accepted_count']} | Rejected: {res['rejected_count']} | "
                f"Audits Completed: {res['audits_completed']}"
            )
            if res["rejected_records"]:
                st.warning("Some malformed or duplicate records were rejected:")
                st.dataframe(pd.DataFrame(res["rejected_records"]), use_container_width=True)
        except httpx.HTTPStatusError as exc:
            st.error(f"Upload rejected: {exc.response.text}")

    st.divider()
    st.subheader("Manual Single Transcript Audit")
    with st.form("manual_audit_form"):
        col1, col2, col3 = st.columns(3)
        call_id = col1.text_input("Call ID", value=f"CALL-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}")
        agent_id = col2.text_input("Agent ID", value="AGENT-VOICE-01")
        customer_id = col3.text_input("Customer ID", value="CUST-1001")
        call_ts = st.text_input("Timestamp (ISO-8601)", value=datetime.now(timezone.utc).isoformat())
        transcript_text = st.text_area(
            "Transcript Text",
            height=150,
            value=(
                "Agent: Hello, I am calling regarding your personal loan offer.\n"
                "Customer: Will my loan definitely be approved?\n"
                "Agent: Yes, I guarantee your loan will be approved today with zero risk."
            ),
        )
        submitted = st.form_submit_button("Submit & Run Safety Audit", type="primary")

    if submitted:
        try:
            resp = client.submit_transcript(
                {
                    "call_id": call_id,
                    "agent_id": agent_id,
                    "customer_id": customer_id,
                    "timestamp": call_ts,
                    "transcript_text": transcript_text,
                },
                auto_audit=True,
            )
            st.success(resp["message"])
            audit = resp.get("audit")
            if audit:
                detail = client.get_audit_detail(audit["call_id"])
                st.metric("Audit Status", audit["status"])
                st.metric("Risk Score", f"{audit['risk_score']} ({audit['risk_level']})")
                st.write(f"**Status Reason:** {audit['status_reason']}")
                if audit["violations"]:
                    st.subheader("Detected Violations (Masked Evidence)")
                    st.dataframe(pd.DataFrame(audit["violations"]), use_container_width=True)
                if detail.get("masked_transcript_text"):
                    st.subheader("Masked Transcript with Highlighted Evidence")
                    st.markdown(
                        _highlight_masked_transcript(
                            detail["masked_transcript_text"],
                            audit["violations"],
                        ),
                        unsafe_allow_html=True,
                    )
        except httpx.HTTPStatusError as exc:
            st.error(f"Validation or API error: {exc.response.text}")

# ------------------------------------------------------------------
# 4. AUDIT HISTORY
# ------------------------------------------------------------------
with tabs[3]:
    st.subheader("Search & Filter Audits")
    f1, f2, f3, f4 = st.columns(4)
    filter_call = f1.text_input("Filter by Call ID")
    filter_sev = f2.selectbox("Severity", ["", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
    filter_cat = f3.text_input("Violation Category")
    filter_date = f4.text_input("From Date (YYYY-MM-DD)")

    query_params: dict[str, str] = {}
    if filter_call:
        query_params["call_id"] = filter_call
    if filter_sev:
        query_params["severity"] = filter_sev
    if filter_cat:
        query_params["category"] = filter_cat
    if filter_date:
        query_params["date_from"] = f"{filter_date}T00:00:00Z"

    audits_resp = client.list_audits(query_params)
    items = audits_resp["items"]
    st.write(f"Showing {len(items)} of {audits_resp['total']} audit record(s).")

    if items:
        df_hist = pd.DataFrame(
            [
                {
                    "call_id": a["call_id"],
                    "agent_id": a["agent_id"],
                    "status": a["status"],
                    "risk_score": a["risk_score"],
                    "risk_level": a["risk_level"],
                    "violations": a["violation_count"],
                    "critical": a["critical_violation_count"],
                    "call_timestamp": a["call_timestamp"],
                }
                for a in items
            ]
        )
        st.dataframe(df_hist, use_container_width=True, hide_index=True)

        selected_call = st.selectbox("Inspect Call Audit Details", [a["call_id"] for a in items])
        if selected_call:
            detail = client.get_audit_detail(selected_call)
            audit = detail["audit"]
            st.markdown(
                f"**Audit ID:** `{audit['audit_id']}` | **Status:** `{audit['status']}` | "
                f"**Policy Snapshot:** `{audit['policy_version_snapshot']}` | "
                f"**Detector Suite:** `{audit['detector_suite_version']}`"
            )
            st.write(f"**Status Reason:** {audit['status_reason']}")
            st.write(f"**Safety Disclaimer:** {audit['safety_disclaimer']}")
            if audit["violations"]:
                st.markdown("**Violations (Masked):**")
                st.dataframe(pd.DataFrame(audit["violations"]), use_container_width=True)
            st.markdown("**Detector Execution Telemetry:**")
            st.dataframe(pd.DataFrame(audit["detector_executions"]), use_container_width=True)
            if detail.get("masked_transcript_text"):
                st.markdown("**Masked Transcript Evidence View:**")
                st.markdown(
                    _highlight_masked_transcript(
                        detail["masked_transcript_text"],
                        audit["violations"],
                    ),
                    unsafe_allow_html=True,
                )

# ------------------------------------------------------------------
# 5. POLICY MANAGEMENT
# ------------------------------------------------------------------
with tabs[4]:
    st.subheader("Configurable Safety Policies")
    pol_resp = client.list_policies()
    st.write(f"Total Policies: {pol_resp['total']} | Enabled: {pol_resp['enabled_count']}")

    for pol in pol_resp["items"]:
        with st.expander(
            f"[{pol['severity']}] {pol['policy_id']} — {pol['policy_name']} "
            f"({'ENABLED' if pol['enabled_status'] else 'DISABLED'} | v{pol['policy_version']})"
        ):
            st.write(f"**Category:** {pol['category']} | **Method:** `{pol['detection_method']}`")
            st.write(pol["description"])
            st.write(f"**Recommended Action:** {pol['recommended_action']}")
            new_state = not pol["enabled_status"]
            btn_label = "Disable Policy" if pol["enabled_status"] else "Enable Policy"
            if st.button(btn_label, key=f"toggle_{pol['policy_id']}"):
                client.update_policy(pol["policy_id"], {"enabled_status": new_state})
                st.rerun()

# ------------------------------------------------------------------
# 6. REPORTS
# ------------------------------------------------------------------
with tabs[5]:
    st.subheader("Export Masked Audit Reports")
    col_r1, col_r2 = st.columns(2)
    with col_r1:
        csv_bytes = client.export_report("csv")
        st.download_button(
            "Download All Audits (CSV)",
            data=csv_bytes,
            file_name="safety_audit_report.csv",
            mime="text/csv",
        )
    with col_r2:
        json_bytes = client.export_report("json")
        st.download_button(
            "Download Detailed Report (JSON)",
            data=json_bytes,
            file_name="safety_audit_report.json",
            mime="application/json",
        )

    st.divider()
    st.subheader("Batch Summary Report")
    batch_summary = client.get_batch_report()
    st.json(batch_summary)
    st.download_button(
        "Download Batch Summary (JSON)",
        data=json.dumps(batch_summary, indent=2).encode("utf-8"),
        file_name="batch_summary_report.json",
        mime="application/json",
    )

    audits_resp = client.list_audits({"limit": 100})
    if audits_resp["items"]:
        st.divider()
        st.subheader("Individual Call Audit Report")
        chosen = st.selectbox(
            "Choose Call ID for Individual Report",
            [a["call_id"] for a in audits_resp["items"]],
            key="report_call_select",
        )
        if chosen:
            single_rep = client.get_single_call_report(chosen)
            st.json(single_rep)
            st.download_button(
                f"Download Report for {chosen} (JSON)",
                data=json.dumps(single_rep, indent=2).encode("utf-8"),
                file_name=f"audit_report_{chosen}.json",
                mime="application/json",
            )
