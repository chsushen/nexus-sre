import json
import os
import sys
import time
from pathlib import Path
import pandas as pd
import requests
import streamlit as st

# Page Configuration
st.set_page_config(
    page_title="Nexus-SRE: Autonomous Incident Triage & Self-Healing",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

BACKEND_URL = os.getenv("BACKEND_URL", "http://127.0.0.1:8000/api/v1")

# Custom CSS for Enterprise Dark/Light Polish
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Inter:wght@400;600;700;800&display=swap');
    
    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif;
    }
    .main-title {
        background: linear-gradient(135deg, #0EA5E9 0%, #6366F1 50%, #A855F7 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        font-weight: 800;
        font-size: 2.2rem;
        letter-spacing: -0.03em;
        margin-bottom: 2px;
    }
    .sub-title {
        color: #64748B;
        font-size: 1.05rem;
        margin-bottom: 1.2rem;
    }
    .dag-node {
        background-color: #F8FAFC;
        border: 1px solid #E2E8F0;
        border-left: 5px solid #6366F1;
        padding: 10px 14px;
        border-radius: 8px;
        margin-bottom: 8px;
    }
    .pill-redacted {
        background-color: #FEE2E2;
        color: #DC2626;
        border: 1px solid #FCA5A5;
        padding: 2px 8px;
        border-radius: 9999px;
        font-size: 0.78rem;
        font-weight: 600;
        margin-right: 4px;
    }
    .pill-status-pass {
        background-color: #D1FAE5;
        color: #065F46;
        border: 1px solid #6EE7B7;
        padding: 2px 8px;
        border-radius: 9999px;
        font-size: 0.78rem;
        font-weight: 700;
    }
    code, pre {
        font-family: 'JetBrains Mono', monospace;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# Load ground-truth dataset for 1-click incident loading
DATASET_PATH = Path(__file__).resolve().parent.parent / "evals" / "dataset" / "test_incidents.json"
ground_truth_incidents = []
if DATASET_PATH.exists():
    try:
        with open(DATASET_PATH, "r", encoding="utf-8") as f:
            ground_truth_incidents = json.load(f)
    except Exception:
        pass


def check_backend_health():
    try:
        r = requests.get(f"{BACKEND_URL}/health", timeout=2)
        return r.status_code == 200, r.json() if r.status_code == 200 else {}
    except Exception:
        return False, {}


def trigger_triage(payload: dict):
    try:
        r = requests.post(f"{BACKEND_URL}/incidents/triage", json=payload, timeout=30)
        return r.status_code == 200, r.json() if r.status_code == 200 else r.text
    except Exception as e:
        return False, str(e)


# ==============================================================================
# SIDEBAR
# ==============================================================================
with st.sidebar:
    st.markdown("### 🛡️ Nexus-SRE Control Plane")
    st.caption("Privacy-First Autonomous Incident Resolution")

    is_online, health_info = check_backend_health()
    if is_online:
        st.success(f"🟢 Backend Online ({health_info.get('llm_provider', 'local').upper()} Mode)", icon="✅")
        st.caption(f"Air-Gapped: {health_info.get('air_gapped_mode', True)} • Timeout: {health_info.get('sandbox_timeout_sec')}s")
    else:
        st.warning("🟠 Backend Connecting / Offline...", icon="⚠️")
        st.caption(f"Target: `{BACKEND_URL}`")

    st.markdown("---")
    st.markdown("##### ⚡ Quick Load Production Incident")

    incident_options = {
        item["incident_id"]: f"{item['incident_id']} - {item['title']}"
        for item in ground_truth_incidents
    }

    selected_incident_id = st.selectbox(
        "Select Ground-Truth Incident",
        options=list(incident_options.keys()),
        format_func=lambda x: incident_options.get(x, x),
    )

    selected_data = next((i for i in ground_truth_incidents if i["incident_id"] == selected_incident_id), None)


# ==============================================================================
# MAIN VIEW
# ==============================================================================
st.markdown('<div class="main-title">Nexus-SRE Agent Engine</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="sub-title">Enterprise Autonomous SRE: PII Scrubbing ➔ AST Blame Isolation ➔ Sandboxed Verification ➔ Verifiable Pull Requests</div>',
    unsafe_allow_html=True,
)

tab_triage, tab_eval, tab_privacy = st.tabs(["🚀 Active Incident Triage", "📊 Benchmark Eval Harness", "🔐 Standalone Privacy Guard"])

# ------------------------------------------------------------------------------
# TAB 1: ACTIVE INCIDENT TRIAGE
# ------------------------------------------------------------------------------
with tab_triage:
    col_input, col_action = st.columns([3, 1])

    with col_input:
        inc_title = st.text_input("Incident Title", value=selected_data["title"] if selected_data else "Production Error")
        col_s1, col_s2, col_s3 = st.columns(3)
        with col_s1:
            inc_id = st.text_input("Incident ID", value=selected_data["incident_id"] if selected_data else "INC-CUSTOM")
        with col_s2:
            inc_service = st.text_input("Service Name", value=selected_data["service_name"] if selected_data else "order-service")
        with col_s3:
            inc_severity = st.selectbox("Severity", ["P0_CRITICAL", "P1_HIGH", "P2_MEDIUM", "P3_LOW"], index=0)

    with col_action:
        st.markdown("<br>", unsafe_allow_html=True)
        run_btn = st.button("🔥 Run Autonomous Triage", type="primary", use_container_width=True)

    col_logs, col_code = st.columns(2)
    with col_logs:
        st.markdown("##### 📄 Raw Production Logs & Leaked Secrets")
        raw_logs_input = st.text_area(
            "Production Runtime Logs",
            value=selected_data["raw_logs"] if selected_data else "",
            height=140,
        )
        st.markdown("##### 💥 Stack Trace")
        stack_trace_input = st.text_area(
            "Error Traceback",
            value=selected_data["stack_trace"] if selected_data else "",
            height=140,
        )

    with col_code:
        st.markdown("##### 💻 Offending Source Code")
        code_input = st.text_area(
            "Service Code",
            value=selected_data["code_snippet"] if selected_data else "",
            height=325,
        )

    # Execution Flow
    if run_btn:
        payload = {
            "incident_id": inc_id,
            "title": inc_title,
            "raw_logs": raw_logs_input,
            "stack_trace": stack_trace_input,
            "service_name": inc_service,
            "code_snippet": code_input,
            "file_path": selected_data["file_path"] if selected_data else "app/service.py",
            "severity": inc_severity,
        }

        with st.spinner("🤖 Nexus-SRE Agent Executing Cyclic State Machine..."):
            success, res = trigger_triage(payload)

            if success:
                st.session_state["triage_result"] = res
            else:
                st.error(f"Triage execution failed: {res}")

    # Render Triage Results
    if "triage_result" in st.session_state:
        res = st.session_state["triage_result"]

        st.markdown("---")
        st.markdown(f"### 🎯 Triage Results for `{res.get('incident_id')}`")

        col_m1, col_m2, col_m3, col_m4 = st.columns(4)
        with col_m1:
            st.metric("Status", res.get("status"))
        with col_m2:
            st.metric("Total Latency", f"{res.get('total_latency_ms')} ms")
        with col_m3:
            st.metric("Redacted Tokens", res.get("sanitized_logs", {}).get("redactions_count", 0))
        with col_m4:
            st.metric("Offending Symbol", res.get("ast_analysis", {}).get("offending_symbol", "N/A"))

        # Section 1: State Machine DAG Execution Trace
        st.markdown("#### 1. 🔄 State Machine DAG Execution Trace")
        dag_steps = res.get("dag_execution_trace", [])
        for step in dag_steps:
            st.markdown(
                f"""
                <div class="dag-node">
                    <div style="display:flex; justify-content:space-between; font-weight:700;">
                        <span>Step: <code>{step.get('step_name')}</code></span>
                        <span class="pill-status-pass">{step.get('status')} • {step.get('duration_ms')}ms</span>
                    </div>
                    <div style="color:#475569; font-size:0.88rem; margin-top:4px;">
                        {step.get('output_summary')}
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        # Section 2: Privacy Redaction Comparison
        st.markdown("#### 2. 🛡️ Privacy Guard: Raw vs Sanitized Telemetry")
        detected_types = res.get("sanitized_logs", {}).get("detected_types", [])
        if detected_types:
            st.markdown("Redacted Categories: " + " ".join(f"<span class='pill-redacted'>{t}</span>" for t in detected_types), unsafe_allow_html=True)

        col_r1, col_r2 = st.columns(2)
        with col_r1:
            st.caption("Raw Logs (Pre-Sanitization with Secrets)")
            st.code(raw_logs_input, language="text")
        with col_r2:
            st.caption("Sanitized Logs (Zero-Egress Cleaned)")
            st.code(res.get("sanitized_logs", {}).get("sanitized_text", ""), language="text")

        # Section 3: AST Symbol & Blame Attribution
        st.markdown("#### 3. 🔍 Code AST & Git Blame Isolation")
        ast_info = res.get("ast_analysis", {})
        col_ast1, col_ast2 = st.columns([1, 2])
        with col_ast1:
            st.write(f"**Symbol**: `{ast_info.get('offending_symbol')}` ({ast_info.get('symbol_type')})")
            st.write(f"**File**: `{ast_info.get('file_path')}` (Line {ast_info.get('line_number')})")
            blame = ast_info.get("blame_info", {})
            st.write(f"**Commit**: `{blame.get('commit')}` by `{blame.get('author')}`")
        with col_ast2:
            st.caption("Context Window around Error Line")
            st.code(ast_info.get("context_code", ""), language="python")

        # Section 4: Root Cause Hypothesis & Sandboxed Verification
        st.markdown("#### 4. 🧪 Root Cause & Sandboxed Verification")
        rc = res.get("root_cause", {})
        st.info(f"**Mechanism**: {rc.get('failure_mechanism')}\n\n**Hypothesis**: {rc.get('hypothesis')}")

        with st.expander("Reproduction Test Case"):
            st.code(rc.get("reproduction_test_code", ""), language="python")

        # Section 5: Unified Git Patch & Pull Request Proposal
        st.markdown("#### 5. 📦 Unified Git Patch & Pull Request Proposal")
        patch = res.get("patch", {})
        st.write(f"**PR Title**: `{patch.get('pr_title')}`")
        st.markdown(patch.get("pr_body", ""))

        st.caption("Unified Git Diff (`git apply` compatible)")
        st.code(patch.get("unified_diff", ""), language="diff")


# ------------------------------------------------------------------------------
# TAB 2: BENCHMARK EVAL HARNESS
# ------------------------------------------------------------------------------
with tab_eval:
    st.markdown("### 📊 Benchmark Evaluation Harness")
    st.caption("Evaluate Nexus-SRE against 15 ground-truth enterprise incidents.")

    if st.button("🚀 Run 15-Incident Benchmark Evaluation", type="primary"):
        with st.spinner("Running full evaluation suite..."):
            sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
            from evals.eval_harness import run_evaluation_benchmark

            metrics = run_evaluation_benchmark()

            if metrics:
                col_e1, col_e2, col_e3, col_e4 = st.columns(4)
                with col_e1:
                    st.metric("Symbol Precision", f"{metrics['symbol_isolation_precision']}%")
                with col_e2:
                    st.metric("Root Cause Accuracy", f"{metrics['root_cause_accuracy']}%")
                with col_e3:
                    st.metric("Patch Validity Score", f"{metrics['patch_validity_score']}%")
                with col_e4:
                    st.metric("Redaction Recall", f"{metrics['privacy_redaction_recall']}%")

                st.success("Benchmark completed successfully! See terminal logs for individual incident rows.")


# ------------------------------------------------------------------------------
# TAB 3: STANDALONE PRIVACY GUARD
# ------------------------------------------------------------------------------
with tab_privacy:
    st.markdown("### 🔐 Standalone Enterprise Privacy Guard")
    st.caption("Test secret and PII scrubbers on arbitrary log chunks, telemetry traces, or request dumps.")

    sample_secret_text = st.text_area(
        "Paste Raw Telemetry with PII/Secrets",
        value="User alice.dev@corp.internal from 10.0.1.20 with AWS Key AKIAIOSFODNN7EXAMPLE and SSN 123-45-6789",
        height=120,
    )

    if st.button("Scrub Sensitive Data"):
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
        from app.core.privacy_guard import privacy_guard

        scrubbed = privacy_guard.sanitize(sample_secret_text)
        st.write(f"**Total Redactions**: {scrubbed.redactions_count}")
        st.write(f"**Detected Categories**: {', '.join(scrubbed.detected_types)}")
        st.code(scrubbed.sanitized_text, language="text")
