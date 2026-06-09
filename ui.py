"""Streamlit UI for the phishing and findings triage MVP."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import httpx
import streamlit as st


PROJECT_ROOT = Path(__file__).resolve().parent
SAMPLE_EMAIL_PATH = PROJECT_ROOT / "app" / "sample_data" / "sample_email_1.eml"
SAMPLE_FINDINGS_PATH = PROJECT_ROOT / "app" / "sample_data" / "sample_findings.csv"
LOGO_PATH = PROJECT_ROOT / "assets" / "logo.svg"
DEFAULT_BACKEND_URL = os.getenv("STREAMLIT_BACKEND_URL", "http://127.0.0.1:8000")


def get_backend_url() -> str:
    return st.session_state.get("backend_url", DEFAULT_BACKEND_URL).rstrip("/")


def api_get(path: str) -> Any:
    with httpx.Client(timeout=60.0) as client:
        response = client.get(f"{get_backend_url()}{path}")
        response.raise_for_status()
        return response.json()


def api_post_json(path: str, payload: dict[str, Any]) -> Any:
    with httpx.Client(timeout=120.0) as client:
        response = client.post(f"{get_backend_url()}{path}", json=payload)
        response.raise_for_status()
        return response.json()


def api_post_file(
    path: str,
    file_name: str,
    content: bytes,
    form_data: dict[str, Any] | None = None,
) -> Any:
    with httpx.Client(timeout=180.0) as client:
        response = client.post(
            f"{get_backend_url()}{path}",
            data=form_data or {},
            files={"file": (file_name, content)},
        )
        response.raise_for_status()
        return response.json()


def get_logo_svg() -> str:
    return LOGO_PATH.read_text(encoding="utf-8")


def render_logo(class_name: str) -> str:
    return f'<div class="{class_name}">{get_logo_svg()}</div>'


def get_dashboard_summary() -> dict[str, Any] | None:
    try:
        return api_get("/dashboard/summary")
    except Exception:  # noqa: BLE001
        return None


def inject_css() -> None:
    st.markdown(
        """
        <style>
        .stApp {
            background:
                radial-gradient(circle at top left, rgba(15,118,110,0.18), transparent 30%),
                radial-gradient(circle at bottom right, rgba(202,138,4,0.16), transparent 25%),
                #f4f1ea;
        }
        [data-testid="stSidebar"] {
            background:
                linear-gradient(180deg, rgba(228, 239, 234, 0.88), rgba(228, 239, 234, 0.72)),
                #e4efea;
        }
        html, body, [class*="css"] {
            font-family: "IBM Plex Sans", "Source Sans Pro", sans-serif;
        }
        .brand-shell {
            display: flex;
            justify-content: space-between;
            gap: 1.5rem;
            align-items: center;
            padding: 1rem 1.2rem;
            border-radius: 1.2rem;
            background: rgba(255, 255, 255, 0.76);
            border: 1px solid rgba(15, 118, 110, 0.16);
            box-shadow: 0 20px 40px rgba(31, 41, 55, 0.08);
            margin-bottom: 1rem;
        }
        .brand-cluster {
            display: flex;
            align-items: center;
            gap: 1rem;
        }
        .brand-logo {
            width: 78px;
            min-width: 78px;
            height: 78px;
            border-radius: 1.1rem;
            padding: 0.55rem;
            background: linear-gradient(180deg, rgba(15,118,110,0.10), rgba(217,119,6,0.08));
            border: 1px solid rgba(15, 118, 110, 0.14);
        }
        .brand-logo svg,
        .sidebar-logo svg,
        .hero-logo svg {
            width: 100%;
            height: 100%;
            display: block;
        }
        .brand-kicker {
            font-size: 0.72rem;
            letter-spacing: 0.16em;
            text-transform: uppercase;
            color: #0f766e;
            font-weight: 700;
            margin-bottom: 0.2rem;
        }
        .brand-title {
            font-size: 2rem;
            line-height: 1.05;
            margin: 0;
            color: #1f2937;
        }
        .brand-copy {
            margin: 0.35rem 0 0;
            color: #475569;
            max-width: 44rem;
        }
        .brand-pills {
            display: flex;
            flex-wrap: wrap;
            gap: 0.55rem;
            justify-content: flex-end;
        }
        .brand-pill {
            padding: 0.45rem 0.75rem;
            border-radius: 999px;
            background: rgba(209, 250, 229, 0.96);
            color: #115e59;
            font-size: 0.84rem;
            border: 1px solid rgba(15, 118, 110, 0.12);
        }
        .hero-card {
            padding: 1.2rem 1.4rem;
            border-radius: 1rem;
            background: rgba(255, 255, 255, 0.78);
            border: 1px solid rgba(15, 118, 110, 0.18);
            box-shadow: 0 20px 40px rgba(31, 41, 55, 0.08);
            margin-bottom: 1rem;
        }
        .hero-card h1 {
            margin-bottom: 0.45rem;
        }
        .hero-card p {
            color: #475569;
        }
        .metric-chip {
            padding: 0.35rem 0.7rem;
            border-radius: 999px;
            background: #d1fae5;
            display: inline-block;
            margin-right: 0.5rem;
            margin-bottom: 0.5rem;
            color: #115e59;
            font-size: 0.9rem;
        }
        .sidebar-brand {
            display: flex;
            align-items: center;
            gap: 0.75rem;
            padding: 0.2rem 0 1rem;
        }
        .sidebar-logo {
            width: 48px;
            min-width: 48px;
            height: 48px;
        }
        .sidebar-title {
            margin: 0;
            font-size: 1.1rem;
            line-height: 1.05;
            color: #1f2937;
        }
        .sidebar-copy {
            margin: 0.2rem 0 0;
            color: #64748b;
            font-size: 0.82rem;
        }
        .hero-grid {
            display: grid;
            grid-template-columns: minmax(0, 1.3fr) minmax(0, 0.95fr);
            gap: 1rem;
            margin-bottom: 1rem;
        }
        .launch-panel,
        .feature-panel {
            border-radius: 1.2rem;
            background: rgba(255, 255, 255, 0.8);
            border: 1px solid rgba(15, 118, 110, 0.16);
            box-shadow: 0 20px 40px rgba(31, 41, 55, 0.08);
            padding: 1.2rem 1.25rem;
        }
        .hero-logo {
            width: 96px;
            height: 96px;
            margin-bottom: 1rem;
        }
        .launch-kicker {
            font-size: 0.75rem;
            letter-spacing: 0.18em;
            text-transform: uppercase;
            color: #0f766e;
            font-weight: 700;
        }
        .launch-title {
            font-size: 2.55rem;
            line-height: 1;
            margin: 0.5rem 0 0.75rem;
            color: #1f2937;
        }
        .launch-copy {
            color: #475569;
            margin-bottom: 1rem;
            max-width: 38rem;
        }
        .overview-chips {
            display: flex;
            flex-wrap: wrap;
            gap: 0.55rem;
            margin-bottom: 0.8rem;
        }
        .overview-chip {
            padding: 0.45rem 0.7rem;
            border-radius: 999px;
            background: rgba(15, 118, 110, 0.10);
            color: #115e59;
            font-size: 0.84rem;
            font-weight: 600;
        }
        .feature-panel h3 {
            margin: 0 0 0.9rem;
            font-size: 1.05rem;
        }
        .feature-card {
            padding: 0.95rem;
            border-radius: 1rem;
            background: rgba(244, 241, 234, 0.88);
            border: 1px solid rgba(15, 118, 110, 0.1);
            margin-bottom: 0.75rem;
        }
        .feature-card:last-child {
            margin-bottom: 0;
        }
        .feature-label {
            font-size: 0.76rem;
            text-transform: uppercase;
            letter-spacing: 0.14em;
            color: #0f766e;
            font-weight: 700;
            margin-bottom: 0.35rem;
        }
        .feature-title {
            margin: 0 0 0.35rem;
            font-size: 1.05rem;
            color: #1f2937;
        }
        .feature-copy {
            margin: 0;
            color: #475569;
            font-size: 0.92rem;
        }
        .quick-grid {
            display: grid;
            grid-template-columns: repeat(3, minmax(0, 1fr));
            gap: 0.9rem;
            margin-top: 0.2rem;
        }
        .quick-card {
            padding: 1rem;
            border-radius: 1rem;
            background: rgba(255, 255, 255, 0.74);
            border: 1px solid rgba(15, 118, 110, 0.12);
        }
        .quick-card h4 {
            margin: 0 0 0.45rem;
            font-size: 1rem;
        }
        .quick-card p {
            margin: 0;
            color: #475569;
        }
        @media (max-width: 960px) {
            .brand-shell,
            .hero-grid {
                grid-template-columns: 1fr;
                display: grid;
            }
            .brand-pills,
            .quick-grid {
                justify-content: flex-start;
                grid-template-columns: 1fr;
            }
            .brand-cluster {
                align-items: flex-start;
            }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_sidebar() -> str:
    st.sidebar.markdown(
        f"""
        <div class="sidebar-brand">
            {render_logo("sidebar-logo")}
            <div>
                <h2 class="sidebar-title">AI-Augmented<br/>SOC Triage</h2>
                <p class="sidebar-copy">Human-in-the-loop analyst workspace</p>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.sidebar.markdown("## Control Plane")
    st.session_state["backend_url"] = st.sidebar.text_input(
        "Backend URL",
        value=get_backend_url(),
        help="Streamlit calls the FastAPI backend rather than duplicating logic.",
    )
    try:
        health = api_get("/health")
        st.sidebar.success(f"API healthy: {health['status']}")
    except Exception as exc:  # noqa: BLE001
        st.sidebar.error(f"API unavailable: {exc}")

    page = st.sidebar.radio(
        "Workspace",
        ["Overview", "Phishing Triage", "Findings Triage", "Saved Reports"],
    )
    st.sidebar.caption(
        "LangChain is not required for this MVP. Direct API orchestration stays "
        "simpler and more auditable."
    )
    return page


def render_product_header(summary: dict[str, Any] | None) -> None:
    pills = [
        '<span class="brand-pill">Human review required</span>',
        '<span class="brand-pill">Phishing + findings triage</span>',
    ]
    if summary:
        pills.extend(
            [
                f'<span class="brand-pill">Email reports: {summary["email_report_count"]}</span>',
                f'<span class="brand-pill">Finding reports: {summary["finding_report_count"]}</span>',
            ]
        )
    st.markdown(
        f"""
        <div class="brand-shell">
            <div class="brand-cluster">
                {render_logo("brand-logo")}
                <div>
                    <div class="brand-kicker">Mission Control</div>
                    <h1 class="brand-title">AI-Augmented SOC Triage</h1>
                    <p class="brand-copy">
                        Triage suspicious emails, normalize security findings, and present
                        analyst-ready reports through one web workspace.
                    </p>
                </div>
            </div>
            <div class="brand-pills">
                {''.join(pills)}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_hero(title: str, description: str) -> None:
    st.markdown(
        f"""
        <div class="hero-card">
            <h1 style="margin-bottom:0.4rem;">{title}</h1>
            <p style="margin:0;color:#475569;">{description}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def overview_page(summary: dict[str, Any] | None) -> None:
    stat_email = summary["email_report_count"] if summary else "n/a"
    stat_findings = summary["finding_report_count"] if summary else "n/a"
    stat_audit = summary["audit_log_count"] if summary else "n/a"
    st.markdown(
        f"""
        <div class="hero-grid">
            <section class="launch-panel">
                {render_logo("hero-logo")}
                <div class="launch-kicker">Opening Screen</div>
                <h2 class="launch-title">AI-Augmented SOC Triage</h2>
                <p class="launch-copy">
                    A single analyst-facing workspace for phishing submissions, findings triage,
                    and saved SOC reports. Start from here, then move into the specific workflow
                    you want to test.
                </p>
                <div class="overview-chips">
                    <span class="overview-chip">Phishing analysis</span>
                    <span class="overview-chip">Security findings normalization</span>
                    <span class="overview-chip">Saved report review</span>
                    <span class="overview-chip">Azure-ready deployment path</span>
                </div>
            </section>
            <section class="feature-panel">
                <h3>Current Snapshot</h3>
                <div class="feature-card">
                    <div class="feature-label">Email Reports</div>
                    <h4 class="feature-title">{stat_email}</h4>
                    <p class="feature-copy">Persisted phishing triage reports available for analyst review.</p>
                </div>
                <div class="feature-card">
                    <div class="feature-label">Finding Reports</div>
                    <h4 class="feature-title">{stat_findings}</h4>
                    <p class="feature-copy">Normalized findings batches processed through the common schema.</p>
                </div>
                <div class="feature-card">
                    <div class="feature-label">Audit Events</div>
                    <h4 class="feature-title">{stat_audit}</h4>
                    <p class="feature-copy">Tracked actions and generated reports recorded for traceability.</p>
                </div>
            </section>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <div class="quick-grid">
            <section class="quick-card">
                <h4>Phishing Triage</h4>
                <p>Paste a raw email, upload an <code>.eml</code>, or use a Graph message ID for analyst review.</p>
            </section>
            <section class="quick-card">
                <h4>Findings Triage</h4>
                <p>Upload CSV or JSON exports, normalize them, and generate plain-English draft ticket output.</p>
            </section>
            <section class="quick-card">
                <h4>Saved Reports</h4>
                <p>Review prior verdicts, evidence, recommendations, and report markdown in one place.</p>
            </section>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.info(
        "Use the left sidebar to move into Phishing Triage, Findings Triage, or Saved Reports."
    )


def render_email_report(report: dict[str, Any]) -> None:
    triage = report["triage"]
    st.markdown(
        "".join(
            [
                f'<span class="metric-chip">Verdict: {triage["verdict"]}</span>',
                f'<span class="metric-chip">Score: {triage["phishing_score"]}/100</span>',
                f'<span class="metric-chip">Confidence: {triage["confidence"]}</span>',
            ]
        ),
        unsafe_allow_html=True,
    )
    st.subheader(report.get("subject") or "Untitled email")
    st.write(f"Sender: `{report.get('sender') or 'Unknown'}`")
    st.write(f"Reply-To: `{report.get('reply_to') or 'Unknown'}`")
    st.write(triage["summary"])
    st.markdown("### Evidence")
    for item in triage["evidence"]:
        st.write(f"- {item}")

    st.markdown("### Authentication")
    st.json(report["auth_results"], expanded=False)

    if report["url_analyses"]:
        st.markdown("### URL Analysis")
        for item in report["url_analyses"]:
            with st.expander(item["url"]):
                st.json(item, expanded=False)

    with st.expander("Analyst Recommendation", expanded=True):
        st.write(triage["analyst_recommendation"])

    with st.expander("Rendered Report"):
        st.markdown(report["report_markdown"])

    with st.expander("Raw JSON"):
        st.json(report, expanded=False)


def phishing_page() -> None:
    render_hero(
        "Phishing Triage",
        "Paste raw email content, upload a .eml file, or triage a Microsoft 365 message by Graph ID.",
    )
    source = st.radio(
        "Input Type",
        ["Paste raw email", "Upload .eml", "Graph message ID"],
        horizontal=True,
    )
    analyze_urls = st.checkbox("Run URL observation workflow", value=False)

    if source == "Paste raw email":
        if st.button("Load sample email"):
            st.session_state["raw_email_input"] = SAMPLE_EMAIL_PATH.read_text()
        raw_email = st.text_area("Raw email", height=280, key="raw_email_input")
        if st.button("Run phishing triage", type="primary"):
            if not raw_email.strip():
                st.error("Provide raw email text.")
                return
            with st.spinner("Submitting email for triage..."):
                try:
                    report = api_post_json(
                        "/api/v1/email-triage/paste",
                        {"raw_email": raw_email, "analyze_urls": analyze_urls},
                    )
                except Exception as exc:  # noqa: BLE001
                    st.error(f"Triage failed: {exc}")
                    return
            render_email_report(report)

    elif source == "Upload .eml":
        uploaded_file = st.file_uploader("Upload email", type=["eml", "txt"])
        if st.button("Use bundled sample .eml"):
            st.session_state["sample_email_bytes"] = SAMPLE_EMAIL_PATH.read_bytes()
        sample_bytes = st.session_state.get("sample_email_bytes")
        if st.button("Run upload triage", type="primary"):
            if uploaded_file is None and sample_bytes is None:
                st.error("Upload a file or use the bundled sample.")
                return
            file_name = uploaded_file.name if uploaded_file else "sample_email_1.eml"
            content = uploaded_file.read() if uploaded_file else sample_bytes
            with st.spinner("Submitting uploaded email..."):
                try:
                    report = api_post_file(
                        "/api/v1/email-triage/upload",
                        file_name=file_name,
                        content=content,
                        form_data={"analyze_urls": str(analyze_urls).lower()},
                    )
                except Exception as exc:  # noqa: BLE001
                    st.error(f"Triage failed: {exc}")
                    return
            render_email_report(report)

    else:
        graph_message_id = st.text_input("Graph Message ID")
        if st.button("Run Graph triage", type="primary"):
            if not graph_message_id.strip():
                st.error("Provide a Graph message ID.")
                return
            with st.spinner("Submitting Graph message..."):
                try:
                    report = api_post_json(
                        "/api/v1/email-triage/graph-message",
                        {"graph_message_id": graph_message_id, "analyze_urls": analyze_urls},
                    )
                except Exception as exc:  # noqa: BLE001
                    st.error(f"Triage failed: {exc}")
                    return
            render_email_report(report)


def findings_page() -> None:
    render_hero(
        "Findings Triage",
        "Upload CSV or JSON findings exports and normalize them into an analyst-ready queue.",
    )
    uploaded_file = st.file_uploader("Findings file", type=["csv", "json"], key="finding_upload")
    if st.button("Use bundled findings sample"):
        st.session_state["sample_findings_bytes"] = SAMPLE_FINDINGS_PATH.read_bytes()

    if st.button("Run findings triage", type="primary"):
        sample_bytes = st.session_state.get("sample_findings_bytes")
        if uploaded_file is None and sample_bytes is None:
            st.error("Upload a findings file or load the bundled sample.")
            return
        file_name = uploaded_file.name if uploaded_file else "sample_findings.csv"
        content = uploaded_file.read() if uploaded_file else sample_bytes
        with st.spinner("Submitting findings file..."):
            try:
                response = api_post_file(
                    "/api/v1/findings-triage/upload",
                    file_name=file_name,
                    content=content,
                )
            except Exception as exc:  # noqa: BLE001
                st.error(f"Triage failed: {exc}")
                return
        st.success(
            f"Normalized {response['normalized_count']} findings in batch {response['batch_id']}."
        )
        for report in response["reports"]:
            with st.expander(
                f"{report['triage']['suggested_priority']} | {report['finding']['title']}"
            ):
                st.write(report["triage"]["plain_english_summary"])
                st.write(report["triage"]["likely_impact"])
                st.markdown("### Remediation")
                for step in report["triage"]["remediation_steps"]:
                    st.write(f"- {step}")
                st.markdown("### Draft Ticket")
                st.write(report["triage"]["draft_ticket"])
                with st.expander("Raw JSON"):
                    st.json(report, expanded=False)


def reports_page() -> None:
    render_hero(
        "Saved Reports",
        "Browse recent email and finding reports persisted by the backend.",
    )
    if st.button("Refresh report index", type="primary"):
        st.session_state.pop("report_index", None)
    if "report_index" not in st.session_state:
        try:
            st.session_state["report_index"] = api_get("/api/v1/reports")
        except Exception as exc:  # noqa: BLE001
            st.error(f"Could not load reports: {exc}")
            return

    report_index = st.session_state["report_index"]
    if not report_index:
        st.info("No saved reports yet. Run triage from the other pages first.")
        return

    label_map = {
        item["id"]: f"{item['kind'].upper()} | {item['title']} | {item['status'] or 'n/a'}"
        for item in report_index
    }
    selected_report_id = st.selectbox(
        "Select a report",
        options=list(label_map.keys()),
        format_func=lambda report_id: label_map[report_id],
    )
    try:
        detail = api_get(f"/api/v1/reports/{selected_report_id}")
    except Exception as exc:  # noqa: BLE001
        st.error(f"Could not load report details: {exc}")
        return

    if detail["kind"] == "email":
        render_email_report(detail["email_report"])
        return

    finding_report = detail["finding_report"]
    st.markdown(
        f'<span class="metric-chip">{finding_report["triage"]["suggested_priority"]}</span>',
        unsafe_allow_html=True,
    )
    st.subheader(finding_report["finding"]["title"])
    st.write(finding_report["triage"]["plain_english_summary"])
    st.write(finding_report["triage"]["likely_impact"])
    st.markdown("### Remediation")
    for step in finding_report["triage"]["remediation_steps"]:
        st.write(f"- {step}")
    with st.expander("Rendered Report", expanded=True):
        st.markdown(finding_report["report_markdown"])
    with st.expander("Raw JSON"):
        st.json(finding_report, expanded=False)


def main() -> None:
    st.set_page_config(
        page_title="AI-Augmented SOC Triage",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    inject_css()
    summary = get_dashboard_summary()
    page = render_sidebar()
    render_product_header(summary)

    if page == "Overview":
        overview_page(summary)
    elif page == "Phishing Triage":
        phishing_page()
    elif page == "Findings Triage":
        findings_page()
    else:
        reports_page()

    st.caption("AI output is advisory only. Human analyst review remains mandatory.")


if __name__ == "__main__":
    main()
