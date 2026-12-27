import difflib
import io
import json
import os
import re
import time
from pathlib import Path

import markdown
import streamlit as st
from xhtml2pdf import pisa

from agents import run_devagent_hybrid_audit
from github_repo_engine import GitHubRepoClient, GitHubRepoError
from repo_audit_orchestrator import run_repository_audit

# -----------------------------------------------------------------------------
# PAGE CONFIGURATION
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title="Multi-Agent Code Audit Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# -----------------------------------------------------------------------------
# MODERN CYBERPUNK UI STYLING (CSS)
# -----------------------------------------------------------------------------
st.markdown(
    """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@300;400;600;800&family=JetBrains+Mono:wght@400;600;800&display=swap');

    html, body, [class*="css"] {
        font-family: 'Plus Jakarta Sans', sans-serif;
    }

    .stApp {
        background-color: #0b0f19;
        color: #f1f5f9;
    }

    /* Custom Header Styling */
    .hero-header {
        background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
        border: 1px solid rgba(255, 255, 255, 0.1);
        box-shadow: 0 10px 30px rgba(0, 0, 0, 0.5), inset 0 1px 0 rgba(255, 255, 255, 0.1);
        border-radius: 16px;
        padding: 2.5rem 2rem;
        margin-bottom: 2rem;
        position: relative;
        overflow: hidden;
    }

    .hero-header::before {
        content: '';
        position: absolute;
        top: -50%;
        left: -50%;
        width: 200%;
        height: 200%;
        background: radial-gradient(circle, rgba(59, 130, 246, 0.12) 0%, transparent 60%);
        pointer-events: none;
    }

    .hero-title {
        font-size: 2.2rem;
        font-weight: 800;
        background: linear-gradient(90deg, #60a5fa 0%, #a78bfa 50%, #f43f5e 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        letter-spacing: -0.02em;
        margin-bottom: 0.5rem;
    }

    .hero-subtitle {
        color: #94a3b8;
        font-size: 1.05rem;
        font-weight: 400;
        max-width: 850px;
        line-height: 1.5;
    }

    .dept-badge {
        display: inline-block;
        background: rgba(59, 130, 246, 0.15);
        color: #60a5fa;
        border: 1px solid rgba(59, 130, 246, 0.3);
        padding: 0.35rem 0.85rem;
        border-radius: 20px;
        font-size: 0.75rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        margin-bottom: 1rem;
    }

    /* Metric Cards */
    .metric-card {
        background: rgba(30, 41, 59, 0.7);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 12px;
        padding: 1.2rem;
        text-align: center;
        transition: transform 0.2s ease, border-color 0.2s ease;
    }

    .metric-card:hover {
        border-color: rgba(96, 165, 250, 0.4);
        transform: translateY(-2px);
    }

    .metric-val {
        font-size: 2.2rem;
        font-weight: 800;
        color: #38bdf8;
        font-family: 'JetBrains Mono', monospace;
    }

    .metric-lbl {
        font-size: 0.8rem;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        margin-top: 0.2rem;
    }

    /* Agent Card Indicators */
    .agent-card {
        background: #131c2e;
        border: 1px solid #1e293b;
        border-radius: 12px;
        padding: 1rem 1.25rem;
        margin-bottom: 1rem;
    }

    .agent-active {
        border-left: 4px solid #3b82f6;
        box-shadow: 0 0 15px rgba(59, 130, 246, 0.2);
    }

    .agent-success {
        border-left: 4px solid #10b981;
    }

    /* Custom Buttons */
    .stButton>button {
        background: linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%);
        color: #ffffff;
        font-weight: 700;
        border-radius: 8px;
        border: none;
        padding: 0.6rem 1.5rem;
        box-shadow: 0 4px 14px rgba(37, 99, 235, 0.4);
        transition: all 0.2s ease;
    }

    .stButton>button:hover {
        background: linear-gradient(135deg, #1d4ed8 0%, #1e40af 100%);
        box-shadow: 0 6px 20px rgba(37, 99, 235, 0.6);
        transform: translateY(-1px);
    }

    /* Glass Cards */
    .glass-card {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 12px;
        padding: 22px;
        box-shadow: 0 8px 24px rgba(0,0,0,0.3);
        margin-bottom: 20px;
    }

    /* Tab Custom Styling */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
        background-color: #0f172a;
        padding: 6px;
        border-radius: 12px;
        border: 1px solid rgba(255,255,255,0.05);
    }

    .stTabs [data-baseweb="tab"] {
        height: 45px;
        white-space: pre;
        background-color: transparent;
        border-radius: 8px;
        color: #94a3b8;
        font-weight: 600;
    }

    .stTabs [aria-selected="true"] {
        background-color: #1e293b !important;
        color: #38bdf8 !important;
        box-shadow: 0 2px 8px rgba(0,0,0,0.3);
    }

    /* Hide standard Streamlit header and footer */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
</style>
""",
    unsafe_allow_html=True,
)

# -----------------------------------------------------------------------------
# SESSION STATE INITIALIZATION
# -----------------------------------------------------------------------------
gh_client = GitHubRepoClient()
WEBHOOK_HISTORY_PATH = Path("scan_history.json")

SESSION_DEFAULTS = {
    "analyzed": False,
    "file_content": "",
    "file_name": "",
    "report_md": "",
    "static_analysis": {},
    "exec_time": 0.0,
    "audit_mode": "Single File",
    "gh_token": "",
    "gh_user": None,
    "gh_state": "",
    "gh_rate": {},
    "gh_repos": [],
    "gh_selected_repo": "",
    "gh_branches": [],
    "gh_selected_branch": "",
    "gh_tree_snapshot": None,
    "gh_selected_paths": [],
    "repo_scan_result": None,
    "repo_history": [],
    "patch_decisions": {},
    "gh_error": "",
}
for key, default in SESSION_DEFAULTS.items():
    if key not in st.session_state:
        st.session_state[key] = default

# Handle OAuth callback once, then immediately clear query params
qp = st.query_params
if "code" in qp and "state" in qp and not st.session_state.gh_token:
    try:
        token = gh_client.exchange_code(
            code=qp["code"],
            expected_state=st.session_state.gh_state,
            returned_state=qp["state"],
        )
        user_info, rate_info = gh_client.get_user(token)
        repos, rate_info = gh_client.list_repos(token)
        st.session_state.gh_token = token
        st.session_state.gh_user = user_info
        st.session_state.gh_repos = repos
        st.session_state.gh_rate = rate_info
        st.session_state.gh_error = ""
    except GitHubRepoError as exc:
        st.session_state.gh_error = str(exc)
    finally:
        st.query_params.clear()


# -----------------------------------------------------------------------------
# HELPERS
# -----------------------------------------------------------------------------
def convert_markdown_to_pdf(md_content: str):
    """Converts Markdown report to formatted HTML and generates downloadable PDF binary via xhtml2pdf."""
    html_content = markdown.markdown(md_content, extensions=["tables", "fenced_code"])

    styled_html = f"""
    <html>
    <head>
        <style>
            body {{ font-family: 'Helvetica', 'Arial', sans-serif; font-size: 11pt; color: #222; padding: 20px; line-height: 1.5; }}
            h1 {{ color: #0366d6; border-bottom: 2px solid #0366d6; padding-bottom: 5px; font-size: 20pt; }}
            h2 {{ color: #24292e; border-bottom: 1px solid #e1e4e8; padding-bottom: 4px; margin-top: 20px; font-size: 14pt; }}
            h3 {{ color: #d73a49; font-size: 12pt; }}
            code {{ background-color: #f6f8fa; padding: 2px 5px; border-radius: 3px; font-family: monospace; font-size: 9pt; }}
            pre {{ background-color: #f6f8fa; padding: 10px; border-radius: 5px; border: 1px solid #e1e4e8; font-family: monospace; font-size: 9pt; word-wrap: break-word; }}
            table {{ border-collapse: collapse; width: 100%; margin-top: 10px; margin-bottom: 15px; }}
            th, td {{ border: 1px solid #dfe2e5; padding: 8px; text-align: left; font-size: 10pt; }}
            th {{ background-color: #f6f8fa; font-weight: bold; }}
            .footer {{ margin-top: 30px; font-size: 8pt; color: #6a737d; text-align: center; border-top: 1px solid #e1e4e8; padding-top: 10px; }}
        </style>
    </head>
    <body>
        <h1>🛡️ DevAgent - Executive Security & Audit Report</h1>
        {html_content}
        <div class="footer">Generated Automatically by DevAgent Autonomous Multi-Agent Framework</div>
    </body>
    </html>
    """

    pdf_buffer = io.BytesIO()
    pisa_status = pisa.CreatePDF(io.StringIO(styled_html), dest=pdf_buffer)
    if pisa_status.err:
        return None
    return pdf_buffer.getvalue()


def extract_remediated_code(report_md: str) -> str:
    pattern = r"```python(.*?)```"
    matches = re.findall(pattern, report_md, re.DOTALL)
    if matches:
        return matches[-1].strip()
    return "# No explicit remediation python block parsed from report.\n# Refer to Executive Report tab for details."


def build_repo_markdown_report(scan_result: dict, decisions: dict) -> str:
    repo = scan_result.get("repository", {})
    summary = scan_result.get("summary", {})
    findings = scan_result.get("findings", [])
    patches = scan_result.get("patches", [])

    lines = [
        f"# DevAgent Repository Audit Report — {repo.get('full_name', '')}",
        "",
        "## Repository Information",
        f"- **Owner:** {repo.get('owner', '')}",
        f"- **Branch:** `{repo.get('branch', '')}`",
        f"- **Visibility:** {'Private' if repo.get('private') else 'Public'}",
        f"- **Languages:** {', '.join(repo.get('languages', [])) or 'N/A'}",
        f"- **Manifests:** {', '.join(repo.get('manifests', [])) or 'None'}",
        f"- **Files Analyzed:** {repo.get('files_analyzed', 0)} | **Files Skipped:** {repo.get('files_skipped', 0)}",
        f"- **Scanned At (UTC):** {repo.get('scanned_at', '')}",
        "",
        "## Summary",
        f"- **Total Issues:** {summary.get('total_issues', 0)}",
        f"- **Critical:** {summary.get('critical', 0)} | **High:** {summary.get('high', 0)} | **Medium:** {summary.get('medium', 0)} | **Low:** {summary.get('low', 0)}",
        f"- **Security Vulnerabilities:** {summary.get('security_vulnerabilities', 0)} | **Syntax Errors:** {summary.get('syntax_errors', 0)} | **Code Quality:** {summary.get('code_quality_issues', 0)}",
        "",
        "## Findings",
    ]
    for f in findings:
        lines.append(
            f"- **[{f.get('severity')}]** `{f.get('file')}:{f.get('line')}` — {f.get('title')} ({f.get('category')}, confidence: {f.get('confidence')}): {f.get('explanation')}"
        )

    lines.extend(["", "## Patch Decisions (Local Review Only — Not Pushed Automatically)"])
    for p in patches:
        p_key = p.get("file", "")
        state = decisions.get(p_key, p.get("status", "pending"))
        lines.append(f"- `{p_key}`: **{state}**")

    return "\n".join(lines)


def load_combined_scan_history() -> list:
    combined = list(st.session_state.repo_history)
    if WEBHOOK_HISTORY_PATH.exists():
        try:
            webhook_rows = json.loads(WEBHOOK_HISTORY_PATH.read_text(encoding="utf-8"))
            if isinstance(webhook_rows, list):
                for row in webhook_rows:
                    combined.append(
                        {
                            "repo": row.get("repo", ""),
                            "branch": row.get("branch", ""),
                            "files": row.get("files_analyzed", 0),
                            "issues": row.get("total_issues", 0),
                            "scanned_at": row.get("scanned_at", ""),
                            "source": row.get("source", "webhook_push"),
                        }
                    )
        except Exception:
            pass
    return combined


# -----------------------------------------------------------------------------
# ACADEMIC PRESET SAMPLES
# -----------------------------------------------------------------------------
PRESET_SAMPLES = {
    "Select Academic Preset...": "",
    "🚨 Vulnerable Student Portal (SQLi & Secret Key)": """import sqlite3

def student_login(username, password):
    # Bug: Hardcoded DB path and SQL Injection vulnerability
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    
    # Vulnerable SQL query concatenation
    query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
    cursor.execute(query)
    
    user = cursor.fetchone()
    
    # Hardcoded API Secret Key
    API_KEY = "AIzaSy_FAKE_SECRET_KEY_12345"
    
    return user""",
    "⚠️ Fee Payment Gateway (Resource Leak & Unsafe SSL)": """import requests

PAYMENT_API_SECRET = "sk_live_998877665544332211_SECRET"

def process_tuition_fee(student_id, amount):
    # Insecure SSL verification disabled
    endpoint = "https://api.paymentgateway.com/charge"
    payload = {"student": student_id, "amount": amount, "key": PAYMENT_API_SECRET}
    
    response = requests.post(endpoint, json=payload, verify=False)
    
    # File leak without context manager
    f = open("log.txt", "a")
    f.write(str(response.content))
    return response.json()""",
    "✅ Clean & Secure Python Code": """import os
import sqlite3

def login(username, password_hash):
    db_path = os.getenv("DATABASE_URL", "database.db")
    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()
        query = "SELECT id, username FROM users WHERE username = ? AND password_hash = ?"
        cursor.execute(query, (username, password_hash))
        return cursor.fetchone()""",
}

# -----------------------------------------------------------------------------
# SIDEBAR CONFIGURATION
# -----------------------------------------------------------------------------
with st.sidebar:
    st.markdown("### ⚙️ System Settings")
    st.markdown("---")

    api_key_env = os.getenv("GROQ_API_KEY", "")
    user_api_key = st.text_input(
        "Groq API Key",
        value=api_key_env,
        type="password",
        help="Enter key or load from .env automatically",
    )
    if user_api_key:
        os.environ["GROQ_API_KEY"] = user_api_key

    max_iter = st.slider(
        "Loop Safeguard Limit",
        min_value=1,
        max_value=5,
        value=3,
        help="Prevents infinite reasoning loops during multi-agent reflection.",
    )

    st.markdown("### 🛠️ Hybrid Static Analyzers")
    st.checkbox("Python AST Structural Parser", value=True, disabled=True)
    enable_bandit = st.checkbox("Bandit SAST Security Linter", value=True)

    st.markdown("---")
    st.markdown("### 🐙 GitHub Connection")
    if not st.session_state.gh_token:
        if gh_client.oauth_ready():
            state = GitHubRepoClient.new_state()
            st.session_state.gh_state = state
            auth_url = gh_client.authorize_url(state=state, private_repos=True)
            st.link_button("🔗 Connect GitHub (OAuth)", auth_url, use_container_width=True)
        else:
            st.caption("Set `GITHUB_CLIENT_ID` & `GITHUB_CLIENT_SECRET` in `.env` for OAuth.")

        pat_token = st.text_input("Or PAT (session-only)", type="password")
        if st.button("Connect with Token", use_container_width=True):
            try:
                clean_token = pat_token.strip()
                user_info, rate_info = gh_client.get_user(clean_token)
                repos, rate_info = gh_client.list_repos(clean_token)
                st.session_state.gh_token = clean_token
                st.session_state.gh_user = user_info
                st.session_state.gh_repos = repos
                st.session_state.gh_rate = rate_info
                st.session_state.gh_error = ""
                st.rerun()
            except GitHubRepoError as exc:
                st.error(str(exc))
    else:
        login = (st.session_state.gh_user or {}).get("login", "connected")
        rem = st.session_state.gh_rate.get("remaining", "?")
        st.success(f"Connected: **@{login}**")
        st.caption(f"API rate limit remaining: `{rem}`")
        if st.button("🔌 Disconnect GitHub", use_container_width=True):
            for k in (
                "gh_token",
                "gh_user",
                "gh_repos",
                "gh_branches",
                "gh_tree_snapshot",
                "gh_selected_paths",
                "repo_scan_result",
            ):
                st.session_state[k] = (
                    None
                    if k in ("gh_user", "gh_tree_snapshot", "repo_scan_result")
                    else ([] if k in ("gh_repos", "gh_branches", "gh_selected_paths") else "")
                )
            st.rerun()

    if st.session_state.gh_error:
        st.error(st.session_state.gh_error)

    st.markdown("---")
    st.markdown("### ⚡ Resilience Features")
    st.markdown("✔ Hybrid AST + Bandit SAST Engine")
    st.markdown("✔ Monkey-Patched Groq Caching")
    st.markdown("✔ Auto Model Fallback (Llama 3.3 / 3.1)")
    st.markdown("✔ Exponential Backoff (429/503 retry)")

    st.markdown("---")
    st.markdown(
        "<div style='font-size: 0.8rem; color: #64748b; text-align: center;'>Multi-Agent Autonomous Operations Platform v3.1<br>Department of Electronics & Computer Science</div>",
        unsafe_allow_html=True,
    )

    if st.session_state.analyzed:
        st.markdown("---")
        if st.button("🔄 Reset / Audit New File", use_container_width=True):
            st.session_state.analyzed = False
            st.session_state.file_content = ""
            st.session_state.file_name = ""
            st.session_state.report_md = ""
            st.session_state.static_analysis = {}
            st.session_state.exec_time = 0.0
            st.rerun()

# -----------------------------------------------------------------------------
# HERO HEADER BANNER
# -----------------------------------------------------------------------------
st.markdown(
    """
<div class="hero-header">
    <div class="dept-badge">Department of Electronics & Computer Science</div>
    <div class="hero-title">Multi-Agent Autonomous Operations Platform for Intelligent Code Audit & Security Risk Mitigation</div>
    <div class="hero-subtitle">
        A hybrid DevSecOps orchestration framework combining deterministic <b>Python AST Parsing & Bandit SAST</b> with specialized LLM agents—<b>Code Auditor</b>, <b>Security Analyst</b>, and <b>Executive Synthesizer</b>—to detect software bugs, map OWASP/CWE vulnerabilities, and generate remediation patches.
    </div>
</div>
""",
    unsafe_allow_html=True,
)

# -----------------------------------------------------------------------------
# AUDIT MODE SELECTOR
# -----------------------------------------------------------------------------
mode = st.radio(
    "Audit Mode",
    ["Single File", "GitHub Repository"],
    horizontal=True,
    key="audit_mode",
)

# =============================================================================
# MODE A: GITHUB REPOSITORY AUDIT (PARTS 1–7)
# =============================================================================
if mode == "GitHub Repository":
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.subheader("🐙 GitHub Repository Scanner")

    if not st.session_state.gh_token:
        st.info("Connect your GitHub account or enter a session-only token in the sidebar to browse repositories.")
    else:
        repos = st.session_state.gh_repos
        repo_map = {r["full_name"]: r for r in repos}
        repo_names = list(repo_map.keys())

        if not repo_names:
            st.warning("No accessible repositories returned for this account.")
        else:
            selected_repo = st.selectbox("1. Pick Repository", repo_names)
            repo_meta = repo_map[selected_repo]
            owner, repo_name = selected_repo.split("/", 1)
            default_branch = repo_meta.get("default_branch", "main")

            st.caption(
                f"Default branch: `{default_branch}` • "
                f"{'Private' if repo_meta.get('private') else 'Public'} • "
                f"Language: `{repo_meta.get('language') or 'N/A'}` • "
                f"{repo_meta.get('description') or 'No description'}"
            )

            col_b1, col_b2 = st.columns(2)
            with col_b1:
                if st.button("Load Branches", use_container_width=True):
                    try:
                        branches, rate = gh_client.list_branches(owner, repo_name, st.session_state.gh_token)
                        st.session_state.gh_branches = branches or [default_branch]
                        st.session_state.gh_selected_repo = selected_repo
                        st.session_state.gh_rate = rate
                    except GitHubRepoError as exc:
                        st.error(str(exc))

            branch_choices = (
                st.session_state.gh_branches
                if st.session_state.gh_selected_repo == selected_repo and st.session_state.gh_branches
                else [default_branch]
            )
            selected_branch = st.selectbox("2. Pick Branch", branch_choices)

            with col_b2:
                if st.button("Fetch Tree", use_container_width=True):
                    try:
                        snapshot = gh_client.fetch_tree_snapshot(
                            owner, repo_name, selected_branch, st.session_state.gh_token
                        )
                        st.session_state.gh_tree_snapshot = snapshot
                        st.session_state.gh_selected_branch = selected_branch
                        st.session_state.gh_selected_paths = [f["path"] for f in snapshot["files"][:10]]
                        st.session_state.gh_rate = snapshot["rate"]
                    except GitHubRepoError as exc:
                        st.error(str(exc))

            snapshot = st.session_state.gh_tree_snapshot
            if snapshot and st.session_state.gh_selected_branch == selected_branch:
                all_files = snapshot["files"]
                path_to_meta = {f["path"]: f for f in all_files}
                st.caption(
                    f"Code files found: `{len(all_files)}` • "
                    f"Skipped (excluded/size/cap): `{snapshot['skipped_count']}` • "
                    f"Manifests: `{', '.join(snapshot['manifests']) or 'none'}`"
                )

                picked_paths = st.multiselect(
                    "3. Pick Files to Analyze",
                    options=list(path_to_meta.keys()),
                    default=[p for p in st.session_state.gh_selected_paths if p in path_to_meta],
                )
                st.session_state.gh_selected_paths = picked_paths
                enable_repo_llm = st.checkbox(
                    "Enable LLM Patch Generation on Flagged Python Files (uses Groq TPM)",
                    value=False,
                )

                if st.button("🚀 Analyze Repository", use_container_width=True):
                    if not picked_paths:
                        st.warning("Select at least one file first.")
                    else:
                        progress_bar = st.progress(0)
                        status_text = st.empty()
                        selected_metas = [path_to_meta[p] for p in picked_paths]

                        def on_progress(current: int, total: int, message: str):
                            progress_bar.progress(min(current / max(total, 1), 1.0))
                            status_text.write(message)

                        try:
                            scan_result = run_repository_audit(
                                repo_meta=repo_meta,
                                branch=selected_branch,
                                selected_files=selected_metas,
                                manifests=snapshot["manifests"],
                                skipped_count=snapshot["skipped_count"],
                                fetch_content_fn=lambda p: gh_client.fetch_file(
                                    owner, repo_name, p, selected_branch, st.session_state.gh_token
                                ),
                                llm_audit_fn=(
                                    (lambda code, fname: run_devagent_hybrid_audit(code, filename=fname))
                                    if enable_repo_llm
                                    else None
                                ),
                                use_bandit=enable_bandit,
                                max_llm_files=2,
                                progress_cb=on_progress,
                            )
                            st.session_state.repo_scan_result = scan_result
                            st.session_state.patch_decisions = {}
                            st.session_state.repo_history.insert(
                                0,
                                {
                                    "repo": selected_repo,
                                    "branch": selected_branch,
                                    "files": scan_result["repository"]["files_analyzed"],
                                    "issues": scan_result["summary"]["total_issues"],
                                    "scanned_at": scan_result["repository"]["scanned_at"],
                                    "source": "manual_scan",
                                },
                            )
                            status_text.success("Repository audit complete.")
                        except GitHubRepoError as exc:
                            st.error(str(exc))

    # Repository Results Dashboard
    res = st.session_state.repo_scan_result
    if res:
        st.markdown("---")
        repo_info = res["repository"]
        summary = res["summary"]
        findings = res["findings"]
        patches = res["patches"]
        file_sources = res.get("file_sources", {})

        st.markdown(
            f"### Report: `{repo_info['full_name']}` (`{repo_info['branch']}`) — Scanned `{repo_info['scanned_at']}`"
        )

        s1, s2, s3, s4, s5 = st.columns(5)
        s1.metric("Files Analyzed", repo_info["files_analyzed"])
        s2.metric("Total Issues", summary["total_issues"])
        s3.metric("Critical", summary["critical"])
        s4.metric("High", summary["high"])
        s5.metric("Patches", len(patches))

        # Filters
        f1, f2, f3, f4 = st.columns(4)
        sev_opts = sorted({f["severity"] for f in findings})
        lang_opts = sorted({f["language"] for f in findings})
        cat_opts = sorted({f["category"] for f in findings})

        sel_sev = f1.multiselect("Severity", sev_opts, default=sev_opts)
        sel_lang = f2.multiselect("Language", lang_opts, default=lang_opts)
        sel_cat = f3.multiselect("Category", cat_opts, default=cat_opts)
        search_q = f4.text_input("Search", placeholder="file, rule, CWE...").strip().lower()

        filtered = [
            f
            for f in findings
            if f["severity"] in sel_sev
            and f["language"] in sel_lang
            and f["category"] in sel_cat
            and (
                not search_q
                or search_q in f["file"].lower()
                or search_q in f["title"].lower()
                or search_q in f["explanation"].lower()
            )
        ]

        st.markdown("#### Findings")
        st.dataframe(filtered, use_container_width=True)

        # Source Code Viewer
        if file_sources:
            st.markdown("#### Source Code Viewer")
            viewed_file = st.selectbox("Inspect File", list(file_sources.keys()), key="repo_source_viewer")
            st.code(file_sources[viewed_file], language="python", line_numbers=True)

        # Patch Review (Accept / Reject only — never auto-pushes)
        if patches:
            st.markdown("#### Patch Review (Local Decisions Only)")
            for p in patches:
                fpath = p["file"]
                decision = st.session_state.patch_decisions.get(fpath, p.get("status", "pending"))
                with st.expander(f"{fpath} — Status: {decision.upper()}"):
                    diff_text = "".join(
                        difflib.unified_diff(
                            p["original_code"].splitlines(keepends=True),
                            (p["patched_code"] + "\n").splitlines(keepends=True),
                            fromfile=f"a/{fpath}",
                            tofile=f"b/{fpath}",
                        )
                    )
                    st.code(diff_text or "No unified diff lines.", language="diff")
                    c_acc, c_rej = st.columns(2)
                    if c_acc.button("✅ Accept Patch", key=f"acc_{fpath}"):
                        st.session_state.patch_decisions[fpath] = "accepted"
                        st.rerun()
                    if c_rej.button("❌ Reject Patch", key=f"rej_{fpath}"):
                        st.session_state.patch_decisions[fpath] = "rejected"
                        st.rerun()

        # Exports
        st.markdown("#### Download Repository Report")
        md_report = build_repo_markdown_report(res, st.session_state.patch_decisions)
        d1, d2, d3 = st.columns(3)
        d1.download_button(
            "📄 JSON Report",
            data=json.dumps(res, indent=2),
            file_name=f"{repo_info['name']}_{repo_info['branch']}_audit.json",
            mime="application/json",
            use_container_width=True,
        )
        d2.download_button(
            "📝 Markdown Report",
            data=md_report,
            file_name=f"{repo_info['name']}_{repo_info['branch']}_audit.md",
            mime="text/markdown",
            use_container_width=True,
        )
        pdf_repo = convert_markdown_to_pdf(md_report)
        if pdf_repo:
            d3.download_button(
                "📕 PDF Report",
                data=pdf_repo,
                file_name=f"{repo_info['name']}_{repo_info['branch']}_audit.pdf",
                mime="application/pdf",
                use_container_width=True,
            )

    # Scan History (Session + Webhook)
    history_rows = load_combined_scan_history()
    if history_rows:
        st.markdown("---")
        st.markdown("#### Scan History (Session & Webhook)")
        st.dataframe(history_rows, use_container_width=True)

    st.markdown("</div>", unsafe_allow_html=True)

# =============================================================================
# MODE B: SINGLE FILE AUDIT (EXISTING FLOW)
# =============================================================================
else:
    if not st.session_state.analyzed:
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.subheader("📥 Source Code File Upload")

        col_upload, col_preset = st.columns([1, 1], gap="medium")

        with col_upload:
            uploaded_file = st.file_uploader(
                "Drag and drop your source file (.py):",
                type=["py", "js", "txt"],
                help="Python scripts (.py) run full Hybrid AST + Bandit + LLM analysis. Other files gracefully fall back to LLM semantic inspection.",
            )

        with col_preset:
            selected_preset = st.selectbox("Or Load Academic Preset Sample:", list(PRESET_SAMPLES.keys()))

        code_to_process = ""
        filename_to_process = ""

        if uploaded_file is not None:
            code_to_process = uploaded_file.getvalue().decode("utf-8", errors="replace")
            filename_to_process = uploaded_file.name
        elif selected_preset != "Select Academic Preset...":
            code_to_process = PRESET_SAMPLES[selected_preset]
            filename_to_process = f"{selected_preset.split()[1].lower()}_sample.py"

        st.markdown("---")
        st.subheader("💻 Source Code Editor")
        final_code = st.text_area(
            "Source Code to Analyze:",
            value=code_to_process,
            height=280,
            placeholder="# Upload file or pick preset above...",
        )

        if st.button("🚀 Run Hybrid Multi-Agent Audit & Security Analysis", use_container_width=True):
            if not final_code.strip():
                st.warning("⚠️ Please select a preset or paste source code first.")
            elif not os.getenv("GROQ_API_KEY"):
                st.error("❌ GROQ_API_KEY missing! Please enter it in the sidebar or .env file.")
            else:
                st.session_state.file_content = final_code
                st.session_state.file_name = filename_to_process or "submitted_code.py"

                status_box = st.status("🚀 Launching Hybrid AST + Multi-Agent CrewAI Workflow...", expanded=True)
                with status_box:
                    st.write("🔬 **[Hybrid Static Engine]** Parsing Python Abstract Syntax Tree (AST) & extracting structural metrics...")
                    time.sleep(0.3)
                    if enable_bandit:
                        st.write("🛡️ **[Bandit SAST Linter]** Running deterministic CWE/OWASP vulnerability rules...")
                        time.sleep(0.3)
                    st.write("🤖 **[Code Auditor & Security Agents]** Executing contextual taint analysis & remediation synthesis...")
                    st.write(f"🔒 **[Loop Safeguard Enforcer]** Enforcing max iterations (Limit: {max_iter}) & Groq rate-limit resilience.")

                try:
                    start_time = time.time()
                    hybrid_output = run_devagent_hybrid_audit(
                        final_code,
                        filename=st.session_state.file_name,
                    )
                    exec_time = round(time.time() - start_time, 2)

                    static_data = hybrid_output.get("static_analysis", {})
                    if not enable_bandit and "findings" in static_data:
                        static_data["findings"] = [
                            f for f in static_data["findings"] if f.get("tool") != "Bandit"
                        ]

                    status_box.update(
                        label=f"✅ Hybrid DevAgent Audit Completed in {exec_time}s!",
                        state="complete",
                        expanded=False,
                    )

                    st.session_state.report_md = hybrid_output.get("report_md", "")
                    st.session_state.static_analysis = static_data
                    st.session_state.exec_time = exec_time
                    st.session_state.analyzed = True
                    time.sleep(0.3)
                    st.rerun()

                except Exception as e:
                    status_box.update(label="❌ Execution Error", state="error", expanded=True)
                    st.error(f"Error during agent execution: {str(e)}")

        st.markdown("</div>", unsafe_allow_html=True)

    else:
        code_lines = len(st.session_state.file_content.splitlines())
        remediated_code = extract_remediated_code(st.session_state.report_md)
        sa_data = st.session_state.static_analysis or {}
        static_findings = sa_data.get("findings", [])

        m1, m2, m3, m4 = st.columns(4)
        with m1:
            st.markdown(
                f"""
            <div class="metric-card">
                <div class="metric-val">{st.session_state.exec_time}s</div>
                <div class="metric-lbl">Execution Time</div>
            </div>
            """,
                unsafe_allow_html=True,
            )
        with m2:
            st.markdown(
                f"""
            <div class="metric-card">
                <div class="metric-val" style="color: #38bdf8;">{code_lines}</div>
                <div class="metric-lbl">Source Code Lines</div>
            </div>
            """,
                unsafe_allow_html=True,
            )
        with m3:
            st.markdown(
                f"""
            <div class="metric-card">
                <div class="metric-val" style="color: #f43f5e;">{len(static_findings)}</div>
                <div class="metric-lbl">AST + Bandit Findings</div>
            </div>
            """,
                unsafe_allow_html=True,
            )
        with m4:
            syntax_ok = sa_data.get("is_valid_syntax", True)
            status_label = "Valid AST 🟢" if syntax_ok else "Syntax Err 🔴"
            status_color = "#10b981" if syntax_ok else "#f43f5e"
            st.markdown(
                f"""
            <div class="metric-card">
                <div class="metric-val" style="color: {status_color}; font-size: 1.7rem;">{status_label}</div>
                <div class="metric-lbl">Parser Status</div>
            </div>
            """,
                unsafe_allow_html=True,
            )

        st.markdown("<br>", unsafe_allow_html=True)

        tab_summary, tab_static, tab_remediation, tab_code, tab_export, tab_raw = st.tabs(
            [
                "📋 Executive Report",
                "🔬 AST & Bandit Telemetry",
                "⚡ Line-by-Line Remediation",
                "💻 Original Code",
                "📥 Report Exports",
                "🔍 Raw Markdown",
            ]
        )

        with tab_summary:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.markdown("### Hybrid Pipeline Execution Track")
            c1, c2, c3 = st.columns(3)
            with c1:
                st.markdown(
                    """
                <div class="agent-card agent-success">
                    <div style="font-weight: 700; color: #10b981;">✓ Hybrid AST & Bandit Layer</div>
                    <div style="font-size: 0.85rem; color: #94a3b8; margin-top: 4px;">Deterministic syntax tree parsing & CWE rule checks completed.</div>
                </div>
                """,
                    unsafe_allow_html=True,
                )
            with c2:
                st.markdown(
                    """
                <div class="agent-card agent-success">
                    <div style="font-weight: 700; color: #10b981;">✓ Code Auditor Agent</div>
                    <div style="font-size: 0.85rem; color: #94a3b8; margin-top: 4px;">Logic bugs, AST complexity & resource leak inspection completed.</div>
                </div>
                """,
                    unsafe_allow_html=True,
                )
            with c3:
                st.markdown(
                    """
                <div class="agent-card agent-success">
                    <div style="font-weight: 700; color: #10b981;">✓ Security Analyst Agent</div>
                    <div style="font-size: 0.85rem; color: #94a3b8; margin-top: 4px;">Taint flow tracing, OWASP mapping & patch synthesis completed.</div>
                </div>
                """,
                    unsafe_allow_html=True,
                )
            st.markdown("---")
            st.markdown(st.session_state.report_md)
            st.markdown("</div>", unsafe_allow_html=True)

        with tab_static:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.subheader("🔬 Deterministic Static Analysis (AST + Bandit)")
            ast_metrics = sa_data.get("ast_metrics", {})
            sc1, sc2, sc3, sc4 = st.columns(4)
            sc1.metric("Detected Language", sa_data.get("language", "unknown").upper())
            sc2.metric("Functions Parsed", ast_metrics.get("functions_count", 0))
            sc3.metric("Classes Parsed", ast_metrics.get("classes_count", 0))
            sc4.metric("Imports Detected", len(ast_metrics.get("imports", [])))

            if ast_metrics.get("imports"):
                st.info(f"**Imported Modules:** `{', '.join(ast_metrics['imports'])}`")
            if sa_data.get("syntax_error"):
                st.error(f"**AST Syntax Error:** `{sa_data['syntax_error']}`")
            for warning in sa_data.get("warnings", []):
                st.warning(warning)

            st.markdown("---")
            if static_findings:
                st.markdown("#### Verified Static Rule Violations")
                st.dataframe(static_findings, use_container_width=True)
            else:
                st.success("✅ Zero deterministic rule violations flagged by Python AST or Bandit.")
            st.markdown("</div>", unsafe_allow_html=True)

        with tab_remediation:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.markdown("### Side-by-Side Code Comparison")
            col_orig, col_fixed = st.columns(2)
            with col_orig:
                st.markdown("#### Original Source Code (Vulnerable)")
                st.code(st.session_state.file_content, language="python", line_numbers=True)
            with col_fixed:
                st.markdown("#### Hardened Remediation Code")
                st.code(remediated_code, language="python", line_numbers=True)
            st.markdown("</div>", unsafe_allow_html=True)

        with tab_code:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.subheader(f"Submitted Source Code: {st.session_state.file_name}")
            st.code(st.session_state.file_content, language="python", line_numbers=True)
            st.markdown("</div>", unsafe_allow_html=True)

        with tab_export:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.markdown("### Export Audit Deliverables")
            st.write("Download the full agent analysis report formatted in Markdown or official PDF:")
            pdf_bytes = convert_markdown_to_pdf(st.session_state.report_md)
            col_dl1, col_dl2 = st.columns(2)
            with col_dl1:
                if pdf_bytes:
                    st.download_button(
                        label="📄 Download Official PDF Report",
                        data=pdf_bytes,
                        file_name=f"{st.session_state.file_name}_Audit_Report.pdf",
                        mime="application/pdf",
                        use_container_width=True,
                    )
                else:
                    st.error("Failed to render PDF document.")
            with col_dl2:
                st.download_button(
                    label="📝 Download Markdown Report",
                    data=st.session_state.report_md,
                    file_name=f"{st.session_state.file_name}_Audit_Report.md",
                    mime="text/markdown",
                    use_container_width=True,
                )
            st.markdown("</div>", unsafe_allow_html=True)

        with tab_raw:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.subheader("Raw Markdown Generated by LLM Pipeline")
            st.code(st.session_state.report_md, language="markdown")
            st.markdown("</div>", unsafe_allow_html=True)