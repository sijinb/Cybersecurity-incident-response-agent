"""
app.py
───────
Streamlit Dashboard — Cybersecurity Incident Response Agent

Premium Enterprise-grade UI featuring:
  • Sophisticated Obsidian Black & Midnight Blue glassmorphism theme (#0B0F19 to #111827)
  • Typography: Orbitron headers, Inter sans-serif copy, Fira Code monospace
  • Sleek animated CSS/SVG hardware-accelerated logo (pulsing glow, rotating rings, scanlines)
  • Metallic gradient brand headers (VERIDIAN SECURE)
  • Sleek file uploader drag-and-drop zone with dashed neon border
  • Glassmorphic cards with left-border role colors and pulsing status indicators
  • Safe memory-buffered file uploader & robust format validation checks
"""

import streamlit as st
import json
import uuid
import os
from config import LLM_API_KEY
from orchestrator.graph import incident_response_app

# ═══════════════════════════════════════════════════════════════════════════════
# Page configuration — must be the first Streamlit command
# ═══════════════════════════════════════════════════════════════════════════════
st.set_page_config(
    page_title="CIR Agent — Incident Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ═══════════════════════════════════════════════════════════════════════════════
# State Management — initialization
# ═══════════════════════════════════════════════════════════════════════════════
if "thread_id" not in st.session_state:
    st.session_state.thread_id = None
if "run_state" not in st.session_state:
    st.session_state.run_state = "idle"  # idle | paused | completed
if "graph_state" not in st.session_state:
    st.session_state.graph_state = {}
if "target_ip_val" not in st.session_state:
    st.session_state.target_ip_val = "127.0.0.1"

# ═══════════════════════════════════════════════════════════════════════════════
# Animated CSS/SVG Logo Template
# ═══════════════════════════════════════════════════════════════════════════════
logo_html = """
<div class="logo-container">
  <svg class="cyber-shield" viewBox="0 0 100 100" width="95" height="95">
    <!-- Outer rotating radar/matrix circles -->
    <circle class="radar-ring" cx="50" cy="50" r="45" fill="none" stroke="#00F2FE" stroke-width="1.5" stroke-dasharray="10 6 3 6" />
    <circle class="radar-ring-inner" cx="50" cy="50" r="38" fill="none" stroke="rgba(168, 85, 247, 0.4)" stroke-width="1" stroke-dasharray="6 12" />
    <!-- Shield path -->
    <path class="shield-body" d="M50 20 C62 20 72 26 72 35 C72 60 50 80 50 80 C50 80 28 60 28 35 C28 26 38 20 50 20 Z" fill="rgba(15, 23, 42, 0.7)" stroke="#00F2FE" stroke-width="2.5" />
    <!-- Inner glowing shield detail -->
    <path class="shield-core" d="M50 26 C58 26 65 30 65 37 C65 54 50 70 50 70 C50 70 35 54 35 37 C35 30 42 26 50 26 Z" fill="none" stroke="#A855F7" stroke-width="1.5" stroke-dasharray="4 2" />
    <!-- Scanning horizontal bar -->
    <line class="scan-line" x1="25" y1="20" x2="75" y2="20" stroke="#00F2FE" stroke-width="2" />
  </svg>
</div>
"""

# ═══════════════════════════════════════════════════════════════════════════════
# High-End Cyber Dashboard CSS Injection
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown("""
<style>
  /* ── Typography & Google Fonts ─────────────────────────────────────────── */
  @import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@400;500;700;800;900&family=Inter:wght@300;400;500;600;700;800&family=Fira+Code:wght@400;500;600&display=swap');

  /* Top-level page container background override */
  [data-testid="stAppViewContainer"], 
  .stApp {
    background: radial-gradient(circle at 10% 20%, #111827 0%, #0B0F19 90%) !important;
    background-color: #0B0F19 !important;
    color: #E2E8F0 !important;
    font-family: 'Inter', sans-serif !important;
  }

  /* Header banner background */
  [data-testid="stHeader"] {
    background-color: rgba(11, 15, 25, 0.4) !important;
    backdrop-filter: blur(12px) !important;
    border-bottom: 1px solid rgba(255, 255, 255, 0.02) !important;
  }

  /* Sidebar styling */
  [data-testid="stSidebar"] {
    background-color: #070A14 !important;
    border-right: 1px solid #1E293B !important;
  }

  /* Typography & Headings */
  h1, h2, h3, h4, h5, h6 {
    font-family: 'Inter', sans-serif !important;
    font-weight: 800 !important;
    color: #F8FAFC !important;
    letter-spacing: -0.025em !important;
  }

  /* Brand Typography accents */
  .brand-header {
    font-family: 'Orbitron', sans-serif !important;
    font-size: 2.3rem !important;
    font-weight: 800 !important;
    letter-spacing: 0.05em !important;
    text-transform: uppercase !important;
    background: linear-gradient(to right, #FFFFFF, #00F2FE) !important;
    -webkit-background-clip: text !important;
    -webkit-text-fill-color: transparent !important;
    filter: drop-shadow(0 0 10px rgba(0, 242, 254, 0.3)) !important;
  }

  .brand-subtitle {
    font-family: 'Inter', sans-serif !important;
    font-size: 0.85rem !important;
    color: #A855F7 !important; /* Electric purple */
    font-weight: 700 !important;
    letter-spacing: 0.2em !important;
    text-transform: uppercase !important;
    margin-bottom: 2px !important;
  }

  /* Code blocks & monospace */
  code, pre {
    font-family: 'Fira Code', monospace !important;
    background-color: #050811 !important;
    color: #38BDF8 !important;
    border: 1px solid #1E293B !important;
    border-radius: 10px !important;
    padding: 14px !important;
  }

  /* ── Custom Cards for separating Agent sections (Glassmorphic) ─────────── */
  .agent-card {
    background: rgba(15, 23, 42, 0.45) !important;
    backdrop-filter: blur(12px) !important;
    -webkit-backdrop-filter: blur(12px) !important;
    border: 1px solid rgba(0, 242, 254, 0.12) !important;
    border-radius: 16px !important;
    padding: 26px !important;
    margin-bottom: 28px !important;
    box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.5), 0 10px 10px -5px rgba(0, 0, 0, 0.3) !important;
    animation: fadeInUp 0.8s cubic-bezier(0.16, 1, 0.3, 1) !important;
    transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1) !important;
  }
  
  .agent-card:hover {
    border-color: rgba(0, 242, 254, 0.35) !important;
    box-shadow: 0 20px 30px rgba(0, 242, 254, 0.12) !important;
    transform: translateY(-2px) !important;
  }

  /* Role specific card highlights */
  .card-log-analyzer {
    border-left: 4px solid #00F2FE !important;
  }
  .card-threat-hunter {
    border-left: 4px solid #F59E0B !important;
  }
  .card-remediation {
    border-left: 4px solid #10B981 !important;
  }
  .card-report {
    border-left: 4px solid #A855F7 !important;
  }

  .agent-card-title {
    font-size: 1.3rem !important;
    font-weight: 800 !important;
    color: #F8FAFC !important;
    margin-bottom: 16px !important;
    border-bottom: 1px solid rgba(255, 255, 255, 0.04) !important;
    padding-bottom: 10px !important;
    display: flex !important;
    align-items: center !important;
    gap: 10px !important;
  }

  /* ── Status Dots ───────────────────────────────────────────────────────── */
  .status-dot {
    height: 10px;
    width: 10px;
    border-radius: 50%;
    display: inline-block;
    vertical-align: middle;
  }
  .dot-cyan {
    background-color: #00F2FE;
    box-shadow: 0 0 10px #00F2FE;
  }
  .dot-amber {
    background-color: #F59E0B;
    box-shadow: 0 0 10px #F59E0B;
  }
  .dot-emerald {
    background-color: #10B981;
    box-shadow: 0 0 10px #10B981;
  }
  .dot-purple {
    background-color: #A855F7;
    box-shadow: 0 0 10px #A855F7;
  }
  
  /* Blink/pulse effect for active dots */
  .pulsing-dot {
    animation: blink 1.5s infinite;
  }
  @keyframes blink {
    0% { opacity: 0.4; }
    50% { opacity: 1; }
    100% { opacity: 0.4; }
  }

  /* ── Logo Hardware Accelerated Animations ───────────────────────────────── */
  .logo-container {
    display: flex;
    justify-content: center;
    align-items: center;
    margin-top: 10px;
    margin-bottom: 20px;
    position: relative;
  }
  .cyber-shield {
    filter: drop-shadow(0 0 10px rgba(0, 242, 254, 0.35));
  }
  .radar-ring {
    transform-origin: center;
    animation: rotateRing 8s linear infinite;
  }
  .radar-ring-inner {
    transform-origin: center;
    animation: rotateRingBack 12s linear infinite;
  }
  .shield-body {
    animation: shieldGlow 3s ease-in-out infinite alternate;
  }
  .scan-line {
    animation: scanEffect 3s ease-in-out infinite;
    opacity: 0.8;
  }
  
  @keyframes rotateRing {
    from { transform: rotate(0deg); }
    to { transform: rotate(360deg); }
  }
  @keyframes rotateRingBack {
    from { transform: rotate(360deg); }
    to { transform: rotate(0deg); }
  }
  @keyframes shieldGlow {
    0% {
      stroke: #00F2FE;
      filter: drop-shadow(0 0 4px rgba(0, 242, 254, 0.3));
    }
    100% {
      stroke: #A855F7;
      filter: drop-shadow(0 0 12px rgba(168, 85, 247, 0.7));
    }
  }
  @keyframes scanEffect {
    0% {
      y1: 22;
      y2: 22;
      opacity: 0;
    }
    10% {
      opacity: 1;
    }
    90% {
      opacity: 1;
    }
    100% {
      y1: 76;
      y2: 76;
      opacity: 0;
    }
  }

  /* ── Fade-in Slide Animation ───────────────────────────────────────────── */
  @keyframes fadeInUp {
    from {
      opacity: 0;
      transform: translateY(16px);
    }
    to {
      opacity: 1;
      transform: translateY(0);
    }
  }

  /* ── Severity Badges ───────────────────────────────────────────────────── */
  .badge-critical {
    background: #EF4444; /* Crimson */
    color: #fff;
    padding: 3px 12px;
    border-radius: 6px;
    font-weight: 700;
    font-size: 0.75rem;
    letter-spacing: 0.05em;
  }
  .badge-high {
    background: #F59E0B; /* Amber */
    color: #fff;
    padding: 3px 12px;
    border-radius: 6px;
    font-weight: 700;
    font-size: 0.75rem;
    letter-spacing: 0.05em;
  }
  .badge-medium {
    background: #EAB308; /* Yellow */
    color: #111;
    padding: 3px 12px;
    border-radius: 6px;
    font-weight: 700;
    font-size: 0.75rem;
    letter-spacing: 0.05em;
  }
  .badge-low {
    background: #10B981; /* Emerald */
    color: #fff;
    padding: 3px 12px;
    border-radius: 6px;
    font-weight: 700;
    font-size: 0.75rem;
    letter-spacing: 0.05em;
  }

  /* ── Streamlit Native Inputs ───────────────────────────────────────────── */
  input[type="text"] {
    background-color: #090E18 !important;
    border: 1px solid #1E293B !important;
    color: #F8FAFC !important;
    border-radius: 8px !important;
  }

  /* ── Premium Button overrides with smooth hover transitions ───────────── */
  div.stButton > button {
    background: linear-gradient(135deg, #00F2FE 0%, #0369A1 100%) !important; /* Cyber cyan-blue gradient */
    color: #ffffff !important;
    border: 1px solid #00F2FE !important;
    border-radius: 8px !important;
    padding: 12px 28px !important;
    font-weight: 700 !important;
    font-size: 0.95rem !important;
    transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1) !important;
    box-shadow: 0 0 15px rgba(0, 242, 254, 0.35) !important;
    width: 100%;
  }

  div.stButton > button:hover {
    background: linear-gradient(135deg, #00F2FE 0%, #0EA5E9 100%) !important;
    transform: translateY(-2px) scale(1.02) !important;
    box-shadow: 0 0 25px rgba(0, 242, 254, 0.6) !important;
    border-color: #00F2FE !important;
  }

  div.stButton > button:active {
    transform: translateY(1px) !important;
  }

  /* Primary / Action button (Emerald Green Glow) */
  div.stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #10B981 0%, #059669 100%) !important;
    border: 1px solid #10B981 !important;
    box-shadow: 0 4px 15px rgba(16, 185, 129, 0.3) !important;
  }

  div.stButton > button[kind="primary"]:hover {
    background: linear-gradient(135deg, #34D399 0%, #10B981 100%) !important;
    box-shadow: 0 8px 25px rgba(16, 185, 129, 0.5) !important;
    border-color: #34D399 !important;
  }

  /* Secondary button (Slate/Danger/Reset) */
  div.stButton > button[kind="secondary"] {
    background: #111827 !important;
    color: #94A3B8 !important;
    border: 1px solid #1F2937 !important;
    box-shadow: none !important;
  }

  div.stButton > button[kind="secondary"]:hover {
    background: #1F2937 !important;
    color: #F8FAFC !important;
    border-color: #374151 !important;
  }

  /* ── HITL Callout Pulse Border ───────────────────────────────────────────── */
  .hitl-pulse-card {
    background-color: #111A2E !important;
    border: 2px solid #E6B800 !important;
    border-radius: 16px !important;
    padding: 28px !important;
    margin: 28px 0 !important;
    animation: pulse 2s infinite !important;
  }
  .hitl-pulse-title {
    color: #E6B800 !important;
    font-size: 1.3rem !important;
    font-weight: 800 !important;
    margin-bottom: 10px !important;
    display: flex !important;
    align-items: center !important;
    gap: 10px !important;
  }
  .hitl-pulse-desc {
    color: #E2E8F0 !important;
    font-size: 1rem !important;
    margin-bottom: 0px !important;
  }

  @keyframes pulse {
    0% {
      box-shadow: 0 0 0 0 rgba(230, 184, 0, 0.4);
      border-color: #e6b800;
    }
    70% {
      box-shadow: 0 0 0 15px rgba(230, 184, 0, 0);
      border-color: rgba(230, 184, 0, 0.4);
    }
    100% {
      box-shadow: 0 0 0 0 rgba(230, 184, 0, 0);
      border-color: #e6b800;
    }
  }

  /* ── Drag & Drop File Uploader Zone ────────────────────────────────────── */
  div[data-testid="stFileUploader"] {
    background-color: rgba(15, 23, 42, 0.5) !important;
    border: 1px dashed rgba(0, 242, 254, 0.3) !important;
    border-radius: 12px !important;
    padding: 16px !important;
    transition: border-color 0.3s ease !important;
  }
  div[data-testid="stFileUploader"]:hover {
    border-color: #00F2FE !important;
  }

  /* ── Table Styling ─────────────────────────────────────────────────────── */
  div[data-testid="stTable"] table {
    background-color: #0F172A !important;
    color: #E2E8F0 !important;
    border-collapse: collapse !important;
    border-radius: 10px !important;
    overflow: hidden !important;
  }
  
  div[data-testid="stTable"] th {
    background-color: #1E293B !important;
    color: #38BDF8 !important;
    font-weight: 700 !important;
    padding: 12px 16px !important;
  }

  div[data-testid="stTable"] td {
    padding: 12px 16px !important;
    border-bottom: 1px solid #1E293B !important;
  }
</style>
""", unsafe_allow_html=True)

# ═══════════════════════════════════════════════════════════════════════════════
# Header — logo and project title
# ═══════════════════════════════════════════════════════════════════════════════
col_logo, col_title = st.columns([1, 8])
with col_logo:
    st.markdown(logo_html, unsafe_allow_html=True)
with col_title:
    st.markdown("""
    <div style="margin-top: 5px;">
        <div class="brand-subtitle">VERIDIAN SECURE • STATEFUL MULTI-AGENT RESPONSE</div>
        <div class="brand-header">Incident Command Center</div>
    </div>
    """, unsafe_allow_html=True)
st.divider()

# ═══════════════════════════════════════════════════════════════════════════════
# Sidebar — pipeline configuration controls
# ═══════════════════════════════════════════════════════════════════════════════
with st.sidebar:
    # Sidebar Premium CSS/SVG Animated Logo
    st.markdown(logo_html, unsafe_allow_html=True)
    st.markdown("""
    <div style='text-align: center; margin-top: -15px; margin-bottom: 25px;'>
        <div style='font-family: "Orbitron", sans-serif; font-size: 1.25rem; font-weight: 800; color: #00F2FE; letter-spacing: 0.05em;'>VERIDIAN SECURE</div>
        <div style='font-size: 0.7rem; color: #64748B; text-transform: uppercase; letter-spacing: 0.15em; margin-top: 2px;'>Incident Command Ops</div>
    </div>
    """, unsafe_allow_html=True)
    
    st.header("⚙️ Configuration")
    
    # Debug LLM API Key (masked)
    key_display = f"{LLM_API_KEY[:6]}...{LLM_API_KEY[-4:]}" if len(LLM_API_KEY) > 10 else "NOT_SET"
    st.markdown(f"🔑 **LLM Key**: `{key_display}`")

    # Safe File Uploader Widget (Dashed Neon Drag-and-drop zone)
    uploaded_file = st.file_uploader(
        "Upload Log File (.log, .txt)",
        type=["log", "txt"],
        help="Securely upload your OpenSSH syslog or auth log for analysis."
    )

    # Checkbox to fall back to sample SSH log
    use_sample = st.checkbox(
        "Use Built-in Sample Log File",
        value=(uploaded_file is None),
        help="Use data/sample_logs/SSH_2k.log if no file is uploaded."
    )

    # Scan target IP
    target_ip = st.text_input(
        "Scan Target IP",
        value=st.session_state.target_ip_val,
        help="⚠️ Only scan hosts you own or have permission to test.",
    )

    is_active = st.session_state.run_state in ["paused", "completed"]
    
    # Run button with premium gradient transitions
    run_pipeline = st.button(
        "🚀 Run Incident Response Pipeline",
        use_container_width=True,
        disabled=is_active,
    )

    if is_active:
        st.info("Pipeline currently active. Confirm or Reset on the right panel.")

    st.divider()

    st.markdown("**Multi-Agent SOC Team**")
    st.markdown(
        "- 📥 **Log Analyzer**: In-memory parsing & indexing\n"
        "- 🔍 **Threat Hunter**: Rule-based & LLM triage (MITRE)\n"
        "- 🛠️ **Remediation**: Vulnerability scanning & firewall mitigation"
    )
    st.markdown("- ⏳ **HITL Guard**: Pause before patch execution")

# ═══════════════════════════════════════════════════════════════════════════════
# State Trigger Logic
# ═══════════════════════════════════════════════════════════════════════════════
if run_pipeline:
    log_content = None
    filepath = None

    # Step 1: In-memory stream extraction
    if uploaded_file is not None:
        try:
            log_content = uploaded_file.getvalue().decode("utf-8", errors="replace")
            if not log_content.strip():
                st.sidebar.error("❌ The uploaded file is empty. Please upload a valid log file.")
                st.stop()
        except Exception as e:
            st.sidebar.error(f"❌ Failed to parse uploaded file stream: {e}")
            st.stop()
    elif use_sample:
        filepath = "data/sample_logs/SSH_2k.log"
        # Validate that sample log exists
        if not os.path.exists(filepath):
            st.sidebar.error(f"❌ Sample log file not found at '{filepath}'. Please upload a log file.")
            st.stop()
    else:
        st.sidebar.error("❌ Please upload a log file or check 'Use Built-in Sample Log File'.")
        st.stop()

    # Initialize graph session
    st.session_state.thread_id = str(uuid.uuid4())
    st.session_state.target_ip_val = target_ip
    st.session_state.run_state = "paused"

    # Step 2: Invoke the first stages of the LangGraph multi-agent pipeline
    with st.spinner("Invoking Log Analyzer and Threat Hunter Agents..."):
        config = {"configurable": {"thread_id": st.session_state.thread_id}}
        initial_state = {
            "log_content": log_content,
            "filepath": filepath,
            "target_ip": target_ip,
        }
        # Runs up to the breakpoint before remediation_agent
        state = incident_response_app.invoke(initial_state, config)
        st.session_state.graph_state = state
    st.rerun()

# ═══════════════════════════════════════════════════════════════════════════════
# Dashboard Content Rendering
# ═══════════════════════════════════════════════════════════════════════════════
if st.session_state.run_state == "idle":
    st.info("👋 Welcome! Upload a log file in the sidebar and click **🚀 Run Incident Response Pipeline** to start analysis.")

else:
    # ── Progress indicator ────────────────────────────────────────────────────
    progress_val = 50 if st.session_state.run_state == "paused" else 100
    progress_text = (
        "⏸️ Breakpoint Intercepted: Awaiting SOC Analyst Approval"
        if st.session_state.run_state == "paused"
        else "✅ Complete: Remediation Completed"
    )
    st.progress(progress_val, text=progress_text)
    st.divider()

    # ══════════════════════════════════════════════════════════════════════════
    # Section 1: Log Ingest & Stats (Log Analyzer Agent)
    # ══════════════════════════════════════════════════════════════════════════
    st.markdown('''
    <div class="agent-card card-log-analyzer">
        <div class="agent-card-title">
            <span class="status-dot dot-cyan"></span>
            📥 Log Analyzer Agent
        </div>
    ''', unsafe_allow_html=True)
    
    logs_output = st.session_state.graph_state.get("logs", "")
    st.code(logs_output if logs_output else "No log output.", language="text")
    
    # In-memory validation notification if zero logs parsed
    if "Indexed 0 log entries" in logs_output:
        st.warning("⚠️ **Log Parse Alert:** Zero log lines were successfully parsed. Ensure the uploaded log file matches the OpenSSH authentication layout (contains 'Failed/Accepted password for...').")
        
    st.markdown('</div>', unsafe_allow_html=True)

    # ══════════════════════════════════════════════════════════════════════════
    # Section 2: Threat Detections (Threat Hunter Agent)
    # ══════════════════════════════════════════════════════════════════════════
    st.markdown('''
    <div class="agent-card card-threat-hunter">
        <div class="agent-card-title">
            <span class="status-dot dot-amber"></span>
            🔍 Threat Hunter Agent
        </div>
    ''', unsafe_allow_html=True)
    
    detections = st.session_state.graph_state.get("detections", [])

    if detections:
        for finding in detections:
            triage_text = finding.get("triage", "").upper()

            severity_class = (
                "badge-critical" if "CRITICAL" in triage_text else
                "badge-high"     if "HIGH"     in triage_text else
                "badge-medium"   if "MEDIUM"   in triage_text else
                "badge-low"
            )
            severity_label = (
                "CRITICAL" if "CRITICAL" in triage_text else
                "HIGH"     if "HIGH"     in triage_text else
                "MEDIUM"   if "MEDIUM"   in triage_text else
                "LOW"
            )

            st.markdown(
                f"**{finding['src_ip']}** — {finding['fail_count']} failed logins &nbsp;"
                f"<span class='{severity_class}'>{severity_label}</span>",
                unsafe_allow_html=True,
            )

            with st.expander("Triage Logic & MITRE ATT&CK Mapping"):
                st.text(finding.get("triage", "—"))
    else:
        st.success("No brute-force threats detected.")
        
    st.markdown('</div>', unsafe_allow_html=True)

    # ══════════════════════════════════════════════════════════════════════════
    # Human-in-the-Loop Interruption Block
    # ══════════════════════════════════════════════════════════════════════════
    if st.session_state.run_state == "paused":
        st.markdown(
            f"""
            <div class="hitl-pulse-card">
                <div class="hitl-pulse-title">
                    <span class="status-dot dot-amber pulsing-dot"></span>
                    ⚠️ Human-in-the-Loop Breakpoint Intercepted
                </div>
                <div class="hitl-pulse-desc">
                    <strong>Remediation Agent Intercepted:</strong> The Threat Hunter Agent has completed analysis. Before the Remediation Agent runs active vulnerability scans on <strong>{st.session_state.target_ip_val}</strong> and generates simulated blocking rules, you must confirm the action plan.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        
        col1, col2 = st.columns([1, 6])
        with col1:
            confirm = st.button("Confirm Block & Patch", type="primary", use_container_width=True)
        with col2:
            abort = st.button("Abort Pipeline", type="secondary")

        if confirm:
            with st.spinner("Remediation Agent executing active tools and RAG synthesis..."):
                config = {"configurable": {"thread_id": st.session_state.thread_id}}
                # Resume graph by passing None to invoke
                state = incident_response_app.invoke(None, config)
                st.session_state.graph_state = state
                st.session_state.run_state = "completed"
            st.rerun()

        if abort:
            st.session_state.thread_id = None
            st.session_state.graph_state = {}
            st.session_state.run_state = "idle"
            st.rerun()

    # ══════════════════════════════════════════════════════════════════════════
    # Section 3: Discovered CVEs and Remediation Rules (Remediation Agent)
    # ══════════════════════════════════════════════════════════════════════════
    if st.session_state.run_state == "completed":
        st.markdown('''
        <div class="agent-card card-remediation">
            <div class="agent-card-title">
                <span class="status-dot dot-emerald"></span>
                🛠️ Remediation & Patching Agent Output
            </div>
        ''', unsafe_allow_html=True)

        col_left, col_right = st.columns(2)

        with col_left:
            st.subheader("🔓 Discovered Host Vulnerabilities")
            vulns = st.session_state.graph_state.get("vulns", [])
            if vulns:
                table_data = [
                    {
                        "CVE ID":    v.get("cve_id", "—"),
                        "Product":   f"{v.get('product', '')} {v.get('version', '')}".strip(),
                        "CVSS":      v.get("cvss_score", "—"),
                        "Port":      v.get("port", "—"),
                        "Service":   v.get("service", "—"),
                    }
                    for v in vulns
                ]
                st.table(table_data)
            else:
                st.success("No active CVEs identified for open services.")

        with col_right:
            st.subheader("🛡️ Generated Security Rules (Simulated)")
            commands = st.session_state.graph_state.get("remediation_commands", [])
            if commands:
                st.code("\n".join(commands), language="bash")
            else:
                st.info("No active block rules generated.")

        st.markdown('</div>', unsafe_allow_html=True)

        # ══════════════════════════════════════════════════════════════════════════
        # Section 4: Incident Report (Remediation Agent Synthesis)
        # ══════════════════════════════════════════════════════════════════════════
        st.markdown('''
        <div class="agent-card card-report">
            <div class="agent-card-title">
                <span class="status-dot dot-purple"></span>
                📋 Final Incident Remediation Report
            </div>
        ''', unsafe_allow_html=True)
        
        report_md = st.session_state.graph_state.get("report", "_No report generated._")
        st.markdown(report_md)

        # Download Report
        st.download_button(
            label="⬇️ Download Incident Report (.md)",
            data=report_md.encode("utf-8"),
            file_name="incident_remediation_report.md",
            mime="text/markdown",
        )

        st.markdown('</div>', unsafe_allow_html=True)

        st.divider()
        
        # Reset Dashboard button
        if st.button("🔄 Start New Analysis", type="secondary"):
            st.session_state.thread_id = None
            st.session_state.graph_state = {}
            st.session_state.run_state = "idle"
            st.rerun()

    # ══════════════════════════════════════════════════════════════════════════
    # Raw Pipeline State (debug view)
    # ══════════════════════════════════════════════════════════════════════════
    with st.expander("🔧 Raw Pipeline State (debug)"):
        debug_state = {k: v for k, v in st.session_state.graph_state.items() if k != "report"}
        st.json(debug_state)
