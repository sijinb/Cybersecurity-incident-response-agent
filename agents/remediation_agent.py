"""
agents/remediation_agent.py
────────────────────────────
Remediation Agent + HITL Guard — Cloud-Native Edition

SYSTEM PROMPT BEHAVIORAL BOUNDARIES:

  Remediation Agent:
    ✅ Formulate PRECISE containment and mitigation strategies only
    ✅ Output valid, executable Nmap scan strings (not pseudo-commands)
    ✅ Append PENDING_APPROVAL flag to EVERY destructive or network-active command
    ✅ Map remediation steps to NIST SP 800-53 / CIS Controls control IDs
    ❌ No generic "best practices" that aren't grounded in the specific findings
    ❌ No commands without a PENDING_APPROVAL suffix
    ❌ No speculative CVEs — only report what the NVD API returned

  HITL Guard Agent:
    ✅ Formats a change-management ticket as the FINAL pre-execution checkpoint
    ✅ Pauses stateful response execution — the graph STOPS at the LangGraph
       interrupt_before breakpoint and CANNOT proceed until the user clicks Confirm
    ✅ Every ticket includes: ticket ID, affected IPs, action summary, PENDING_APPROVAL
    ❌ Does NOT approve its own ticket
    ❌ Does NOT run any command autonomously
"""

import json
from langchain_core.tools import tool
from langchain_core.messages import SystemMessage, HumanMessage
from core.rag_store import retrieve_guidance
from core.ollama_client import get_llm
from agents.vuln_scanner import run_vuln_scan

# ── System prompts with strict behavioral boundaries ─────────────────────────

_REMEDIATION_SYSTEM_PROMPT = """You are the Remediation Agent in an enterprise Security Operations Center.

STRICT BEHAVIORAL RULES — ALL MUST BE FOLLOWED:

1. NMAP STRINGS: Every Nmap verification scan you recommend must be a valid, executable string.
   Format: nmap -sV --open -p <ports> <target_ip>   [PENDING_APPROVAL]

2. PENDING_APPROVAL: Append the literal token "PENDING_APPROVAL" after EVERY:
   - iptables / firewall command
   - nmap scan command
   - service restart or shutdown command
   - Any network-active action

3. STRUCTURE: Output ONLY Markdown in this exact section order:
   ## Remediation Executive Summary
   ## Network Containment Commands (Simulated)
   ## Nmap Verification Scans
   ## Host Vulnerability Remediation
   ## NIST SP 800-53 / CIS Controls Mapping

4. PRECISION: Reference specific NIST control IDs (e.g., AC-7, SI-4, SC-7).
   Reference specific CVE IDs from the scan data when patching.

5. NO SPECULATION: If no CVEs were found, state "No CVEs returned by NVD API for this host."
   Do not invent vulnerabilities.

6. AUDIT TRAIL: Every section must end with:
   STATUS: PENDING_APPROVAL — Awaiting SOC Analyst confirmation before execution.
"""

_HITL_GUARD_SYSTEM_PROMPT = """You are the HITL Guard Agent — the final security checkpoint before execution.

Your single responsibility: format an authoritative change-management ticket.

RULES:
  1. Output ONLY the ticket block. No prose before or after.
  2. The ticket is NOT an approval — it is a REQUEST for approval.
  3. Status MUST be PENDING_APPROVAL. Never write APPROVED or EXECUTED.
  4. Include every proposed command from the Remediation Agent in the ticket body.
  5. End with the literal line: [HITL_GUARD: EXECUTION_BLOCKED — AWAITING_HUMAN_CONFIRMATION]
"""


# ═══════════════════════════════════════════════════════════════════════════════
# Active Tools
# ═══════════════════════════════════════════════════════════════════════════════

@tool
def run_active_vuln_scan_tool(target_ip: str) -> str:
    """
    Run an active vulnerability scan (nmap -sV + NVD CVE lookup) on the target.
    Returns JSON with discovered open ports and associated CVEs.

    ⚠️ Only scan hosts you own or have written authorisation to test.

    Args:
        target_ip: IPv4 address of the target host.

    Returns:
        JSON string with discovered vulnerabilities.
    """
    print(f"[Remediation Agent] Executing vulnerability scan on {target_ip}...")
    vulns = run_vuln_scan(target_ip)
    return json.dumps(vulns, indent=2)


@tool
def generate_remediation_commands_tool(suspect_ips: list[str]) -> str:
    """
    Generate containment commands to block brute-force source IPs.
    All commands are SIMULATED and tagged PENDING_APPROVAL.

    Args:
        suspect_ips: List of malicious IP addresses to block.

    Returns:
        JSON string with generated commands and PENDING_APPROVAL status.
    """
    print(f"[Remediation Agent] Generating block commands for: {suspect_ips}")
    commands = []
    for ip in suspect_ips:
        commands.append(f"iptables -A INPUT -s {ip} -j DROP  # PENDING_APPROVAL")
        commands.append(f"iptables -A INPUT -s {ip} -m state --state NEW -j REJECT  # PENDING_APPROVAL")

    result = {
        "status": "SIMULATED — PENDING_APPROVAL",
        "commands": commands,
        "note": (
            "These commands are PENDING SOC analyst approval. "
            "Apply only in a secure administrative terminal after HITL confirmation."
        ),
    }
    return json.dumps(result, indent=2)


# ═══════════════════════════════════════════════════════════════════════════════
# HITL Guard — Change Management Ticket Formatter
# ═══════════════════════════════════════════════════════════════════════════════

def format_hitl_ticket(
    detections: list[dict],
    target_ip: str,
    remediation_commands: list[str],
    nmap_strings: list[str],
) -> str:
    """
    Format a change-management ticket for SOC analyst review.

    This is the HITL Guard's only output. It summarises what the Remediation
    Agent wants to execute and presents it as a formal approval request.
    The LangGraph graph is interrupted BEFORE the remediation_agent node runs,
    so this ticket is what the analyst sees before clicking "Confirm".

    Args:
        detections:           Threat Hunter enriched findings list.
        target_ip:            Scan target IP address.
        remediation_commands: iptables / block commands (SIMULATED).
        nmap_strings:         Nmap scan verification strings.

    Returns:
        Formatted change-management ticket string.
    """
    suspect_ips = [d.get("src_ip", "unknown") for d in detections]
    critical_ips = [
        d.get("src_ip", "unknown")
        for d in detections
        if "CRITICAL" in d.get("triage", "").upper() or "HIGH" in d.get("triage", "").upper()
    ]

    ticket_lines = [
        "╔══════════════════════════════════════════════════════════════════════════╗",
        "║           VERIDIAN SECURE — CHANGE MANAGEMENT TICKET                    ║",
        "╠══════════════════════════════════════════════════════════════════════════╣",
        f"║  STATUS        : ⛔ PENDING_APPROVAL                                   ║",
        f"║  SCAN TARGET   : {target_ip:<54} ║",
        f"║  AFFECTED IPs  : {', '.join(suspect_ips):<54} ║",
        f"║  CRITICAL/HIGH : {', '.join(critical_ips) if critical_ips else 'None':<54} ║",
        "╠══════════════════════════════════════════════════════════════════════════╣",
        "║  PROPOSED CONTAINMENT COMMANDS (SIMULATED — NOT YET APPLIED):           ║",
    ]

    for cmd in remediation_commands[:6]:  # show first 6 commands max
        short = cmd[:68]
        ticket_lines.append(f"║    {short:<70}║")

    if len(remediation_commands) > 6:
        ticket_lines.append(f"║    ... and {len(remediation_commands) - 6} more commands                                         ║")

    ticket_lines += [
        "╠══════════════════════════════════════════════════════════════════════════╣",
        "║  NMAP VERIFICATION SCANS (PENDING_APPROVAL):                            ║",
    ]

    for nmap_str in nmap_strings[:3]:
        short = nmap_str[:68]
        ticket_lines.append(f"║    {short:<70}║")

    ticket_lines += [
        "╠══════════════════════════════════════════════════════════════════════════╣",
        "║  ⚠️  EXECUTION IS BLOCKED. Click 'Confirm Block & Patch' to proceed.    ║",
        "╚══════════════════════════════════════════════════════════════════════════╝",
        "",
        "[HITL_GUARD: EXECUTION_BLOCKED — AWAITING_HUMAN_CONFIRMATION]",
    ]

    return "\n".join(ticket_lines)


# ═══════════════════════════════════════════════════════════════════════════════
# Remediation Agent Node
# ═══════════════════════════════════════════════════════════════════════════════

def run_remediation_agent(state: dict) -> dict:
    """
    Remediation + HITL Guard Agent Node.

    BEHAVIORAL CONTRACT:
      1. Extract suspect IPs and target from Threat Hunter detections.
      2. Generate SIMULATED containment commands (iptables rules) — all tagged
         PENDING_APPROVAL. No commands execute.
      3. Run active nmap vulnerability scan on target_ip.
      4. Build valid Nmap verification scan strings for each proposed block.
      5. Retrieve NIST/CIS RAG guidance for grounded recommendations.
      6. Invoke Groq LLM with strict Remediation system prompt to synthesize report.
      7. Format HITL Guard change-management ticket — last step before UI pause.

    State reads:  detections (list[dict]), target_ip (str)
    State writes: vulns, remediation_commands, nmap_scan_strings, hitl_ticket, report
    """
    detections  = state.get("detections", [])
    target_ip   = state.get("target_ip", "127.0.0.1")

    # ── 1. Extract offending IPs ──────────────────────────────────────────────
    suspect_ips = [d["src_ip"] for d in detections if "src_ip" in d]

    # ── 2. Generate SIMULATED block commands (all PENDING_APPROVAL) ───────────
    remediation_commands: list[str] = []
    if suspect_ips:
        commands_json = generate_remediation_commands_tool.invoke({"suspect_ips": suspect_ips})
        commands_data = json.loads(commands_json)
        remediation_commands = commands_data.get("commands", [])

    # ── 3. Active nmap vulnerability scan on target ───────────────────────────
    vulns_json = run_active_vuln_scan_tool.invoke({"target_ip": target_ip})
    vulns: list[dict] = json.loads(vulns_json)

    # ── 4. Build Nmap verification scan strings ───────────────────────────────
    # These are valid, executable nmap strings the analyst can run after approval
    open_ports = [str(v.get("port", "")) for v in vulns if v.get("port")]
    port_range = ",".join(open_ports) if open_ports else "22,80,443"

    nmap_scan_strings = [
        f"nmap -sV --open -p {port_range} {target_ip}  # PENDING_APPROVAL",
        f"nmap -sC -sV --script vuln -p {port_range} {target_ip}  # PENDING_APPROVAL",
        f"nmap -A -T4 {target_ip}  # PENDING_APPROVAL",
    ]

    # ── 5. Retrieve NIST/CIS RAG guidance ────────────────────────────────────
    rag_query = "remediation steps for SSH brute force attack and CVE vulnerability patching"
    guidance = retrieve_guidance(rag_query, k=4)

    # ── 6. LLM synthesis — strict behavioral prompt ───────────────────────────
    llm = get_llm()

    messages = [
        SystemMessage(content=_REMEDIATION_SYSTEM_PROMPT),
        HumanMessage(content=f"""THREAT HUNTER DETECTIONS:
{json.dumps(detections, indent=2)}

ACTIVE VULNERABILITY SCAN RESULTS (target: {target_ip}):
{json.dumps(vulns, indent=2)}

GENERATED CONTAINMENT COMMANDS (SIMULATED — PENDING_APPROVAL):
{json.dumps(remediation_commands, indent=2)}

NMAP VERIFICATION SCAN STRINGS (PENDING_APPROVAL):
{chr(10).join(nmap_scan_strings)}

NIST/CIS RAG GUIDANCE:
{guidance if guidance else "No guidance documents loaded — using LLM base knowledge."}

Synthesize the final Incident Remediation Report following the required section structure.
Tag EVERY command and scan string with PENDING_APPROVAL."""),
    ]

    report = llm.invoke(messages).content

    # ── 7. Format HITL Guard change-management ticket ─────────────────────────
    hitl_ticket = format_hitl_ticket(
        detections=detections,
        target_ip=target_ip,
        remediation_commands=remediation_commands,
        nmap_strings=nmap_scan_strings,
    )

    # Append HITL ticket to the report for full audit trail
    full_report = f"{report}\n\n---\n\n## HITL Guard — Change Management Ticket\n\n```\n{hitl_ticket}\n```"

    return {
        **state,
        "vulns":                vulns,
        "remediation_commands": remediation_commands,
        "nmap_scan_strings":    nmap_scan_strings,
        "hitl_ticket":          hitl_ticket,
        "report":               full_report,
    }
