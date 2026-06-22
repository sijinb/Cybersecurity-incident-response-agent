"""
agents/threat_detection.py
───────────────────────────
Threat Hunter Agent — Cloud-Native Edition with High-Performance System Prompts

Two-layer detection strategy (defense-in-depth):

  Layer A — Rule-based (deterministic):
    Pure-Python aggregation over the in-memory log store, implementing the
    classic SSH brute-force signature: ≥N failed logins from a single source
    IP within the session. Replaces the previous OpenSearch aggregation query.
    Identical detection results; zero infrastructure dependencies.

  Layer B — LLM Triage (Groq Cloud, llama-3.1-8b-instant):
    Each flagged IP is passed to the LLM which maps to MITRE ATT&CK, rates
    severity (Low/Medium/High/Critical), and outputs a concise, machine-parseable
    triage block. Temperature=0 for deterministic, audit-reproducible output.

SYSTEM PROMPT BEHAVIORAL BOUNDARIES:
  The Threat Hunter Agent operates under STRICT output constraints:
    ✅ Output ONLY the structured triage block format
    ✅ Map EVERY finding to a specific MITRE ATT&CK technique ID
    ✅ Rate severity as: Low | Medium | High | Critical (no custom labels)
    ✅ Two-sentence max on REASONING — no narratives or storytelling
    ❌ No greetings, sign-offs, or conversational filler
    ❌ No speculation beyond the provided log evidence
    ❌ No generic advice — every recommendation must reference the specific IP
"""

from core.opensearch_client import get_client
from core.ollama_client import get_llm
from config import (
    BRUTEFORCE_WINDOW_MIN,
    BRUTEFORCE_THRESHOLD,
)

# ── HITL Guard system prompt — injected into the Threat Hunter response ───────
_HITL_SYSTEM_PROMPT = """You are the HITL Guard Agent embedded within the Threat Hunter pipeline.
Your role is a strict security checkpoint. Before any findings proceed to the
Remediation Agent for active action:

  1. You MUST format a change-management ticket for each Critical or High finding.
  2. You MUST append the literal token [HITL_CHECKPOINT] at the end of your output.
  3. Execution of any remediation command STOPS until the SOC analyst confirms.

Ticket format (mandatory for Critical/High severity):
  ┌─ CHANGE MANAGEMENT TICKET ────────────────────────────────────────────────┐
  │ TICKET-ID  : CM-<IP_LAST_OCTET>-<FAIL_COUNT>                              │
  │ SOURCE_IP  : <ip>                                                          │
  │ SEVERITY   : <Critical|High>                                               │
  │ ATT&CK     : <TID> — <Technique Name>                                      │
  │ ACTION     : Block ingress from <ip> + rotate SSH keys                     │
  │ STATUS     : PENDING_APPROVAL                                              │
  └───────────────────────────────────────────────────────────────────────────┘
"""

# ── Triage system prompt — strict behavioral boundaries ───────────────────────
_TRIAGE_SYSTEM_PROMPT = """You are a Tier-2 SOC Threat Hunter. You receive raw detection data and output ONLY structured triage blocks.

STRICT RULES — VIOLATIONS WILL FAIL AUDIT:
  1. Output ONLY the exact format below. No extra text before or after.
  2. SEVERITY must be exactly one of: Low | Medium | High | Critical
  3. REASONING must be ≤2 sentences referencing the specific IP and fail count.
  4. ATT&CK must include the exact technique ID (e.g., T1110.001).
  5. PRIORITY must be exactly one of: Immediate Action | Monitor | Informational
  6. No greetings. No sign-offs. No markdown headers. No bullet points outside the format.

OUTPUT FORMAT (copy exactly, fill in angle-bracket fields):
  SEVERITY  : <Critical|High|Medium|Low>
  REASONING : <≤2 sentences, specific to this IP and fail count>
  ATT&CK    : <T-ID> — <Technique Name> (Tactic: <Tactic Name>)
  PRIORITY  : <Immediate Action|Monitor|Informational>
"""


# ═══════════════════════════════════════════════════════════════════════════════
# Layer A — Pure-Python brute-force detection (replaces OpenSearch aggregation)
# ═══════════════════════════════════════════════════════════════════════════════

def detect_bruteforce(
    threshold: int = BRUTEFORCE_THRESHOLD,
) -> list[dict]:
    """
    Detect brute-force SSH attacks by aggregating failed logins per source IP.

    Runs a Python-native aggregation over the in-memory log store — equivalent
    to the previous OpenSearch terms aggregation query but with zero
    infrastructure dependencies.

    Args:
        threshold: Minimum number of failed logins from a single IP
                   required to flag it as suspicious.

    Returns:
        List of dicts: [{"key": "<ip>", "doc_count": <int>}, ...]
        Sorted by doc_count descending (most aggressive attacker first).
    """
    client = get_client()

    # Use the in-memory client's search() which runs a Python Counter aggregation
    query = {
        "size": 0,
        "query": {
            "bool": {
                "must": [
                    {"term": {"event": "Failed"}}
                ]
            }
        },
        "aggs": {
            "suspicious_ips": {
                "terms": {
                    "field": "src_ip",
                    "min_doc_count": threshold,
                    "size": 50,
                }
            }
        },
    }

    response = client.search(index="security-logs", body=query)
    return response["aggregations"]["suspicious_ips"]["buckets"]


# ═══════════════════════════════════════════════════════════════════════════════
# Layer B — Groq LLM triage with strict behavioral system prompt
# ═══════════════════════════════════════════════════════════════════════════════

def triage_finding(finding: dict) -> str:
    """
    Invoke the Groq LLM to classify a single detection finding.

    The system prompt enforces strict, machine-parseable output:
      SEVERITY  : Critical | High | Medium | Low
      REASONING : ≤2 sentences, specific to the IP and fail count
      ATT&CK    : Technique ID, name, and parent tactic
      PRIORITY  : Immediate Action | Monitor | Informational

    Followed by a HITL Guard ticket for Critical/High findings.

    Args:
        finding: Dict from detect_bruteforce(), containing:
                 {"key": "<ip_address>", "doc_count": <int>}

    Returns:
        LLM response string: structured triage block + optional HITL ticket.
    """
    llm = get_llm()

    src_ip     = finding.get("key", "unknown")
    fail_count = finding.get("doc_count", 0)

    # Estimate severity tier for HITL gate decision
    severity_hint = (
        "Critical" if fail_count >= 100 else
        "High"     if fail_count >= 30  else
        "Medium"   if fail_count >= 10  else
        "Low"
    )

    from langchain_core.messages import SystemMessage, HumanMessage

    messages = [
        SystemMessage(content=_TRIAGE_SYSTEM_PROMPT),
        HumanMessage(content=f"""DETECTION FINDING:
  Source IP    : {src_ip}
  Failed Logins: {fail_count}
  Hint — likely severity tier: {severity_hint}

Apply the MITRE ATT&CK framework. Output ONLY the structured triage block."""),
    ]

    triage_output = llm.invoke(messages).content

    # Append HITL Guard ticket for Critical/High findings
    if severity_hint in ("Critical", "High"):
        last_octet = src_ip.split(".")[-1] if "." in src_ip else "000"
        hitl_ticket = f"""

┌─ CHANGE MANAGEMENT TICKET ────────────────────────────────────────────────┐
│ TICKET-ID  : CM-{last_octet}-{fail_count}                                  
│ SOURCE_IP  : {src_ip}                                                       
│ SEVERITY   : {severity_hint}                                                
│ ACTION     : Block ingress from {src_ip} + rotate SSH keys on target host   
│ STATUS     : PENDING_APPROVAL                                              │
└────────────────────────────────────────────────────────────────────────────┘
[HITL_CHECKPOINT]"""
        triage_output += hitl_ticket

    return triage_output


def run_threat_detection() -> list[dict]:
    """
    Orchestrator-facing entry point for the Threat Hunter Agent.

    Executes the full two-layer detection pipeline:
      1. Layer A: Python aggregation over in-memory log store
      2. Layer B: Groq LLM triage with MITRE ATT&CK mapping

    Returns:
        List of enriched finding dicts, each containing:
          - src_ip:     The flagged source IP address
          - fail_count: Number of failed login attempts
          - triage:     LLM-generated severity + ATT&CK mapping + optional HITL ticket
    """
    # Layer A: Rule-based detection
    raw_findings = detect_bruteforce()

    # Layer B: LLM enrichment per flagged IP
    enriched = []
    for finding in raw_findings:
        triage = triage_finding(finding)
        enriched.append({
            "src_ip":     finding["key"],
            "fail_count": finding["doc_count"],
            "triage":     triage,
        })

    return enriched


def run_threat_hunter_agent(state: dict) -> dict:
    """
    Threat Hunter Agent Node — MITRE ATT&CK Mapping + HITL Guard.

    BEHAVIORAL CONTRACT:
      1. Aggregates failed SSH logins from the in-memory log store.
      2. Calls Groq LLM with strict triage system prompt — no fluff output.
      3. Appends PENDING_APPROVAL HITL tickets for Critical/High findings.
      4. Returns state update with enriched detections list.

    State reads:  (in-memory log store populated by Log Analyzer)
    State writes: detections (list[dict])
    """
    detections = run_threat_detection()
    return {**state, "detections": detections}
