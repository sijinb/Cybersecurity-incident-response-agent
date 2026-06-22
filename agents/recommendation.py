"""
agents/recommendation.py
─────────────────────────
Recommendation Agent — Cloud-Native Edition

The synthesis brain of the incident response pipeline. Combines:
  • Threat detections (brute-force IPs + MITRE ATT&CK triage) from Threat Hunter
  • CVE findings (with CVSS scores) from the active nmap scan
  • NIST SP 800-53 / CIS Controls guidance (via RAG) from rag_store.py

…into a prioritised, human-readable Markdown incident report.

SYSTEM PROMPT BEHAVIORAL BOUNDARIES:
  ✅ Cite real NIST control IDs from the injected RAG guidance — no invention
  ✅ Use exact CVE IDs from the scan data — no speculative CVEs
  ✅ Table format for Ranked Findings — sortable by severity
  ✅ Temperature=0 — deterministic for SOC audit reproducibility
  ❌ No filler text, generic best-practice boilerplate, or padding
  ❌ No compliance controls not found in the injected RAG guidance
"""

from langchain_core.messages import SystemMessage, HumanMessage
from core.rag_store import retrieve_guidance
from core.ollama_client import get_llm

_REPORT_SYSTEM_PROMPT = """You are a senior Incident Response Lead writing a formal, auditable security report.

STRICT OUTPUT RULES:
  1. Follow the EXACT section order specified in the user message.
  2. Ranked Findings MUST be a Markdown table with columns:
     | Severity | Source IP | Fail Count | MITRE ATT&CK | CVSS | Priority |
     Sort rows: Critical → High → Medium → Low
  3. Remediation Steps MUST reference specific NIST control IDs from the
     AUTHORITATIVE_GUIDANCE section. Cite the exact control ID (e.g., AC-7, SI-4).
  4. If no CVEs were found, write "No CVEs returned by NVD API for this scan."
     Do NOT invent CVE entries.
  5. Every remediation command must include:  # STATUS: PENDING_APPROVAL
  6. Executive Summary: exactly 3 sentences — what happened, blast radius, action required.
  7. No filler. No generic advice. No padding. Be authoritative and specific.
"""


def generate_report(detections: list[dict], vulnerabilities: list[dict]) -> str:
    """
    Synthesise a prioritised incident response report from pipeline findings.

    Args:
        detections:      Enriched findings from the Threat Hunter agent.
        vulnerabilities: CVE findings from the Vulnerability Scanner agent.

    Returns:
        Markdown-formatted incident report string.
    """
    rag_query = (
        "remediation steps for SSH brute force attack and "
        "CVE vulnerability patching NIST SP 800-53 CIS Controls"
    )
    guidance = retrieve_guidance(rag_query, k=4)

    llm = get_llm()
    messages = [
        SystemMessage(content=_REPORT_SYSTEM_PROMPT),
        HumanMessage(content=f"""━━ THREAT DETECTIONS ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
{detections if detections else "No threat detections recorded in this run."}

━━ CVE VULNERABILITIES ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
{vulnerabilities if vulnerabilities else "No CVEs found in this run."}

━━ AUTHORITATIVE GUIDANCE (NIST/CIS) ━━━━━━━━━━━━━━━━━━━━━━━━━━━
{guidance if guidance else "No guidance documents loaded."}

━━ OUTPUT INSTRUCTIONS ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Produce a Markdown incident report with EXACTLY these sections:

## Executive Summary
(3 sentences: what happened, blast radius, immediate action required)

## Ranked Findings
(Table: | Severity | Source IP | Fail Count | MITRE ATT&CK | CVSS | Priority |)
Sort: Critical → High → Medium → Low

## Remediation Steps
(For each finding: numbered, specific, referencing the NIST/CIS guidance above)
(Append  # STATUS: PENDING_APPROVAL  to every command)

## Monitoring Recommendations
(3–5 bullet points: detection rules to add, log sources to enable, alert thresholds)

## Compliance Notes
(Which NIST SP 800-53 / CIS Controls apply; what audit evidence to collect)

Be specific, authoritative, and concise. Reference guidance text where applicable."""),
    ]

    return llm.invoke(messages).content
