"""
agents/__init__.py
───────────────────
Agent package for the Cybersecurity Incident Response pipeline.

Each module in this package implements a single-responsibility agent that
participates in the LangGraph orchestration graph:

  • log_analyzer      — Parses raw SSH/syslog files, extracts structured fields
                        via regex, and bulk-indexes them into OpenSearch.
  • threat_detection  — Two-layer detection: rule-based OpenSearch aggregation
                        (brute-force signature) + LLM triage via Ollama.
  • vuln_scanner      — nmap service-version scan + NVD CVE API cross-reference
                        to produce a vulnerability inventory.
  • recommendation    — RAG-augmented LLM synthesis that combines all findings
                        into a prioritised Markdown incident report.

All agents expose an orchestrator-facing entry point (a function that accepts
and returns the graph state dict) so the LangGraph StateGraph can wire them
as nodes without glue code.
"""
