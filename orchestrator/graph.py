"""
orchestrator/graph.py
──────────────────────
Phase 5 — LangGraph Orchestration (Multi-Agent with HITL)

Refactored to implement a 3-agent state-sharing topology:
  Log Analyzer Agent ──► Threat Hunter Agent ──► [Breakpoint] ──► Remediation & Patching Agent

Includes:
  • MemorySaver checkpointer for state persistence
  • Compile-time breakpoint (interrupt_before) prior to executing critical remediation actions
"""

from langgraph.graph import StateGraph, END
from langgraph.checkpoint.memory import MemorySaver

from agents.log_analyzer import run_log_analyzer_agent
from agents.threat_detection import run_threat_hunter_agent
from agents.remediation_agent import run_remediation_agent


# ═══════════════════════════════════════════════════════════════════════════════
# Build the compiled graph
# ═══════════════════════════════════════════════════════════════════════════════

def build_graph():
    """
    Construct and compile the LangGraph StateGraph.

    The graph uses a dictionary as its shared state schema. It wires three
    specialized agent nodes:
      1. log_analyzer    : Ingests raw logs and queries initial OpenSearch stats.
      2. threat_hunter   : Identifies brute force IPs and triages via local LLM.
      3. remediation_agent: (Breakpoint interrupted) Runs vuln scans, generates
                            iptables drop rules, retrieves RAG guidance,
                            and synthesizes the final report.

    Returns:
      CompiledGraph: A compiled LangGraph app with MemorySaver and HITL breakpoint.
    """
    # Initialize the state graph
    workflow = StateGraph(dict)

    # ── Register Agent Nodes ──────────────────────────────────────────────────
    workflow.add_node("log_analyzer", run_log_analyzer_agent)
    workflow.add_node("threat_hunter", run_threat_hunter_agent)
    workflow.add_node("remediation_agent", run_remediation_agent)

    # ── Define transitions ────────────────────────────────────────────────────
    workflow.set_entry_point("log_analyzer")
    workflow.add_edge("log_analyzer", "threat_hunter")
    workflow.add_edge("threat_hunter", "remediation_agent")
    workflow.add_edge("remediation_agent", END)

    # ── Setup Persistence and Breakpoint ──────────────────────────────────────
    # MemorySaver enables thread-specific checkpointing, allowing execution
    # to pause at a breakpoint and resume from the same checkpoint later.
    memory = MemorySaver()
    
    # Compile with breakpoint right before applying patches/remediation
    return workflow.compile(
        checkpointer=memory,
        interrupt_before=["remediation_agent"]
    )


# ── Expose a ready-to-use compiled app ───────────────────────────────────────
# When running with a checkpointer, make sure to pass a thread_id in config:
#   config = {"configurable": {"thread_id": "unique-session-id"}}
#   result = incident_response_app.invoke(initial_state, config)
incident_response_app = build_graph()
