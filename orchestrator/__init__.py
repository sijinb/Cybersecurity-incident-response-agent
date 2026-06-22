"""
orchestrator/__init__.py
─────────────────────────
Orchestration package for the Cybersecurity Incident Response pipeline.

Contains the LangGraph StateGraph definition that wires the four agent nodes
into a sequential incident-response workflow:

    ingest ──► detect ──► scan ──► recommend ──► END

The compiled graph is exposed as `incident_response_app` for direct invocation
from the Streamlit dashboard or CLI scripts.

Usage:
    from orchestrator.graph import incident_response_app
    result = incident_response_app.invoke({"filepath": "data/sample_logs/SSH_2k.log"})
"""
