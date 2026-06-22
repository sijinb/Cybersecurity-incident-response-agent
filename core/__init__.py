"""
core/__init__.py
─────────────────
Core infrastructure package for the Cybersecurity Incident Response Agent.

This package contains the shared backend clients and data stores that every
agent depends on:

  • opensearch_client — Singleton OpenSearch connection pool for log indexing
                        and aggregation queries.
  • ollama_client     — (Reserved) Shared LLM client utilities if needed beyond
                        what LangChain provides out of the box.
  • rag_store         — ChromaDB-backed RAG vector store pre-loaded with
                        NIST SP 800-53 and CIS Controls guidance text.

Importing from this package:
    from core.opensearch_client import get_client, ensure_index_exists
    from core.rag_store import retrieve_guidance
"""
