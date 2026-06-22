"""
core/opensearch_client.py
─────────────────────────
In-Memory Log Store — Cloud-Native Edition (replaces OpenSearch).

WHY this replacement exists:
  OpenSearch requires a running Docker daemon to spin up a container.
  Streamlit Community Cloud does not provide Docker, so the previous
  opensearch-py client would fail immediately at import time with a
  connection error.

DESIGN:
  This module exposes the EXACT same public API as the original:
    get_client()         → returns a mock client object
    ensure_index_exists()→ no-op (index is always "ready")

  The "client" object returned by get_client() is a thin Python class
  that mimics the three OpenSearch operations used in this pipeline:
    • client.bulk(body=...)     → appends parsed log docs to an in-memory list
    • client.search(...)        → runs a Python aggregation over the list
    • client.count(...)         → returns a count dict over the list
    • client.indices.exists()   → always returns True

  All brute-force detection logic previously executed as an OpenSearch
  aggregation query now runs as an equivalent Python list comprehension
  with Counter — identical detection results, zero infrastructure.

THREAD SAFETY:
  The in-memory store is module-level. In Streamlit, each user session
  runs in the same Python process but Streamlit re-runs the script for
  each interaction. The store is reset per-pipeline-invocation in
  run_log_analyzer_agent() by calling reset_store().
"""

from collections import Counter, defaultdict


# ── In-memory log store ──────────────────────────────────────────────────────
# Module-level list of parsed log document dicts.
# Structure mirrors what was stored in OpenSearch:
#   {"timestamp": str, "host": str, "event": "Failed"|"Accepted",
#    "user": str, "src_ip": str, "ingested_at": str}
_log_store: list[dict] = []


def reset_store() -> None:
    """
    Clear the in-memory log store.

    Called at the start of each pipeline run (in run_log_analyzer_agent)
    to prevent stale data from a previous session contaminating results.
    """
    global _log_store
    _log_store = []


def get_store() -> list[dict]:
    """Return a reference to the in-memory log list (for direct reads)."""
    return _log_store


# ════════════════════════════════════════════════════════════════════════════
# Compatibility shim — same public interface as opensearch-py client
# ════════════════════════════════════════════════════════════════════════════

class _InMemoryIndices:
    """Shim for client.indices namespace."""
    def exists(self, index: str = "") -> bool:  # noqa: ARG002
        return True  # always "ready"

    def create(self, index: str = "", body: dict | None = None) -> None:  # noqa: ARG002
        pass  # no-op: nothing to create


class _InMemoryClient:
    """
    Drop-in replacement for the OpenSearch Python client.

    Implements only the three operations used by the pipeline:
      • bulk()    → index documents
      • search()  → aggregation over src_ip
      • count()   → document count with query filter
    """

    def __init__(self) -> None:
        self.indices = _InMemoryIndices()

    # ── Bulk indexing ──────────────────────────────────────────────────────
    def bulk(self, body: list, **kwargs) -> dict:  # noqa: ARG002
        """
        Accept OpenSearch bulk format (alternating action + source dicts)
        and append source docs to the in-memory store.

        OpenSearch bulk format:
          [{"index": {"_index": "..."}}, {doc}, {"index": {...}}, {doc}, ...]
        We skip every even-indexed (action) entry and ingest the odd-indexed
        (source document) entries.
        """
        global _log_store
        # Bulk body alternates: action_dict, source_dict, action_dict, source_dict...
        for i, item in enumerate(body):
            if i % 2 == 1:  # odd index → source document
                _log_store.append(item)
        return {"errors": False, "items": []}

    # ── Document counting ─────────────────────────────────────────────────
    def count(self, index: str = "", body: dict | None = None, **kwargs) -> dict:  # noqa: ARG002
        """
        Count documents matching a simple term or match_all query.

        Supported query shapes (mirrors what log_analyzer uses):
          {"query": {"match_all": {}}}
          {"query": {"term": {"event": "Failed"}}}
          {"query": {"term": {"event": "Accepted"}}}
        """
        global _log_store
        query = (body or {}).get("query", {})

        if "match_all" in query:
            return {"count": len(_log_store)}

        term = query.get("term", {})
        if term:
            field, value = next(iter(term.items()))
            matched = sum(1 for doc in _log_store if doc.get(field) == value)
            return {"count": matched}

        return {"count": len(_log_store)}

    # ── Search / aggregation ───────────────────────────────────────────────
    def search(self, index: str = "", body: dict | None = None, **kwargs) -> dict:  # noqa: ARG002
        """
        Execute a terms aggregation over src_ip — replaces the OpenSearch
        aggregation query in threat_detection.py.

        Only the aggregation path is implemented (size=0, aggs present).
        Returns a response dict that matches the OpenSearch response structure
        exactly so threat_detection.py needs zero changes.
        """
        global _log_store
        body = body or {}
        aggs_config = body.get("aggs", {})

        # ── Filter phase ──────────────────────────────────────────────────
        # Apply any must-term filters from the bool query
        query = body.get("query", {})
        must_clauses = query.get("bool", {}).get("must", [])

        filtered = _log_store
        for clause in must_clauses:
            term = clause.get("term", {})
            if term:
                field, value = next(iter(term.items()))
                filtered = [doc for doc in filtered if doc.get(field) == value]

        # ── Aggregation phase ─────────────────────────────────────────────
        # Build the aggregation result that threat_detection.py expects:
        # response["aggregations"]["suspicious_ips"]["buckets"]
        result_aggs = {}

        for agg_name, agg_def in aggs_config.items():
            terms_config = agg_def.get("terms", {})
            field         = terms_config.get("field", "src_ip")
            min_doc_count = terms_config.get("min_doc_count", 1)
            size          = terms_config.get("size", 50)

            counts = Counter(doc.get(field) for doc in filtered if doc.get(field))
            buckets = [
                {"key": ip, "doc_count": cnt}
                for ip, cnt in counts.most_common(size)
                if cnt >= min_doc_count
            ]

            result_aggs[agg_name] = {"buckets": buckets}

        return {
            "hits": {"total": {"value": len(filtered)}, "hits": []},
            "aggregations": result_aggs,
        }


# ── Module-level singleton ───────────────────────────────────────────────────
_client: _InMemoryClient | None = None


def get_client() -> _InMemoryClient:
    """
    Return (or lazily create) the shared in-memory client instance.

    Identical signature to the original OpenSearch get_client() so every
    agent module that calls `from core.opensearch_client import get_client`
    continues to work unchanged.
    """
    global _client
    if _client is None:
        _client = _InMemoryClient()
    return _client


def ensure_index_exists(index: str = "") -> None:  # noqa: ARG001
    """
    No-op shim — the in-memory store is always ready.

    Maintains the same call signature so log_analyzer.py's
    `ensure_index_exists()` call compiles and runs without modification.
    """
    pass  # nothing to create — in-memory store is always initialised
