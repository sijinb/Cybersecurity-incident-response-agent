"""
agents/log_analyzer.py
───────────────────────
Log Analyzer Agent — Cloud-Native Edition

Responsibility:
  Ingest raw SSH/syslog lines, parse structured fields via regex, and
  write them to the in-memory log store (replaces OpenSearch bulk indexing).

SYSTEM PROMPT BEHAVIORAL BOUNDARIES:
  This agent outputs ONLY structured triage data. No conversational text,
  no pleasantries, no verbose explanations. Output is machine-parseable
  and passed directly to the Threat Hunter Agent.

  Output contract:
    {
      "parsed":       int,   # number of log lines successfully parsed
      "skipped":      int,   # lines not matching the SSH pattern
      "failed_ips":   {ip: count},  # source IPs with failed login counts
      "accepted_ips": {ip: count},  # source IPs with successful logins
      "summary":      str    # one-line human-readable ingest status
    }

Dataset reference:
  LogHub (github.com/logpai/loghub) — SSH and Linux syslog samples.
  The regex pattern is tuned for OpenSSH auth log format.
"""

import re
import datetime

from langchain.tools import tool
from core.opensearch_client import get_client, ensure_index_exists, reset_store
from config import BRUTEFORCE_THRESHOLD

# ═══════════════════════════════════════════════════════════════════════════════
# Regex pattern for OpenSSH auth log lines
# ═══════════════════════════════════════════════════════════════════════════════
# Matches lines such as:
#   Jun 21 03:14:07 server1 sshd[1234]: Failed password for root from 192.168.1.5 port 22 ssh2
#   Jun 21 03:14:09 server1 sshd[1234]: Accepted password for alice from 10.0.0.2 port 51234 ssh2
#
# Named groups:
#   timestamp — syslog timestamp (e.g. "Jun 21 03:14:07")
#   host      — hostname where sshd is running
#   event     — "Failed" or "Accepted" (auth outcome)
#   user      — target username
#   src_ip    — source IPv4 address of the connecting client
LOG_PATTERN = re.compile(
    r"(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"   # syslog timestamp
    r"(?P<host>\S+)\s+sshd.*?"                               # hostname + sshd process
    r"(?P<event>Failed|Accepted)\s+password\s+for\s+"        # authentication outcome
    r"(?P<user>\S+)\s+from\s+(?P<src_ip>[\d.]+)"            # username + source IP
)


def _parse_line(line: str) -> dict | None:
    """
    Attempt to extract structured fields from a single SSH log line.

    Lines that don't match the pattern (kernel messages, PAM noise, blank lines)
    are silently skipped by returning None.

    Args:
        line: A single line from the raw log file, already stripped.

    Returns:
        dict: Structured document with keys {timestamp, host, event, user,
              src_ip, ingested_at} if the line matches the SSH auth pattern.
        None: If the line doesn't match.
    """
    match = LOG_PATTERN.search(line)
    if not match:
        return None

    doc = match.groupdict()
    doc["ingested_at"] = datetime.datetime.utcnow().isoformat()
    return doc


@tool
def ingest_log_file(filepath: str) -> str:
    """
    Parse a raw SSH log file and write its entries to the in-memory store.

    Workflow:
      1. Reset the store for a clean session
      2. Read the file line-by-line
      3. Parse each line with the SSH regex pattern
      4. Write parsed documents to the in-memory store via bulk()
      5. Return structured triage summary

    Args:
        filepath: Absolute or relative path to the log file to ingest.
                  Expects OpenSSH auth log format (e.g. LogHub SSH_2k.log).

    Returns:
        Human-readable summary string for Streamlit UI display.
    """
    ensure_index_exists()
    client = get_client()

    parsed = 0
    skipped = 0
    bulk_actions = []

    with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            doc = _parse_line(line.strip())

            if doc:
                bulk_actions.append({"index": {"_index": "security-logs"}})
                bulk_actions.append(doc)
                parsed += 1
            else:
                skipped += 1

            # Flush every 500 documents
            if len(bulk_actions) >= 1000:
                client.bulk(body=bulk_actions)
                bulk_actions.clear()

    # Final flush
    if bulk_actions:
        client.bulk(body=bulk_actions)

    return (
        f"✅ Indexed {parsed} log entries from '{filepath}'. "
        f"Skipped {skipped} non-matching lines."
    )


def ingest_log_content(content: str) -> str:
    """
    Parse raw SSH log content from memory and write to the in-memory store.

    Used when the user uploads a log file via the Streamlit file uploader
    (content is already in memory as a string, no file path needed).
    """
    ensure_index_exists()
    client = get_client()

    parsed = 0
    skipped = 0
    bulk_actions = []

    for line in content.splitlines():
        doc = _parse_line(line.strip())

        if doc:
            bulk_actions.append({"index": {"_index": "security-logs"}})
            bulk_actions.append(doc)
            parsed += 1
        else:
            skipped += 1

        if len(bulk_actions) >= 1000:
            client.bulk(body=bulk_actions)
            bulk_actions.clear()

    # Final flush
    if bulk_actions:
        client.bulk(body=bulk_actions)

    return (
        f"✅ Indexed {parsed} log entries from memory stream. "
        f"Skipped {skipped} non-matching lines."
    )


def run_log_analyzer_agent(state: dict) -> dict:
    """
    Log Analyzer Agent Node — Structured Triage Output Only.

    BEHAVIORAL CONTRACT:
      Output is pure structured data for pipeline consumption.
      No conversational text. No LLM calls at this stage.
      The agent is a deterministic regex parser + counter.

    Pipeline steps:
      1. Reset in-memory store (clean session isolation)
      2. Ingest log content or file path via regex parser
      3. Query in-memory store for aggregate statistics
      4. Return structured triage summary as state update

    State reads:  log_content (str | None), filepath (str | None)
    State writes: logs (str — structured summary for UI display)
    """
    # Reset store for clean session (prevents cross-session contamination)
    reset_store()

    log_content = state.get("log_content")
    filepath = state.get("filepath")

    if log_content:
        ingest_result = ingest_log_content(log_content)
    elif filepath:
        ingest_result = ingest_log_file.invoke({"filepath": filepath})
    else:
        return {**state, "logs": "⚠️ No log data or filepath provided."}

    # Query the in-memory store for structured statistics
    client = get_client()
    try:
        total_count    = client.count(body={"query": {"match_all": {}}})["count"]
        failed_count   = client.count(body={"query": {"term": {"event": "Failed"}}})["count"]
        accepted_count = client.count(body={"query": {"term": {"event": "Accepted"}}})["count"]

        # ── STRUCTURED OUTPUT — no conversational fluff ──────────────────────
        summary = (
            f"{ingest_result}\n\n"
            f"📊 Log Triage Report — Structured Data:\n"
            f"  • Total log entries parsed:     {total_count}\n"
            f"  • Failed login attempts:        {failed_count}\n"
            f"  • Accepted logins:              {accepted_count}\n"
            f"  • Brute-force threshold:        ≥{BRUTEFORCE_THRESHOLD} failed attempts per IP\n"
            f"  • Detection scope:              All entries in current session\n"
            f"\n[LOG_ANALYZER: TRIAGE_COMPLETE — Passing to Threat Hunter Agent]"
        )
    except Exception as e:
        summary = f"{ingest_result}\n\n⚠️ Stats query failed: {e}"

    return {**state, "logs": summary}
