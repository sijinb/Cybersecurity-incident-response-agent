# 🛡️ Cybersecurity Incident Response Multi-Agent System

> **An AI-powered, multi-agent pipeline that automates security log analysis, threat detection, vulnerability scanning, and incident report generation — grounded in NIST SP 800-53 and CIS Controls.**

---

## 🏗️ Architecture

```
                    ┌─────────────────────────────────────────────────────┐
                    │           LangGraph Orchestrator (graph.py)         │
                    │                                                     │
   Raw SSH Logs     │  ┌──────────┐   ┌──────────┐   ┌───────────────┐  │
   ─────────────►   │  │  Node 1  │   │  Node 2  │   │    Node 3     │  │
                    │  │  Log     │──►│  Threat  │──►│  Vuln         │  │
                    │  │  Analyzer│   │  Detect  │   │  Scanner      │  │
                    │  └──────────┘   └──────────┘   └───────────────┘  │
                    │       │              │                │            │
                    │       ▼              ▼                ▼            │
                    │   OpenSearch    Aggregation +     nmap -sV +       │
                    │   Bulk Index   LLM Triage        NVD CVE API      │
                    │                                                     │
                    │                 ┌──────────────┐                   │
                    │                 │   Node 4     │                   │
                    │                 │  Recommend   │──► Markdown Report│
                    │                 │  (RAG + LLM) │                   │
                    │                 └──────────────┘                   │
                    │                      ▲                             │
                    │                      │                             │
                    │              NIST/CIS Guidance                     │
                    │              (ChromaDB RAG)                        │
                    └─────────────────────────────────────────────────────┘
                                         │
                                         ▼
                              ┌─────────────────────┐
                              │  Streamlit Dashboard │
                              │  (app.py)            │
                              │  • Severity badges   │
                              │  • CVE tables        │
                              │  • Report download   │
                              └─────────────────────┘
```

---

## 🧰 Tech Stack

| Tool / Library       | Purpose                                      | Link                                                |
|----------------------|----------------------------------------------|-----------------------------------------------------|
| **LangGraph**        | Multi-agent orchestration (StateGraph)       | [langgraph](https://github.com/langchain-ai/langgraph) |
| **LangChain**        | Agent framework, tool decorators, embeddings | [langchain](https://github.com/langchain-ai/langchain) |
| **Groq Cloud API**   | Cloud LLM inference (LLaMA 3.1)              | [groq.com](https://groq.com)                        |
| **InMemoryClient**   | Lightweight in-memory log indexing client     | Internal Client                                     |
| **ChromaDB**         | In-memory vector store for RAG               | [chromadb](https://www.trychroma.com)               |
| **nmap**             | Network service/version scanning (optional)  | [nmap.org](https://nmap.org)                        |
| **NVD CVE API**      | Vulnerability cross-referencing (NIST)       | [nvd.nist.gov](https://nvd.nist.gov)               |
| **Streamlit**        | Interactive SOC analyst dashboard            | [streamlit.io](https://streamlit.io)                |
| **Bandit**           | Python security linter (pre-commit)          | [bandit](https://github.com/PyCQA/bandit)           |

---

## 📋 Prerequisites

Before running the pipeline, ensure you have:

- **Python 3.11+** — required for `X | None` type union syntax
- **Groq API Key** — for LLaMA 3.1 inference ([get key](https://console.groq.com/keys))
- **nmap** — network scanner (optional; will fall back gracefully to simulation if missing)

---

## 🚀 Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/cyber-incident-agent.git
cd cyber-incident-agent

# 2. Set up environment variables
cp .env.example .env
# Edit .env and set your LLM_API_KEY with your Groq API key

# 3. Install Python dependencies
python -m venv venv && source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt

# 4. Launch the dashboard
streamlit run app.py
```

The dashboard opens at **http://localhost:8501**. Click "🚀 Run Incident Response Pipeline" to execute the full 4-node pipeline.

---

## 🔄 Pipeline Walkthrough

### Node 1 — Log Analyzer (`agents/log_analyzer.py`)
Ingests raw SSH/syslog files from the `data/sample_logs/` directory. A compiled regex pattern extracts structured fields (timestamp, host, event, user, source IP) from each line. Parsed documents are bulk-indexed into the in-memory client. Unparseable lines (kernel messages, PAM noise) are silently skipped.

### Node 2 — Threat Detection (`agents/threat_detection.py`)
Implements a two-layer detection strategy. **Layer A** runs a Sigma-inspired terms aggregation over the in-memory client to identify source IPs with ≥5 failed login attempts — the classic brute-force SSH signature. **Layer B** passes each flagged IP to Groq Cloud API for severity classification, reasoning, and MITRE ATT&CK technique mapping. The rule-based layer is authoritative; the LLM provides supplementary context for the SOC analyst.

### Node 3 — Vulnerability Scanner (`agents/vuln_scanner.py`)
Runs `nmap -sV` against the configured target IP to discover open TCP ports and service/version banners. For each discovered service, the agent queries the NIST NVD CVE 2.0 API to cross-reference known vulnerabilities. Results are enriched with port context and sorted by CVSS score (critical first). Rate limiting is respected via polite delays between API calls.

### Node 4 — Recommendation Engine (`agents/recommendation.py`)
The synthesis brain. Retrieves relevant NIST SP 800-53 and CIS Controls guidance from the ChromaDB-backed RAG store, then prompts the LLM with all pipeline findings plus authoritative guidance. The output is a formal Markdown incident report with five sections: Executive Summary, Ranked Findings, Remediation Steps, Monitoring Recommendations, and Compliance Notes.

---

## ⚠️ Ethical & Legal Warning

> **🔴 CRITICAL: Scanning networks without authorisation is illegal.**

The vulnerability scanner in this project uses `nmap` for port scanning. You **MUST** only scan:
- **127.0.0.1** (localhost)
- Docker networks you control
- Virtual machines you own with **explicit written permission**

Scanning third-party IPs without authorisation violates:
- 🇺🇸 Computer Fraud and Abuse Act (CFAA)
- 🇬🇧 Computer Misuse Act
- 🇪🇺 EU Directive on attacks against information systems
- Equivalent legislation in most jurisdictions worldwide

The `SCAN_TARGET_IP` defaults to `127.0.0.1` for safety. **Never modify this to target external systems.**

---

## 📦 Dataset Sources

| Dataset         | Description                                    | Source                                              |
|-----------------|------------------------------------------------|-----------------------------------------------------|
| **LogHub SSH**  | 2,000 labelled OpenSSH auth log lines          | [github.com/logpai/loghub](https://github.com/logpai/loghub) |
| **CICIDS2017**  | Labelled network intrusion dataset (optional)  | [unb.ca/cic](https://www.unb.ca/cic/datasets/ids-2017.html) |
| **NVD CVE API** | Real-time vulnerability data from NIST         | [nvd.nist.gov](https://nvd.nist.gov)               |
| **NIST SP 800-53** | Security control guidance (excerpts in `nist_guidelines/`) | [csrc.nist.gov](https://csrc.nist.gov) |
| **CIS Controls v8** | Security best practices (excerpts in `nist_guidelines/`)   | [cisecurity.org](https://www.cisecurity.org) |

---

## 📊 Evaluation Metrics

For benchmarking the threat detection layer against the CICIDS2017 dataset:

| Metric           | Description                                              | Target  |
|------------------|----------------------------------------------------------|---------|
| **Precision**    | % of flagged IPs that are true positives                 | ≥ 90%   |
| **Recall**       | % of actual attack IPs that were detected                | ≥ 85%   |
| **F1 Score**     | Harmonic mean of precision and recall                    | ≥ 87%   |
| **Latency**      | End-to-end pipeline execution time (ingest → report)     | < 60s   |
| **False Positive Rate** | % of benign IPs incorrectly flagged              | < 5%    |

To evaluate, replay CICIDS2017 SSH attack logs through the pipeline and compare detections against the dataset's ground-truth labels.

---

## 📁 Project Structure

```
cyber-incident-agent/
├── agents/
│   ├── __init__.py              # Agent package docstring
│   ├── log_analyzer.py          # Node 1: SSH log parsing + OpenSearch indexing
│   ├── threat_detection.py      # Node 2: Brute-force detection + LLM triage
│   ├── vuln_scanner.py          # Node 3: nmap scan + NVD CVE cross-reference
│   └── recommendation.py        # Node 4: RAG-augmented incident report generation
├── core/
│   ├── __init__.py              # Core package docstring
│   ├── opensearch_client.py     # Singleton OpenSearch connection + index management
│   ├── ollama_client.py         # Shared LLM client factory
│   └── rag_store.py             # ChromaDB RAG store for NIST/CIS guidance
├── orchestrator/
│   ├── __init__.py              # Orchestrator package docstring
│   └── graph.py                 # LangGraph StateGraph wiring (4 nodes → END)
├── data/
│   └── sample_logs/
│       └── SSH_2k.log           # Sample SSH auth log (LogHub format)
├── nist_guidelines/
│   ├── nist_sp800_53_controls.txt  # NIST SP 800-53 control excerpts for RAG
│   └── cis_controls_v8.txt         # CIS Controls v8 excerpts for RAG
├── app.py                       # Streamlit dashboard (presentation layer)
├── config.py                    # Centralised configuration (env vars, no secrets)
├── requirements.txt             # Pinned Python dependencies
├── .env.example                 # Environment variable template
├── .pre-commit-config.yaml      # Security linting + formatting hooks
├── .gitignore                   # Git exclusions (secrets, pycache, etc.)
└── README.md                    # This file
```

---

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Install pre-commit hooks: `pre-commit install`
4. Make your changes (ensure Bandit passes: `pre-commit run --all-files`)
5. Submit a pull request

---

## 📄 License

This project is licensed under the **MIT License**.

```
MIT License

Copyright (c) 2024 Cybersecurity Incident Response Agent

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

<p align="center">
  Built with 🛡️ by security engineers, for security engineers.
</p>
