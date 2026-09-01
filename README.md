# 🛡️ Nexus-SRE: Enterprise Autonomous Incident Triage & Self-Healing Platform

> **Production-Grade, Air-Gapped SRE Copilot & Multi-Agent Incident Triage Platform**  
> *Shannon Entropy Secret Scrubbing • Abstract Syntax Tree (AST) Blame Isolation • LangGraph Cyclic State Machine • Sandboxed Verification • 1-Click CLI & Docker Compose*

[![Python Version](https://img.shields.io/badge/Python-3.10%2B-blue.svg?logo=python)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg?style=flat&logo=FastAPI&logoColor=white)](https://fastapi.tiangolo.com)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.32+-FF4B4B.svg?style=flat&logo=Streamlit&logoColor=white)](https://streamlit.io)
[![ChromaDB](https://img.shields.io/badge/ChromaDB-0.4.24-orange.svg?style=flat)](https://www.trychroma.com/)
[![Tests](https://img.shields.io/badge/Tests-25%20Passed-brightgreen.svg?logo=pytest)](tests/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

---

## 🏛️ System Architecture

```text
[Production Alert / Sentry / Datadog / Kubernetes Log]
                          |
                          v
         +---------------------------------+
         |     1. Triage & Ingestion       |
         |  Classify Severity & Component  |
         +----------------+----------------+
                          |
                          v
         +---------------------------------+
         |   2. Privacy & Secret Guard     |
         |  Regex Patterns + Shannon       |
         |  Entropy Secret Scrubbing       |
         +----------------+----------------+
                          |
                          v
         +---------------------------------+
         |     3. Incident Archetype Store |
         |  ChromaDB Standalone Vector     |
         |  Database + BM25 Hybrid Ranker  |
         +----------------+----------------+
                          |
                          v
         +---------------------------------+
         |     4. Code AST Scope Parser    |
         |  Extract Functions, Classes,    |
         |  Call Hierarchy & Blame Bounds  |
         +----------------+----------------+
                          |
                          v
         +---------------------------------+
         |   5. Root-Cause Hypothesizer    |
         |  (Air-Gapped Local / Gemini /   |
         |   Ollama / vLLM Models)         |
         +----------------+----------------+
                          |
                          v
         +---------------------------------+
         |  6. Sandboxed Test Verification |
         |  Isolated Subprocess Runner     |
         |  Pass -> Propose PR             |
         |  Fail -> Loop Back & Refine     |
         +----------------+----------------+
                          |
                          v
         +---------------------------------+
         |     7. Unified Git Patch & PR   |
         |  Generate Pull Request & Diff   |
         +---------------------------------+
```

---

## ⚡ 1-Click Deployment: Docker Compose

Nexus-SRE is packaged for instant production deployment with standalone ChromaDB and auto-restarting healthchecks:

```bash
# Clone and enter directory
cd /Users/chundurisushen/.gemini/antigravity/scratch/nexus-sre

# Launch multi-container stack (ChromaDB + FastAPI Backend + Operations UI)
docker compose up --build -d
```

- **Operations Dashboard**: [http://localhost:8501](http://localhost:8501)
- **FastAPI OpenAPI Swagger**: [http://localhost:8000/docs](http://localhost:8000/docs)
- **Liveness Health Endpoint**: [http://localhost:8000/api/v1/health](http://localhost:8000/api/v1/health)
- **ChromaDB Vector Store**: [http://localhost:8001](http://localhost:8001)

---

## 💻 Installable CLI Entrypoint (`nexus-sre`)

Nexus-SRE provides a console script exposed via `pyproject.toml`.

### Installation
```bash
pip install -e .
```

### 1. Autonomous Offline / Online Incident Triage
Triage raw CI logs, Kubernetes crashes, or JSON incident payloads:

```bash
# Triage a log file with rich terminal diagnostics
nexus-sre triage --log-file crash.log --severity P1_HIGH

# Triage and format output as structured JSON
nexus-sre triage --log-file crash.log --format json
```

#### Example Terminal Output:
```text
========================================================================
🛡️  NEXUS-SRE AUTONOMOUS INCIDENT TRIAGE REPORT
📋 Incident ID   : INC-001
🚨 Status        : VERIFIED
⏱️  Total Latency : 146.86 ms
========================================================================

[1] PRIVACY & SECRET SANITIZATION
    • Redactions Count : 3
    • Detected Types   : AWS_ACCESS_KEY, EMAIL, JWT

[2] AST STATIC SCOPE ANALYSIS
    • Target File      : services/checkout.py
    • Offending Symbol : process_checkout
    • Fault Line No    : 18

[3] ROOT CAUSE DIAGNOSIS
    • Mechanism        : NoneType Dereference
    • Confidence Score : 92.0%
    • Hypothesis       : Off-path variable evaluation returned None prior to accessing attributes in 'process_checkout'.

[4] SYNTHESIZED REPAIR PATCH
    • PR Title         : fix(process_checkout): resolve NoneType Dereference
    • Status           : PASSED
--- Unified Diff ---
--- a/services/checkout.py
+++ b/services/checkout.py
@@ -1,4 +1,6 @@
 def process_checkout(user, cart):
     # Calculate order total
     customer_discount = user.profile.discount_rate
+    if cart is None:
+        return None
     return cart.total * (1 - customer_discount)
--------------------

[5] DAG EXECUTION TRACE
    ✓ 1_TriageClassification    [COMPLETED] (0.00ms)
    ✓ 2_PrivacySanitize         [COMPLETED] (0.11ms)
    ✓ 3_LogSearchIndex          [COMPLETED] (2.70ms)
    ✓ 4_ASTCodeParser           [COMPLETED] (0.15ms)
    ✓ 6_SandboxedVerify_Cycle1  [PASSED] (143.75ms)
    ✓ 7_ProposePR               [COMPLETED] (5.00ms)
========================================================================
```

### 2. Launch Local API Server
```bash
nexus-sre server --host 0.0.0.0 --port 8000 --reload
```

---

## 🔒 Shannon Entropy & Zero-Egress Secret Scrubbing

Nexus-SRE enforces enterprise zero-egress privacy prior to feeding any text into vector embeddings or LLM contexts:
1. **Pre-Indexing Regex Scrubber**:
   - AWS Keys (`AKIA...`), GitHub PATs (`ghp_...`), Stripe Keys (`sk_live_...`), Slack Tokens (`xoxb-...`)
   - RSA/EC Private Keys, JWT tokens, Bearer headers
   - PII: Emails, IPv4 addresses, Social Security Numbers, Luhn-valid Credit Card numbers
2. **Shannon Entropy Heuristic Scanner**:
   - Analyzes token symbol distributions using Shannon's Information Theory:
     $$\mathcal{H}(X) = -\sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$
   - Identifies high-entropy pseudo-random secrets ($\mathcal{H} \ge 3.8 \text{ bits/char}$) and strips them as `[REDACTED_HIGH_ENTROPY_SECRET]`.

---

## 🧪 Comprehensive Test Suite (25 Tests Passing)

Execute the full automated unit, integration, and regression test suite:

```bash
PYTHONPATH=. pytest tests/ -v
```

### Verified Test Categories:
- **`test_api_endpoints.py`**: Healthchecks, triage endpoint execution, PII sanitization, and patch verification.
- **`test_ast_parser.py`**: AST symbol extraction, stack trace line location, and complexity scores.
- **`test_cli.py`**: Subcommand parsing (`triage`, `server`), JSON/text formatters, and missing file handling.
- **`test_privacy_guard.py`**: Shannon entropy calculation, high-entropy secret detection, AWS/GitHub/JWT redactions.
- **`test_sandbox_runner.py`**: Subprocess patch validation, test timeouts, syntax errors, and exit codes.
- **`test_state_graph.py`**: End-to-end 7-step LangGraph cyclic execution trace and repair verification.

---

## 🔌 API Documentation

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/v1/incidents/triage` | Executes full autonomous triage, AST blame isolation, sandbox verification, and patch generation |
| `POST` | `/api/v1/incidents/patch/verify` | Tests candidate patch inside an isolated, resource-constrained sandbox |
| `POST` | `/api/v1/privacy/sanitize` | Standalone PII, credential, and Shannon entropy secret sanitizer |
| `GET` | `/api/v1/health` | Service health status, database connection, and LLM configuration |

---

## 📄 License

Released under the [Apache License 2.0](LICENSE). Authored by Chunduri Sushen.
