# Nexus-SRE

[![CI](https://github.com/chsushen/nexus-sre/actions/workflows/ci.yml/badge.svg)](https://github.com/chsushen/nexus-sre/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

A small, rule-based **incident triage prototype** for Python services. Given an error log and
stack trace, it:

1. **Redacts secrets and personal data** from the log (regex patterns for AWS keys, GitHub
   tokens, JWTs, private keys, emails, card numbers, etc., plus a Shannon-entropy check for
   unlabelled random-looking tokens).
2. **Finds the failing function** by parsing the stack trace and the code with Python's `ast`.
3. **Guesses the failure type** by keyword matching on the log (e.g. `ZeroDivisionError`,
   `NoneType`, `KeyError`, timeout). This is a rule table, not an LLM, so no confidence score
   is reported.
4. **Suggests a template patch** (e.g. a zero / `None` guard) as a `git apply`-able diff.
5. **Checks the patch**: by default only that the patched code still imports. If you supply a
   pytest file that reproduces the failure, it runs that test, and only then can the result be
   marked `VERIFIED`.
6. Stores past incidents in ChromaDB + BM25 to show similar earlier incidents.

> **Status: prototype.** The patches are simple templates and must be reviewed by a person.
> The test runner uses a separate subprocess with a timeout in a temp folder; it is **not** a
> security sandbox, so do not run untrusted code with it. No LLM integration is implemented
> yet. No cloud APIs are called, though ChromaDB downloads a small embedding model on first run.

## Install

```bash
git clone https://github.com/chsushen/nexus-sre.git
cd nexus-sre
pip install -e .
```

## Usage

```bash
# Triage an incident (JSON payload or plain log / stack-trace file)
nexus-sre triage -l examples/zero_division.json

# Same, but verify the patch with a reproduction test you wrote
nexus-sre triage -l examples/zero_division.json --test-file examples/test_zero_division.py

# JSON output
nexus-sre triage -l examples/zero_division.json --format json

# API server (OpenAPI docs at http://localhost:8000/docs)
nexus-sre server --port 8000
```

Example (shortened) output of the first command:

```text
🚨 Status        : PATCH_GENERATED
[1] PRIVACY & SECRET SANITIZATION
    • Detected Types   : EMAIL
[3] ROOT CAUSE DIAGNOSIS
    • Mechanism        : ZeroDivisionError
    • Method           : keyword_rule (no confidence score; review the hypothesis)
[4] SYNTHESIZED REPAIR PATCH
    • Test status      : PASSED (import check only, fix NOT verified)
--- a/services/calc.py
+++ b/services/calc.py
@@ -1,2 +1,4 @@
 def compute_ratio(a, b):
+    if b == 0:
+        return 0.0
     return a / b
```

With `--test-file`, the status becomes `VERIFIED` only if your test passes on the patched code.

**Docker:** `docker compose up --build` starts ChromaDB, the API (port 8000) and a Streamlit
dashboard (port 8501).

## API

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/v1/incidents/triage` | Run the full pipeline on an incident payload (optional `reproduction_test` field) |
| `POST` | `/api/v1/incidents/patch/verify` | Run a test against patched code in a subprocess with a timeout |
| `POST` | `/api/v1/privacy/sanitize` | Redact secrets / personal data from text |
| `GET` | `/api/v1/health` | Health and configuration |

## Evaluation

`python -m evals.eval_harness` runs the pipeline on 15 incidents in
`evals/dataset/test_incidents.json`. These incidents were **written by the author** (not
collected from real systems), so the scores only show the rules work on these examples:

| Metric | Result |
|---|---|
| Failing function found | 15 / 15 |
| Failure type matched | 15 / 15 |
| Patch produced (non-empty diff; not checked for correctness) | 15 / 15 |
| Secret-type recall (expected secret types detected) | 82.6% |

## Tests

```bash
pip install pytest && pytest
```

## Roadmap

- Optional LLM-based diagnosis and patching (the `LLM_PROVIDER` setting is a placeholder).
- Run the test step in a real container sandbox.
- Evaluate on real, public incident data.

## License

Apache License 2.0, see [LICENSE](LICENSE). Author: Sushen Chunduri.
