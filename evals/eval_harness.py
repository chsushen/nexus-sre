import json
import os
import sys
import time
from pathlib import Path

# Add backend directory to sys.path
backend_path = str(Path(__file__).resolve().parent.parent / "backend")
if backend_path not in sys.path:
    sys.path.insert(0, backend_path)

from app.models.schemas import IncidentPayload
from app.services.graph_orchestrator import graph_orchestrator


def run_evaluation_benchmark(dataset_path: str | None = None) -> dict:
    default_dataset = Path(__file__).resolve().parent / "dataset" / "test_incidents.json"
    data_file = Path(dataset_path) if dataset_path else default_dataset

    if not data_file.exists():
        print(f"Error: Dataset not found at {data_file}")
        return {}

    with open(data_file, "r", encoding="utf-8") as f:
        incidents_data = json.load(f)

    total_incidents = len(incidents_data)
    print(f"\n==================================================================")
    print(f"🔬 Running Nexus-SRE Evaluation Benchmark ({total_incidents} Ground-Truth Incidents)")
    print(f"==================================================================\n")

    symbol_matches = 0
    root_cause_matches = 0
    valid_patches = 0
    privacy_redaction_hits = 0
    total_expected_secrets = 0
    total_latency_ms = 0.0

    results_table = []

    for item in incidents_data:
        payload = IncidentPayload(
            incident_id=item["incident_id"],
            title=item["title"],
            raw_logs=item["raw_logs"],
            stack_trace=item["stack_trace"],
            service_name=item["service_name"],
            code_snippet=item["code_snippet"],
            file_path=item["file_path"],
            severity=item["severity"],
        )

        t_start = time.time()
        res = graph_orchestrator.run_pipeline(payload)
        latency = (time.time() - t_start) * 1000
        total_latency_ms += latency

        # 1. Symbol Extraction Precision
        symbol_correct = (res.ast_analysis.offending_symbol == item["expected_symbol"])
        if symbol_correct:
            symbol_matches += 1

        # 2. Root Cause Accuracy
        rc_correct = (item["expected_failure_mechanism"] in res.root_cause.failure_mechanism or 
                      res.root_cause.failure_mechanism in item["expected_failure_mechanism"])
        if rc_correct:
            root_cause_matches += 1

        # 3. Patch produced (non-empty diff; does NOT check that the patch fixes anything)
        has_patch = bool(res.patch and res.patch.unified_diff and len(res.patch.unified_diff.strip()) > 0)
        if has_patch:
            valid_patches += 1

        # 4. Privacy Redaction Recall
        expected_secrets = item.get("secret_types_present", [])
        total_expected_secrets += len(expected_secrets)
        detected_secrets = res.sanitized_logs.detected_types
        for s in expected_secrets:
            # Count a hit only if that specific secret type was detected.
            if s in detected_secrets:
                privacy_redaction_hits += 1

        results_table.append({
            "id": item["incident_id"],
            "title": item["title"][:38] + ("..." if len(item["title"]) > 38 else ""),
            "symbol_ok": "✅" if symbol_correct else "❌",
            "rc_ok": "✅" if rc_correct else "❌",
            "patch_ok": "✅" if has_patch else "❌",
            "redactions": res.sanitized_logs.redactions_count,
            "latency_ms": round(latency, 1),
        })

    # Print summary table
    print(f"{'ID':<10} | {'Title':<41} | {'Symbol':<6} | {'RC':<4} | {'Patch':<5} | {'Redacts':<7} | {'Latency':<8}")
    print("-" * 92)
    for r in results_table:
        print(f"{r['id']:<10} | {r['title']:<41} | {r['symbol_ok']:<6} | {r['rc_ok']:<4} | {r['patch_ok']:<5} | {r['redactions']:<7} | {r['latency_ms']}ms")

    symbol_precision = (symbol_matches / total_incidents) * 100
    rc_accuracy = (root_cause_matches / total_incidents) * 100
    patch_score = (valid_patches / total_incidents) * 100
    redaction_recall = (privacy_redaction_hits / max(1, total_expected_secrets)) * 100
    avg_latency = total_latency_ms / total_incidents

    metrics = {
        "total_incidents": total_incidents,
        "symbol_isolation_precision": round(symbol_precision, 2),
        "root_cause_accuracy": round(rc_accuracy, 2),
        "patch_validity_score": round(patch_score, 2),
        "privacy_redaction_recall": round(redaction_recall, 2),
        "average_triage_latency_ms": round(avg_latency, 2),
    }

    print("\n==================================================================")
    print("📊 BENCHMARK EVALUATION SUMMARY")
    print("==================================================================")
    print(f"• AST Symbol Isolation Precision : {metrics['symbol_isolation_precision']}%")
    print(f"• Root Cause Analysis Accuracy   : {metrics['root_cause_accuracy']}%")
    print(f"• Patch produced (non-empty diff): {metrics['patch_validity_score']}%")
    print(f"• Privacy Redaction Recall       : {metrics['privacy_redaction_recall']}%")
    print(f"• Average Pipeline Latency       : {metrics['average_triage_latency_ms']} ms")
    print("==================================================================\n")

    return metrics


if __name__ == "__main__":
    run_evaluation_benchmark()
