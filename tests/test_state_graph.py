import pytest
from backend.app.models.schemas import IncidentPayload, IncidentSeverity, IncidentStatus
from backend.app.services.graph_orchestrator import graph_orchestrator


def test_state_graph_full_lifecycle():
    payload = IncidentPayload(
        incident_id="TEST-INC-99",
        title="Test Zero Division Failure",
        raw_logs="ERROR calculation failed for user admin@test.com with key AKIAIOSFODNN7EXAMPLE",
        stack_trace=(
            'Traceback (most recent call last):\n'
            '  File "services/calc.py", line 2, in compute_ratio\n'
            '    return a / b\n'
            'ZeroDivisionError: division by zero'
        ),
        service_name="calc-service",
        code_snippet="def compute_ratio(a, b):\n    return a / b",
        file_path="services/calc.py",
        severity=IncidentSeverity.P1_HIGH,
    )

    response = graph_orchestrator.run_pipeline(payload)

    # 1. Check metadata and status
    assert response.incident_id == "TEST-INC-99"
    # No reproduction test supplied -> import check only, so never VERIFIED.
    assert response.status == IncidentStatus.PATCH_GENERATED
    assert response.root_cause.confidence_score is None
    assert response.total_latency_ms > 0

    # 2. Check privacy redaction occurred
    assert "[REDACTED_EMAIL]" in response.sanitized_logs.sanitized_text
    assert "[REDACTED_AWS_KEY]" in response.sanitized_logs.sanitized_text

    # 3. Check AST isolation
    assert response.ast_analysis.offending_symbol == "compute_ratio"
    assert response.ast_analysis.line_number == 2

    # 4. Check Root Cause
    assert "ZeroDivision" in response.root_cause.failure_mechanism

    # 5. Check Patch proposal was synthesized
    assert "diff" in response.patch.unified_diff or "services/calc.py" in response.patch.unified_diff
    assert response.patch.pr_title.startswith("fix(compute_ratio)")

    # 6. Verify DAG Trace steps
    step_names = [s.step_name for s in response.dag_execution_trace]
    assert "1_TriageClassification" in step_names
    assert "2_PrivacySanitize" in step_names
    assert "3_LogSearchIndex" in step_names
    assert "4_ASTCodeParser" in step_names
    assert any("6_ImportCheck" in s for s in step_names)
    assert "7_ProposePR" in step_names


def _zero_div_payload(test_code):
    return IncidentPayload(
        incident_id="TEST-INC-100",
        title="Zero division",
        raw_logs="ZeroDivisionError: division by zero",
        stack_trace=(
            'Traceback (most recent call last):\n'
            '  File "services/calc.py", line 2, in compute_ratio\n'
            '    return a / b\n'
            'ZeroDivisionError: division by zero'
        ),
        code_snippet="def compute_ratio(a, b):\n    return a / b",
        file_path="services/calc.py",
        reproduction_test=test_code,
    )


def test_user_reproduction_test_can_verify_patch():
    test_code = "from service import compute_ratio\n\ndef test_zero():\n    assert compute_ratio(1, 0) == 0.0\n"
    response = graph_orchestrator.run_pipeline(_zero_div_payload(test_code))
    assert response.status == IncidentStatus.VERIFIED
    assert any("6_ReproductionTest" in s.step_name for s in response.dag_execution_trace)


def test_failing_user_test_is_not_reported_verified():
    test_code = "from service import compute_ratio\n\ndef test_zero():\n    assert compute_ratio(1, 0) == 42\n"
    response = graph_orchestrator.run_pipeline(_zero_div_payload(test_code))
    assert response.status == IncidentStatus.PATCH_GENERATED
