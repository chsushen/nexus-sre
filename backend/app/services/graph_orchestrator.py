import time
from typing import Any
from ..core.logging_config import get_logger
from ..core.privacy_guard import privacy_guard
from ..models.schemas import (
    IncidentPayload,
    IncidentTriageResponse,
    IncidentStatus,
    DAGNodeExecution,
    SanitizedLogResult,
    ASTAnalysisResult,
    RootCauseReport,
    PatchProposal,
)
from .log_indexer import log_indexer
from .code_ast_parser import code_ast_parser
from .sandbox_runner import sandbox_runner
from .patch_synthesizer import patch_synthesizer

logger = get_logger("orchestrator")


class SREGraphOrchestrator:
    """
    Sequential incident-triage pipeline with a bounded retry loop (plain Python,
    not LangGraph).
    Nodes:
      1. Triage & Validate
      2. Privacy & Secret Sanitize
      3. Similar Log Index Search
      4. AST Symbol & Blame Parse
      5. Formulate Hypothesis & Test Case
      6. Sandboxed Verification (with loopback on failure)
      7. Unified Patch & PR Proposal
    """

    def __init__(self, max_refinement_cycles: int = 2):
        self.max_refinement_cycles = max_refinement_cycles

    def run_pipeline(self, incident: IncidentPayload) -> IncidentTriageResponse:
        total_start = time.time()
        dag_trace: list[DAGNodeExecution] = []
        logger.info(f"Starting autonomous triage for incident '{incident.incident_id}'")

        # ----------------------------------------------------
        # Step 1: Triage & Classify
        # ----------------------------------------------------
        t0 = time.time()
        service = incident.service_name or "core-service"
        severity = incident.severity.value if hasattr(incident.severity, "value") else str(incident.severity)
        dag_trace.append(
            DAGNodeExecution(
                step_name="1_TriageClassification",
                status="COMPLETED",
                duration_ms=round((time.time() - t0) * 1000, 2),
                output_summary=f"Classified as {severity} in service '{service}'",
            )
        )

        # ----------------------------------------------------
        # Step 2: Privacy & Secret Redaction
        # ----------------------------------------------------
        t0 = time.time()
        combined_logs = f"{incident.raw_logs}\n\nStack Trace:\n{incident.stack_trace}"
        sanitized: SanitizedLogResult = privacy_guard.sanitize(combined_logs)
        dag_trace.append(
            DAGNodeExecution(
                step_name="2_PrivacySanitize",
                status="COMPLETED",
                duration_ms=round((time.time() - t0) * 1000, 2),
                output_summary=f"Redacted {sanitized.redactions_count} sensitive tokens: {sanitized.detected_types}",
            )
        )

        # ----------------------------------------------------
        # Step 3: Local Log & Error Pattern Search (ChromaDB)
        # ----------------------------------------------------
        t0 = time.time()
        similar_incidents = log_indexer.search_similar(sanitized.sanitized_text, top_k=2)
        # Index current incident for future memory
        log_indexer.index_incident(
            incident_id=incident.incident_id,
            text=sanitized.sanitized_text,
            metadata={"service": service, "severity": severity},
        )
        dag_trace.append(
            DAGNodeExecution(
                step_name="3_LogSearchIndex",
                status="COMPLETED",
                duration_ms=round((time.time() - t0) * 1000, 2),
                output_summary=f"Retrieved {len(similar_incidents)} similar historical incidents from ChromaDB",
            )
        )

        # ----------------------------------------------------
        # Step 4: AST Symbol & Blame Parse
        # ----------------------------------------------------
        t0 = time.time()
        ast_result: ASTAnalysisResult = code_ast_parser.analyze_stack_trace_and_code(
            stack_trace=incident.stack_trace,
            code_snippet=incident.code_snippet,
            fallback_file=incident.file_path,
            commit_hash=incident.commit_hash,
        )
        dag_trace.append(
            DAGNodeExecution(
                step_name="4_ASTCodeParser",
                status="COMPLETED",
                duration_ms=round((time.time() - t0) * 1000, 2),
                output_summary=f"Isolated offending symbol '{ast_result.offending_symbol}' at line {ast_result.line_number}",
            )
        )

        # ----------------------------------------------------
        # Step 5 & 6: Cyclic Hypothesize & Sandboxed Verification Loop
        # ----------------------------------------------------
        root_cause = self._formulate_hypothesis(sanitized.sanitized_text, ast_result, incident.reproduction_test)
        patch_proposal = None
        current_cycle = 0
        verified = False

        while current_cycle <= self.max_refinement_cycles:
            t0 = time.time()
            current_cycle += 1

            # Synthesize patch
            temp_patch = patch_synthesizer.generate_patch(
                file_path=incident.file_path,
                original_code=incident.code_snippet,
                ast_analysis=ast_result,
                root_cause=root_cause,
            )

            # Sandboxed verification run
            verify_res = sandbox_runner.verify_patch(
                patched_code=temp_patch.patched_code,
                test_code=root_cause.reproduction_test_code,
            )

            dag_trace.append(
                DAGNodeExecution(
                    step_name=(
                        f"6_ReproductionTest_Cycle{current_cycle}"
                        if root_cause.is_user_supplied_test
                        else f"6_ImportCheck_Cycle{current_cycle}"
                    ),
                    status=verify_res.status,
                    duration_ms=round((time.time() - t0) * 1000, 2),
                    output_summary=f"Test outcome: {verify_res.status} ({verify_res.execution_time_ms}ms)",
                )
            )

            patch_proposal = patch_synthesizer.generate_patch(
                file_path=incident.file_path,
                original_code=incident.code_snippet,
                ast_analysis=ast_result,
                root_cause=root_cause,
                test_output=verify_res.stdout or verify_res.stderr,
                verification_status=verify_res.status,
            )

            if verify_res.passed or verify_res.status == "PASSED":
                verified = True
                break
            else:
                # Cyclic refinement: refine hypothesis for next attempt
                logger.info(f"Patch verification failed on cycle {current_cycle}. Looping back to refine hypothesis.")
                root_cause.hypothesis += f" [Refinement Cycle {current_cycle}: Addressing test failure: {verify_res.stderr[:100]}]"

        # ----------------------------------------------------
        # Step 7: Final Proposal
        # ----------------------------------------------------
        # VERIFIED means a user-supplied reproduction test passed on the patched code.
        # An import check alone is not verification of the fix.
        final_status = (
            IncidentStatus.VERIFIED
            if verified and root_cause.is_user_supplied_test
            else IncidentStatus.PATCH_GENERATED
        )
        dag_trace.append(
            DAGNodeExecution(
                step_name="7_ProposePR",
                status="COMPLETED",
                duration_ms=0.0,
                output_summary=f"Generated pull request diff with status: {final_status.value}",
            )
        )

        total_latency = round((time.time() - total_start) * 1000, 2)

        return IncidentTriageResponse(
            incident_id=incident.incident_id,
            title=incident.title,
            service_name=incident.service_name,
            severity=severity,
            status=final_status,
            sanitized_logs=sanitized,
            similar_incidents=similar_incidents,
            ast_analysis=ast_result,
            root_cause=root_cause,
            patch=patch_proposal or temp_patch,
            dag_execution_trace=dag_trace,
            total_latency_ms=total_latency,
        )

    def _formulate_hypothesis(
        self,
        sanitized_logs: str,
        ast_result: ASTAnalysisResult,
        user_test: str | None = None,
    ) -> RootCauseReport:
        """
        Picks a failure mechanism by keyword matching on the sanitized logs.

        This is a simple rule table, not a learned or LLM-based diagnosis, so no
        confidence score is reported. If the caller supplied a reproduction test it is
        used for verification; otherwise only an import/syntax check is generated.
        """
        mechanism = "Unhandled Exception"
        hypothesis = f"Exception encountered in '{ast_result.offending_symbol}' at line {ast_result.line_number}."

        logs_lower = sanitized_logs.lower()
        if "timeout" in logs_lower or "504" in logs_lower:
            mechanism = "Upstream Connection Timeout"
            hypothesis = "Log mentions a timeout/504: upstream call may lack a timeout or retry."
        elif "nonetype" in logs_lower or "attributeerror" in logs_lower:
            mechanism = "NoneType Dereference"
            hypothesis = (
                f"Log mentions NoneType/AttributeError: a value used in '{ast_result.offending_symbol}' may be None."
            )
        elif "zerodivision" in logs_lower or "division by zero" in logs_lower:
            mechanism = "ZeroDivisionError"
            hypothesis = f"Log mentions division by zero in '{ast_result.offending_symbol}'."
        elif "keyerror" in logs_lower:
            mechanism = "Missing Key in Dictionary"
            hypothesis = f"Log mentions KeyError: a dictionary key may be missing in '{ast_result.offending_symbol}'."

        if user_test:
            test_case = user_test
        else:
            test_case = (
                "def test_patched_module_imports():\n"
                "    # Import/syntax check only: confirms the patched file still parses and\n"
                "    # imports. It does NOT show that the original failure is fixed.\n"
                "    import service  # noqa: F401\n"
            )

        return RootCauseReport(
            hypothesis=hypothesis,
            failure_mechanism=mechanism,
            confidence_score=None,
            diagnosis_method="keyword_rule",
            reproduction_test_code=test_case,
            is_user_supplied_test=bool(user_test),
        )


graph_orchestrator = SREGraphOrchestrator()
