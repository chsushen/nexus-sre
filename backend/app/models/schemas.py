from datetime import datetime, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


class IncidentSeverity(str, Enum):
    P0_CRITICAL = "P0_CRITICAL"
    P1_HIGH = "P1_HIGH"
    P2_MEDIUM = "P2_MEDIUM"
    P3_LOW = "P3_LOW"


class IncidentStatus(str, Enum):
    TRIAGED = "TRIAGED"
    SANITIZED = "SANITIZED"
    ANALYZING = "ANALYZING"
    PATCH_GENERATED = "PATCH_GENERATED"
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    RESOLVED = "RESOLVED"


class SanitizedLogResult(BaseModel):
    sanitized_text: str
    redactions_count: int
    detected_types: list[str] = Field(default_factory=list)


class ASTNodeInfo(BaseModel):
    name: str
    node_type: str
    lineno: int
    end_lineno: int
    parameters: list[str] = Field(default_factory=list)
    docstring: str | None = None
    complexity: int = 1


class ASTAnalysisResult(BaseModel):
    offending_symbol: str
    symbol_type: str
    file_path: str
    line_number: int
    context_code: str
    call_hierarchy: list[str] = Field(default_factory=list)
    blame_info: dict[str, Any] = Field(default_factory=dict)


class RootCauseReport(BaseModel):
    hypothesis: str
    failure_mechanism: str
    # Diagnosis is a keyword rule match, so no calibrated confidence is available.
    confidence_score: float | None = Field(default=None, ge=0.0, le=1.0)
    diagnosis_method: str = "keyword_rule"
    reproduction_test_code: str
    # True only when the caller supplied a real reproduction test; otherwise the test
    # is an import/syntax check of the patched code.
    is_user_supplied_test: bool = False


class PatchProposal(BaseModel):
    unified_diff: str
    original_code: str
    patched_code: str
    verification_status: str
    test_output: str
    pr_title: str
    pr_body: str


class DAGNodeExecution(BaseModel):
    step_name: str
    status: str
    duration_ms: float
    output_summary: str


class IncidentPayload(BaseModel):
    incident_id: str
    title: str
    raw_logs: str
    stack_trace: str
    service_name: str = "core-service"
    repo_name: str = "enterprise/monorepo"
    code_snippet: str = ""
    file_path: str = "app/service.py"
    commit_hash: str = "c0ffee1"
    severity: IncidentSeverity = IncidentSeverity.P1_HIGH
    # Optional pytest code that reproduces the failure. Only when this is given can a
    # patch reach status VERIFIED; without it the pipeline runs an import check only.
    reproduction_test: str | None = None


class IncidentTriageResponse(BaseModel):
    incident_id: str
    title: str
    service_name: str
    severity: str
    status: IncidentStatus
    sanitized_logs: SanitizedLogResult
    similar_incidents: list[dict[str, Any]] = Field(default_factory=list)
    ast_analysis: ASTAnalysisResult
    root_cause: RootCauseReport
    patch: PatchProposal
    dag_execution_trace: list[DAGNodeExecution] = Field(default_factory=list)
    total_latency_ms: float
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class PatchVerificationRequest(BaseModel):
    code: str
    test_code: str
    timeout_seconds: int = 8


class PatchVerificationResponse(BaseModel):
    status: str
    passed: bool
    stdout: str
    stderr: str
    execution_time_ms: float
