from typing import Any
from fastapi import APIRouter, Depends, HTTPException, status
from ..core.config import settings
from ..core.logging_config import get_logger
from ..core.privacy_guard import privacy_guard
from ..core.security import SecurityGuard
from ..models.schemas import (
    IncidentPayload,
    IncidentTriageResponse,
    PatchVerificationRequest,
    PatchVerificationResponse,
    SanitizedLogResult,
)
from ..services.graph_orchestrator import graph_orchestrator
from ..services.sandbox_runner import sandbox_runner

logger = get_logger("api_endpoints")
router = APIRouter()


@router.post(
    "/incidents/triage",
    response_model=IncidentTriageResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(SecurityGuard.verify_auth_token)],
)
async def triage_incident(payload: IncidentPayload) -> IncidentTriageResponse:
    """
    Executes autonomous incident triage, PII/secret redaction, AST isolation,
    reproduction testing in sandbox, and unified patch generation.
    """
    try:
        response = graph_orchestrator.run_pipeline(payload)
        return response
    except Exception as e:
        logger.error(f"Incident triage failed for {payload.incident_id}: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Triage Pipeline Error: {str(e)}",
        )


@router.post(
    "/incidents/patch/verify",
    response_model=PatchVerificationResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(SecurityGuard.verify_auth_token)],
)
async def verify_patch(request: PatchVerificationRequest) -> PatchVerificationResponse:
    """
    Verifies candidate patch in an isolated, resource-constrained sandbox runner.
    """
    try:
        res = sandbox_runner.verify_patch(
            patched_code=request.code,
            test_code=request.test_code,
            timeout_seconds=request.timeout_seconds,
        )
        return res
    except Exception as e:
        logger.error(f"Patch verification error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Verification Sandbox Error: {str(e)}",
        )


@router.post(
    "/privacy/sanitize",
    response_model=SanitizedLogResult,
    status_code=status.HTTP_200_OK,
)
async def sanitize_logs(payload: dict[str, str]) -> SanitizedLogResult:
    """
    Redacts all PII, JWT, Bearer tokens, and secrets from input raw text.
    """
    text = payload.get("text", "")
    return privacy_guard.sanitize(text)


@router.get(
    "/health",
    status_code=status.HTTP_200_OK,
)
async def health_check() -> dict[str, Any]:
    """Liveness, readiness probe, and configuration status."""
    return {
        "status": "operational",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "llm_provider": settings.LLM_PROVIDER,
        "air_gapped_mode": settings.LLM_PROVIDER == "local",
        "sandbox_timeout_sec": settings.SANDBOX_TIMEOUT_SECONDS,
        "chroma_dir": settings.CHROMA_PERSIST_DIR,
    }
