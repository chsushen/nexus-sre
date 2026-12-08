import os
from pathlib import Path
from fastapi import HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from .config import settings

security_bearer = HTTPBearer(auto_error=False)


class SecurityGuard:
    """Security validations for sandboxed subprocesses and API access."""

    @staticmethod
    def verify_auth_token(credentials: HTTPAuthorizationCredentials = Security(security_bearer)) -> bool:
        if not settings.REQUIRE_AUTH:
            return True
        if not credentials or credentials.credentials != settings.AUTH_TOKEN:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing enterprise authorization token.",
            )
        return True

    @staticmethod
    def sanitize_path(base_dir: str | Path, target_path: str | Path) -> Path:
        """Guards against directory traversal attacks."""
        resolved_base = Path(base_dir).resolve()
        resolved_target = Path(target_path).resolve()
        try:
            resolved_target.relative_to(resolved_base)
        except ValueError:
            raise ValueError(f"Security Alert: Path traversal attempt detected outside '{resolved_base}'.")
        return resolved_target

    @staticmethod
    def get_sandbox_env() -> dict[str, str]:
        """Provides minimal safe environment variables for sandboxed subprocesses."""
        safe_keys = ["PATH", "LANG", "LC_ALL", "PYTHONPATH"]
        env = {k: os.environ[k] for k in safe_keys if k in os.environ}
        # Disable python cache writes (this does not isolate the process)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONUNBUFFERED"] = "1"
        return env
