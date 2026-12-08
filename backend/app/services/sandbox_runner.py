import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from ..core.config import settings
from ..core.security import SecurityGuard
from ..models.schemas import PatchVerificationResponse


class SandboxRunnerService:
    """
    Runs the test against the patched code in a temporary directory, in a separate
    Python subprocess with a timeout and a reduced set of environment variables.
    NOTE: this is not a security sandbox (no network, filesystem or CPU/memory
    isolation). Do not run untrusted code with it.
    """

    def __init__(self, timeout_seconds: int = settings.SANDBOX_TIMEOUT_SECONDS):
        self.timeout_seconds = timeout_seconds

    def verify_patch(
        self,
        patched_code: str,
        test_code: str,
        timeout_seconds: int | None = None,
    ) -> PatchVerificationResponse:
        start_time = time.time()
        timeout = timeout_seconds or self.timeout_seconds

        with tempfile.TemporaryDirectory(prefix="nexus_sandbox_") as tmpdir:
            src_file = Path(tmpdir) / "service.py"
            test_file = Path(tmpdir) / "test_service.py"

            # Write code and test script
            src_file.write_text(patched_code, encoding="utf-8")

            # Prepend import of module under test into test code if not present
            formatted_test_code = test_code
            if "import service" not in test_code and "from service import" not in test_code:
                formatted_test_code = f"import sys\nsys.path.insert(0, '{tmpdir}')\nimport service\nfrom service import *\n\n{test_code}"

            test_file.write_text(formatted_test_code, encoding="utf-8")

            # Environment with blocked network & no cache writes
            env = SecurityGuard.get_sandbox_env()
            env["PYTHONPATH"] = tmpdir

            cmd = [
                sys.executable,
                "-m",
                "pytest",
                str(test_file),
                "-v",
                "--tb=short",
                "-s",
            ]

            try:
                proc = subprocess.run(
                    cmd,
                    cwd=tmpdir,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=timeout,
                )

                duration_ms = round((time.time() - start_time) * 1000, 2)
                passed = proc.returncode == 0

                status_label = "PASSED" if passed else "FAILED"
                return PatchVerificationResponse(
                    status=status_label,
                    passed=passed,
                    stdout=proc.stdout.strip(),
                    stderr=proc.stderr.strip(),
                    execution_time_ms=duration_ms,
                )

            except subprocess.TimeoutExpired:
                duration_ms = round((time.time() - start_time) * 1000, 2)
                return PatchVerificationResponse(
                    status="TIMEOUT",
                    passed=False,
                    stdout="",
                    stderr=f"Security Alert: Execution timed out after {timeout} seconds.",
                    execution_time_ms=duration_ms,
                )
            except Exception as e:
                duration_ms = round((time.time() - start_time) * 1000, 2)
                return PatchVerificationResponse(
                    status="ERROR",
                    passed=False,
                    stdout="",
                    stderr=f"Sandbox Execution Error: {str(e)}",
                    execution_time_ms=duration_ms,
                )


sandbox_runner = SandboxRunnerService()
