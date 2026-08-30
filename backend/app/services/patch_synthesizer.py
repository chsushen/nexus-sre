import difflib
import re
from typing import Any
from ..models.schemas import PatchProposal, RootCauseReport, ASTAnalysisResult


class PatchSynthesizerService:
    """
    Generates unified Git patch diffs and pull request descriptions
    compatible with `git apply` and GitHub / GitLab PR workflows.
    """

    def generate_patch(
        self,
        file_path: str,
        original_code: str,
        ast_analysis: ASTAnalysisResult,
        root_cause: RootCauseReport,
        test_output: str = "",
        verification_status: str = "PASSED",
    ) -> PatchProposal:
        # Synthesize patched code
        patched_code = self._synthesize_code_fix(original_code, ast_analysis, root_cause)

        # Generate unified git diff
        diff_text = self.create_unified_diff(
            original_code=original_code,
            patched_code=patched_code,
            file_path=file_path,
        )

        pr_title = f"fix({ast_analysis.offending_symbol}): resolve {root_cause.failure_mechanism}"
        pr_body = (
            f"### 🛡️ Nexus-SRE Autonomous Patch Proposal\n\n"
            f"**Affected Symbol**: `{ast_analysis.offending_symbol}` ({ast_analysis.symbol_type})\n"
            f"**File**: `{file_path}` (Line {ast_analysis.line_number})\n\n"
            f"#### 🔍 Root Cause Analysis\n"
            f"{root_cause.hypothesis}\n\n"
            f"#### 🧪 Sandboxed Verification\n"
            f"- Status: **{verification_status}**\n"
            f"- Test Runner Output:\n```text\n{test_output[:400]}\n```\n\n"
            f"> *Generated automatically by Nexus-SRE Air-Gapped Engine.*"
        )

        return PatchProposal(
            unified_diff=diff_text,
            original_code=original_code,
            patched_code=patched_code,
            verification_status=verification_status,
            test_output=test_output,
            pr_title=pr_title,
            pr_body=pr_body,
        )

    def create_unified_diff(self, original_code: str, patched_code: str, file_path: str) -> str:
        """Produces standard git-compatible unified diff."""
        orig_lines = original_code.splitlines(keepends=True)
        patched_lines = patched_code.splitlines(keepends=True)

        diff = difflib.unified_diff(
            orig_lines,
            patched_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm="",
        )
        return "".join(diff)

    def _synthesize_code_fix(
        self,
        code: str,
        ast_info: ASTAnalysisResult,
        root_cause: RootCauseReport,
    ) -> str:
        """
        Pattern-directed code repair for common SRE failure modes:
        - NoneType / Null dereferences
        - KeyErrors / IndexErrors
        - ZeroDivisionErrors
        - Unclosed resource leaks (try/finally)
        - Connection timeouts
        """
        lines = code.split("\n")
        line_idx = max(0, min(len(lines) - 1, ast_info.line_number - 1))
        target_line = lines[line_idx]

        # 1. NoneType / AttributeError check
        if "NoneType" in root_cause.failure_mechanism or "AttributeError" in root_cause.failure_mechanism:
            # Find variable before dot or subscript
            var_match = re.search(r"(\w+)(?:\.|\b\[)", target_line)
            if var_match and "if " not in target_line:
                var_name = var_match.group(1)
                indent = len(target_line) - len(target_line.lstrip())
                guard = f"{' ' * indent}if {var_name} is None:\n{' ' * (indent + 4)}return None"
                lines.insert(line_idx, guard)
                return "\n".join(lines)

        # 2. ZeroDivisionError
        if "ZeroDivision" in root_cause.failure_mechanism or "division by zero" in root_cause.hypothesis.lower():
            div_match = re.search(r"/\s*(\w+)", target_line)
            if div_match and "if " not in target_line:
                var_name = div_match.group(1)
                indent = len(target_line) - len(target_line.lstrip())
                guard = f"{' ' * indent}if {var_name} == 0:\n{' ' * (indent + 4)}return 0.0"
                lines.insert(line_idx, guard)
                return "\n".join(lines)

        # 3. KeyError / IndexError
        if "KeyError" in root_cause.failure_mechanism or "IndexError" in root_cause.failure_mechanism:
            sub_match = re.search(r"(\w+)\[([^\]]+)\]", target_line)
            if sub_match:
                container, key = sub_match.group(1), sub_match.group(2)
                # Replace with safe container.get(key, default)
                safe_access = target_line.replace(f"{container}[{key}]", f"{container}.get({key})")
                lines[line_idx] = safe_access
                return "\n".join(lines)

        # 4. Resource Leak / Connection Exhaustion
        if "Resource" in root_cause.failure_mechanism or "connection" in root_cause.hypothesis.lower():
            indent = len(target_line) - len(target_line.lstrip())
            cleanup = f"{' ' * indent}finally:\n{' ' * (indent + 4)}if 'conn' in locals() and conn:\n{' ' * (indent + 8)}conn.close()"
            lines.append(cleanup)
            return "\n".join(lines)

        # 5. Default defensive wrapper: wrap target in try-except block
        indent = len(target_line) - len(target_line.lstrip())
        wrapped = [
            f"{' ' * indent}try:",
            f"    {target_line}",
            f"{' ' * indent}except Exception as err:",
            f"{' ' * (indent + 4)}logger.error(f'Handled incident error: {{err}}')",
            f"{' ' * (indent + 4)}return None",
        ]
        lines[line_idx] = "\n".join(wrapped)
        return "\n".join(lines)


patch_synthesizer = PatchSynthesizerService()
