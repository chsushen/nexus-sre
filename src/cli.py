"""CLI entrypoint for Nexus-SRE Incident Triage platform."""

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

from backend.app.models.schemas import IncidentPayload, IncidentSeverity
from backend.app.services.graph_orchestrator import graph_orchestrator


def create_parser() -> argparse.ArgumentParser:
    """Builds CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="nexus-sre",
        description="Nexus-SRE: Autonomous SRE Incident Triage & Self-Healing Platform",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # 1. Triage Subcommand
    triage_parser = subparsers.add_parser("triage", help="Triage an incident log file or stack trace")
    triage_parser.add_argument(
        "--log-file",
        "-l",
        type=str,
        required=True,
        help="Path to the raw incident log or stack trace file.",
    )
    triage_parser.add_argument(
        "--service",
        "-s",
        type=str,
        default="core-service",
        help="Target service name (default: core-service).",
    )
    triage_parser.add_argument(
        "--severity",
        type=str,
        default="P1_HIGH",
        choices=["P0_CRITICAL", "P1_HIGH", "P2_MEDIUM", "P3_LOW"],
        help="Incident severity level (default: P1_HIGH).",
    )
    triage_parser.add_argument(
        "--test-file",
        type=str,
        default=None,
        help="Optional pytest file that reproduces the failure. Only with this can a patch be marked VERIFIED.",
    )
    triage_parser.add_argument(
        "--format",
        "-f",
        type=str,
        default="text",
        choices=["text", "json"],
        help="Output format (default: text).",
    )

    # 2. Server Subcommand
    server_parser = subparsers.add_parser("server", help="Start the FastAPI backend and OpenAPI server")
    server_parser.add_argument(
        "--host",
        type=str,
        default="0.0.0.0",
        help="Bind interface host (default: 0.0.0.0).",
    )
    server_parser.add_argument(
        "--port",
        "-p",
        type=int,
        default=8000,
        help="Port to listen on (default: 8000).",
    )
    server_parser.add_argument(
        "--reload",
        action="store_true",
        help="Enable auto-reload on code change.",
    )

    return parser


def run_triage(args: argparse.Namespace) -> int:
    """Runs incident triage locally with the rule-based pipeline."""
    log_path = Path(args.log_file).resolve()
    if not log_path.exists():
        print(f"❌ Error: Specified log file not found at {log_path}", file=sys.stderr)
        return 1

    raw_content = log_path.read_text(encoding="utf-8", errors="replace")

    # If log file is JSON (e.g. incident payload or test fixture)
    incident_id = f"INC-CLI-{uuid.uuid4().hex[:6].upper()}"
    title = f"Triage report for {log_path.name}"
    raw_logs = raw_content
    stack_trace = ""
    code_snippet = ""
    file_path = ""

    # Check if input is a JSON payload
    severity_enum = getattr(IncidentSeverity, args.severity, IncidentSeverity.P1_HIGH)
    try:
        parsed_json = json.loads(raw_content)
        if isinstance(parsed_json, list) and len(parsed_json) > 0:
            parsed_json = parsed_json[0]
        if isinstance(parsed_json, dict):
            raw_logs = parsed_json.get("raw_logs", raw_content)
            stack_trace = parsed_json.get("stack_trace", "")
            code_snippet = parsed_json.get("code_snippet", "")
            file_path = parsed_json.get("file_path", "")
            title = parsed_json.get("title", title)
            incident_id = parsed_json.get("incident_id", incident_id)
            if "service_name" in parsed_json:
                args.service = parsed_json["service_name"]
            if "severity" in parsed_json:
                severity_enum = getattr(IncidentSeverity, parsed_json["severity"], severity_enum)
    except Exception:
        # Plain text log or stack trace
        if "Traceback" in raw_content or "File " in raw_content:
            stack_trace = raw_content

    reproduction_test = None
    if getattr(args, "test_file", None):
        reproduction_test = Path(args.test_file).read_text(encoding="utf-8")
    elif isinstance(locals().get("parsed_json"), dict):
        reproduction_test = locals()["parsed_json"].get("reproduction_test")

    payload = IncidentPayload(
        reproduction_test=reproduction_test,
        incident_id=incident_id,
        title=title,
        raw_logs=raw_logs,
        stack_trace=stack_trace,
        service_name=args.service,
        code_snippet=code_snippet,
        file_path=file_path,
        severity=severity_enum,
    )

    result = graph_orchestrator.run_pipeline(payload)

    if args.format == "json":
        print(result.model_dump_json(indent=2))
        return 0

    # Rich Text Terminal Output
    print("\n" + "=" * 72)
    print(f"🛡️  NEXUS-SRE AUTONOMOUS INCIDENT TRIAGE REPORT")
    print(f"📋 Incident ID   : {result.incident_id}")
    print(f"🚨 Status        : {result.status.value}")
    print(f"⏱️  Total Latency : {result.total_latency_ms:.2f} ms")
    print("=" * 72)

    print("\n[1] PRIVACY & SECRET SANITIZATION")
    print(f"    • Redactions Count : {result.sanitized_logs.redactions_count}")
    print(f"    • Detected Types   : {', '.join(result.sanitized_logs.detected_types) or 'None'}")

    print("\n[2] AST STATIC SCOPE ANALYSIS")
    print(f"    • Target File      : {result.ast_analysis.file_path}")
    print(f"    • Offending Symbol : {result.ast_analysis.offending_symbol}")
    print(f"    • Fault Line No    : {result.ast_analysis.line_number}")

    print("\n[3] ROOT CAUSE DIAGNOSIS")
    print(f"    • Mechanism        : {result.root_cause.failure_mechanism}")
    print(f"    • Method           : {result.root_cause.diagnosis_method} (no confidence score; review the hypothesis)")
    print(f"    • Hypothesis       : {result.root_cause.hypothesis}")

    print("\n[4] SYNTHESIZED REPAIR PATCH")
    print(f"    • PR Title         : {result.patch.pr_title}")
    check_kind = "reproduction test" if result.root_cause.is_user_supplied_test else "import check only, fix NOT verified"
    print(f"    • Test status      : {result.patch.verification_status} ({check_kind})")
    print("--- Unified Diff ---")
    print(result.patch.unified_diff.strip())
    print("--------------------")

    print("\n[5] DAG EXECUTION TRACE")
    for step in result.dag_execution_trace:
        print(f"    ✓ {step.step_name:25s} [{step.status}] ({step.duration_ms:.2f}ms)")
    print("=" * 72 + "\n")

    return 0


def run_server(args: argparse.Namespace) -> int:
    """Launches the Uvicorn ASGI server hosting the REST API."""
    import uvicorn
    print(f"🚀 Launching Nexus-SRE Server on http://{args.host}:{args.port}")
    uvicorn.run(
        "backend.app.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
    )
    return 0


def main():
    """CLI script entrypoint."""
    parser = create_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if args.command == "triage":
        code = run_triage(args)
        sys.exit(code)
    elif args.command == "server":
        code = run_server(args)
        sys.exit(code)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
