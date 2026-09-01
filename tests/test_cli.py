"""Unit and integration tests for Nexus-SRE CLI entrypoint."""

import json
import tempfile
from pathlib import Path
import pytest

from src.cli import create_parser, run_triage


def test_cli_parser_subcommands():
    parser = create_parser()

    # Test triage subcommand arguments
    args_triage = parser.parse_args(["triage", "--log-file", "test.log", "--severity", "P0_CRITICAL", "--format", "json"])
    assert args_triage.command == "triage"
    assert args_triage.log_file == "test.log"
    assert args_triage.severity == "P0_CRITICAL"
    assert args_triage.format == "json"

    # Test server subcommand arguments
    args_server = parser.parse_args(["server", "--port", "9000", "--host", "127.0.0.1", "--reload"])
    assert args_server.command == "server"
    assert args_server.port == 9000
    assert args_server.host == "127.0.0.1"
    assert args_server.reload is True


def test_cli_run_triage_missing_file():
    parser = create_parser()
    args = parser.parse_args(["triage", "--log-file", "non_existent_path_9999.log"])
    exit_code = run_triage(args)
    assert exit_code == 1


def test_cli_run_triage_with_raw_log(capsys):
    raw_trace = """
Traceback (most recent call last):
  File "services/worker.py", line 42, in process_batch
    return items[0] / count
ZeroDivisionError: division by zero
"""
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".log") as f:
        f.write(raw_trace)
        log_path = f.name

    try:
        parser = create_parser()
        args = parser.parse_args(["triage", "--log-file", log_path, "--format", "text"])
        exit_code = run_triage(args)

        assert exit_code == 0
        captured = capsys.readouterr()
        assert "NEXUS-SRE AUTONOMOUS INCIDENT TRIAGE REPORT" in captured.out
        assert "ZeroDivisionError" in captured.out or "ZeroDivision" in captured.out
        assert "DAG EXECUTION TRACE" in captured.out
    finally:
        Path(log_path).unlink(missing_ok=True)


def test_cli_run_triage_with_json_format(capsys):
    incident_data = {
        "incident_id": "TEST-JSON-INC",
        "title": "Test JSON incident",
        "service_name": "auth-service",
        "severity": "P2_MEDIUM",
        "file_path": "services/auth.py",
        "raw_logs": "ERROR failed token verification admin@corp.com with ghp_TESTTOKEN12345678901234",
        "stack_trace": 'Traceback (most recent call last):\n  File "services/auth.py", line 10, in verify\n    raise KeyError("missing token")',
        "code_snippet": "def verify():\n    raise KeyError('missing token')",
    }

    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json") as f:
        f.write(json.dumps(incident_data))
        json_path = f.name

    try:
        parser = create_parser()
        args = parser.parse_args(["triage", "--log-file", json_path, "--format", "json"])
        exit_code = run_triage(args)

        assert exit_code == 0
        captured = capsys.readouterr()
        output_json = json.loads(captured.out)
        assert output_json["incident_id"] == "TEST-JSON-INC"
        assert output_json["service_name"] == "auth-service"
        assert output_json["sanitized_logs"]["redactions_count"] >= 1
    finally:
        Path(json_path).unlink(missing_ok=True)
