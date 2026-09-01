"""Unit tests for the isolated Sandbox Runner service."""

import pytest
from backend.app.services.sandbox_runner import SandboxRunnerService


def test_sandbox_runner_passing_test():
    runner = SandboxRunnerService(timeout_seconds=5)
    code = """
def add(a, b):
    return a + b
"""
    test_code = """
def test_add():
    assert add(2, 3) == 5
"""
    res = runner.verify_patch(patched_code=code, test_code=test_code)
    assert res.passed is True
    assert res.status == "PASSED"
    assert "test_add PASSED" in res.stdout


def test_sandbox_runner_failing_assertion():
    runner = SandboxRunnerService(timeout_seconds=5)
    code = """
def add(a, b):
    return a - b  # Bug
"""
    test_code = """
def test_add():
    assert add(2, 3) == 5
"""
    res = runner.verify_patch(patched_code=code, test_code=test_code)
    assert res.passed is False
    assert res.status == "FAILED"
    assert "FAILED" in res.stdout


def test_sandbox_runner_timeout():
    runner = SandboxRunnerService(timeout_seconds=1)
    code = """
import time
def infinite():
    time.sleep(10)
    return True
"""
    test_code = """
def test_infinite():
    infinite()
"""
    res = runner.verify_patch(patched_code=code, test_code=test_code, timeout_seconds=1)
    assert res.passed is False
    assert res.status == "TIMEOUT"
    assert "timed out" in res.stderr.lower()


def test_sandbox_runner_syntax_error():
    runner = SandboxRunnerService(timeout_seconds=5)
    code = "def broken(:"
    test_code = "def test_nothing(): pass"

    res = runner.verify_patch(patched_code=code, test_code=test_code)
    assert res.passed is False
    assert res.status == "FAILED"
