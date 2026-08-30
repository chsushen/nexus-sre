import pytest
from fastapi.testclient import TestClient
from backend.app.main import app


@pytest.fixture
def client():
    return TestClient(app)


def test_health_endpoint(client):
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "operational"
    assert data["app"] == "Nexus-SRE"
    assert "air_gapped_mode" in data


def test_sanitize_endpoint(client):
    payload = {"text": "Error for user engineer@company.com with token ghp_1234567890abcdefghijklmnopqrstuvwxyz12"}
    res = client.post("/api/v1/privacy/sanitize", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert "engineer@company.com" not in data["sanitized_text"]
    assert "[REDACTED_EMAIL]" in data["sanitized_text"]
    assert "[REDACTED_GITHUB_TOKEN]" in data["sanitized_text"]
    assert data["redactions_count"] == 2


def test_triage_endpoint(client):
    payload = {
        "incident_id": "API-INC-1",
        "title": "NoneType Error in Webhook",
        "raw_logs": "ERROR webhook dispatch failed for 10.0.0.1",
        "stack_trace": 'File "services/hook.py", line 4, in send_hook\n  target = client.endpoint.url\nAttributeError: \'NoneType\' object has no attribute \'url\'',
        "service_name": "webhook-svc",
        "code_snippet": "def send_hook(client):\n    target = client.endpoint.url\n    return target",
        "file_path": "services/hook.py",
        "severity": "P1_HIGH",
    }
    res = client.post("/api/v1/incidents/triage", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["incident_id"] == "API-INC-1"
    assert "sanitized_logs" in data
    assert "ast_analysis" in data
    assert "patch" in data
    assert len(data["dag_execution_trace"]) >= 5


def test_verify_patch_endpoint(client):
    payload = {
        "code": "def add(a, b):\n    return a + b",
        "test_code": "def test_add():\n    from service import add\n    assert add(2, 3) == 5",
        "timeout_seconds": 5,
    }
    res = client.post("/api/v1/incidents/patch/verify", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "PASSED"
    assert data["passed"] is True
