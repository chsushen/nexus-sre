import pytest
from backend.app.core.privacy_guard import PrivacyGuard, privacy_guard


def test_redact_aws_access_key():
    raw = "AWS authorization failed with Key ID AKIAIOSFODNN7EXAMPLE in us-east-1."
    res = privacy_guard.sanitize(raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in res.sanitized_text
    assert "[REDACTED_AWS_KEY]" in res.sanitized_text
    assert "AWS_ACCESS_KEY" in res.detected_types


def test_redact_github_pat():
    raw = "Failed pushing code using ghp_1234567890abcdefghijklmnopqrstuvwxyz12 to git."
    res = privacy_guard.sanitize(raw)
    assert "ghp_1234567890abcdefghijklmnopqrstuvwxyz12" not in res.sanitized_text
    assert "[REDACTED_GITHUB_TOKEN]" in res.sanitized_text
    assert "GITHUB_TOKEN" in res.detected_types


def test_redact_jwt_and_bearer():
    raw = "HTTP 401: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.doNotLeakThisKey"
    res = privacy_guard.sanitize(raw)
    assert "Bearer eyJhbGciOiJIUzI1Ni" not in res.sanitized_text
    assert "JWT" in res.detected_types or "BEARER_TOKEN" in res.detected_types


def test_redact_emails_and_ips():
    raw = "User admin.ops@enterprise.internal connected from 192.168.10.45"
    res = privacy_guard.sanitize(raw)
    assert "admin.ops@enterprise.internal" not in res.sanitized_text
    assert "192.168.10.45" not in res.sanitized_text
    assert "[REDACTED_EMAIL]" in res.sanitized_text
    assert "[REDACTED_IP]" in res.sanitized_text


def test_redact_credit_card_luhn():
    # Valid Visa card format
    raw = "Billing error with card 4532-0150-1234-5678 on gateway."
    res = privacy_guard.sanitize(raw)
    assert "4532-0150-1234-5678" not in res.sanitized_text
    assert "[REDACTED_CREDIT_CARD]" in res.sanitized_text


def test_redact_ssn():
    raw = "Employee SSN 123-45-6789 failed onboarding verification."
    res = privacy_guard.sanitize(raw)
    assert "123-45-6789" not in res.sanitized_text
    assert "[REDACTED_SSN]" in res.sanitized_text


def test_redact_rsa_private_key():
    raw = (
        "Server startup failed:\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA0Y1e...FAKE_KEY_BLOB...wIDAQABAoGBAJy=\n"
        "-----END RSA PRIVATE KEY-----\n"
    )
    res = privacy_guard.sanitize(raw)
    assert "-----BEGIN RSA PRIVATE KEY-----" not in res.sanitized_text
    assert "[REDACTED_PRIVATE_KEY]" in res.sanitized_text
    assert "PRIVATE_KEY" in res.detected_types


def test_shannon_entropy_calculation():
    # Low entropy repeated / simple text
    low_entropy = PrivacyGuard.calculate_shannon_entropy("aaaaaaaaaaaaaaaaaaaa")
    assert low_entropy == 0.0

    english_text = PrivacyGuard.calculate_shannon_entropy("the quick brown fox jumps over the lazy dog")
    assert 3.0 <= english_text <= 4.8

    # High entropy pseudorandom secret token
    random_secret = "4f8b9e1a3c7d5e2f8a0b4c6d9e1f3a5b"
    high_entropy = PrivacyGuard.calculate_shannon_entropy(random_secret)
    assert high_entropy >= 3.8


def test_redact_high_entropy_secret():
    raw = "Unknown token failure with secret 9b7a6c5d4e3f2a1b0c9d8e7f6a5b4c3d in environment."
    res = privacy_guard.sanitize(raw)
    assert "9b7a6c5d4e3f2a1b0c9d8e7f6a5b4c3d" not in res.sanitized_text
    assert "[REDACTED_HIGH_ENTROPY_SECRET]" in res.sanitized_text
    assert "HIGH_ENTROPY_SECRET" in res.detected_types
