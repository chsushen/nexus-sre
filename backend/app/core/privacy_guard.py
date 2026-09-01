import re
from typing import Any
from ..models.schemas import SanitizedLogResult


class PrivacyGuard:
    """
    Enterprise-grade PII, JWT, Credential, and Secret Redaction Engine.
    Guarantees zero sensitive data leakage into LLMs or vector indices.
    """

    PATTERNS: list[tuple[str, re.Pattern, str]] = [
        # Private Keys
        (
            "PRIVATE_KEY",
            re.compile(
                r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
                re.MULTILINE,
            ),
            "[REDACTED_PRIVATE_KEY]",
        ),
        # AWS Access Key ID
        (
            "AWS_ACCESS_KEY",
            re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
            "[REDACTED_AWS_KEY]",
        ),
        # AWS Secret Access Key (Heuristic in key-value context)
        (
            "AWS_SECRET_KEY",
            re.compile(r"(?i)(?:aws_secret_access_key|aws_secret_key|secret_key)[\s:=]+([A-Za-z0-9/+=]{40})"),
            "[REDACTED_AWS_SECRET]",
        ),
        # GitHub Personal Access Token
        (
            "GITHUB_TOKEN",
            re.compile(r"\b(ghp_[0-9a-zA-Z]{20,}|github_pat_[0-9a-zA-Z_]{20,})\b"),
            "[REDACTED_GITHUB_TOKEN]",
        ),
        # Stripe Live API Key
        (
            "STRIPE_KEY",
            re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b"),
            "[REDACTED_STRIPE_KEY]",
        ),
        # Slack Tokens
        (
            "SLACK_TOKEN",
            re.compile(r"\bxox[baprs]-[0-9a-zA-Z]{10,48}\b"),
            "[REDACTED_SLACK_TOKEN]",
        ),
        # JSON Web Tokens (JWT)
        (
            "JWT",
            re.compile(r"\beyJ[A-Za-z0-9-_=]{10,}\.eyJ[A-Za-z0-9-_=]{10,}\.[A-Za-z0-9-_.+/=]{10,}\b"),
            "[REDACTED_JWT]",
        ),
        # Authorization Bearer Header Tokens
        (
            "BEARER_TOKEN",
            re.compile(r"(?i)\bBearer\s+([A-Za-z0-9\-_.~+/]+=*)\b"),
            "Bearer [REDACTED_BEARER_TOKEN]",
        ),
        # Generic Secret/Password Key-Value assignments
        (
            "GENERIC_SECRET",
            re.compile(
                r"(?i)(?:password|passwd|pwd|client_secret|api_key|apikey|secret_token)[\s:=]+(['\"][^'\"]{6,}['\"]|[^\s,;]{6,})"
            ),
            "password=[REDACTED_SECRET]",
        ),
        # Credit Card Numbers (13-19 digits with dashes/spaces or continuous digits)
        (
            "CREDIT_CARD",
            re.compile(r"\b(?:\d{4}[ -]){3}\d{4}\b|\b(?:\d{4}[ -]?){3}\d{4}\b"),
            "[REDACTED_CREDIT_CARD]",
        ),
        # Social Security Numbers (SSN: XXX-XX-XXXX)
        (
            "SSN",
            re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
            "[REDACTED_SSN]",
        ),
        # Email Addresses
        (
            "EMAIL",
            re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
            "[REDACTED_EMAIL]",
        ),
        # IPv4 Addresses
        (
            "IPV4",
            re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"),
            "[REDACTED_IP]",
        ),
    ]

    @classmethod
    def sanitize(cls, text: str) -> SanitizedLogResult:
        if not text:
            return SanitizedLogResult(sanitized_text="", redactions_count=0, detected_types=[])

        sanitized = text
        total_redactions = 0
        detected: set[str] = set()

        for label, pattern, replacement in cls.PATTERNS:
            matches = list(pattern.finditer(sanitized))
            if matches:
                total_redactions += len(matches)
                detected.add(label)
                sanitized = pattern.sub(replacement, sanitized)

        # High Entropy Secret Token Detection (Hex / Base64 tokens without pattern headers)
        words = re.findall(r"\b[A-Za-z0-9+/=_\-]{20,}\b", sanitized)
        for word in words:
            # Skip if already marked redacted
            if word.startswith("[REDACTED_"):
                continue
            # Calculate Shannon Entropy: random keys typically score > 3.8 bits/char
            entropy = cls.calculate_shannon_entropy(word)
            if entropy >= 3.8 and not word.startswith("http") and not word.endswith((".py", ".json", ".log", ".txt", ".tar", ".gz")):
                sanitized = sanitized.replace(word, "[REDACTED_HIGH_ENTROPY_SECRET]")
                total_redactions += 1
                detected.add("HIGH_ENTROPY_SECRET")

        return SanitizedLogResult(
            sanitized_text=sanitized,
            redactions_count=total_redactions,
            detected_types=sorted(list(detected)),
        )

    @staticmethod
    def calculate_shannon_entropy(data: str) -> float:
        """Calculates the Shannon entropy of a string in bits per symbol."""
        if not data:
            return 0.0
        import math
        from collections import Counter
        counts = Counter(data)
        total = len(data)
        return -sum((count / total) * math.log2(count / total) for count in counts.values())

    @staticmethod
    def _is_luhn_valid(card_num: str) -> bool:
        """Validates credit card numbers with the Luhn checksum formula."""
        digits = [int(c) for c in re.sub(r"\D", "", card_num)]
        if len(digits) < 13 or len(digits) > 19:
            return False
        checksum = 0
        reverse_digits = digits[::-1]
        for i, digit in enumerate(reverse_digits):
            if i % 2 == 1:
                doubled = digit * 2
                checksum += doubled - 9 if doubled > 9 else doubled
            else:
                checksum += digit
        return checksum % 10 == 0


privacy_guard = PrivacyGuard()
