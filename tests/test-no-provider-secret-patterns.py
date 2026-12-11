#!/usr/bin/env python3
"""Guard against committing real or scanner-triggering provider secret patterns into the repository."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCAN_DIRS = ("scripts", "tests", "config", "docs", "k8s", "ansible", "ci")
TEXT_SUFFIXES = frozenset({".py", ".sh", ".yaml", ".yml", ".json", ".md", ".tpl", ".txt", ".js", ".html", ".tf"})

# Provider token patterns that trigger GitHub/GitLab secret scanners.
PROVIDER_SECRET_PATTERNS = (
    ("stripe_webhook_secret", re.compile(r"\bwhsec_[A-Za-z0-9]{20,}\b")),
    ("stripe_api_key", re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9_]{10,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{15,}\b")),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----\s+[A-Za-z0-9+/=]{24,}")),
)


class NoProviderSecretPatternsTest(unittest.TestCase):
    def test_repository_contains_no_provider_secret_patterns(self):
        findings: list[str] = []
        for rel_dir in SCAN_DIRS:
            base = ROOT / rel_dir
            if not base.is_dir():
                continue
            for path in sorted(base.rglob("*")):
                if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES:
                    continue
                if path.name == "test-no-provider-secret-patterns.py":
                    continue
                try:
                    text = path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    continue
                for label, pattern in PROVIDER_SECRET_PATTERNS:
                    match = pattern.search(text)
                    if match:
                        rel = path.relative_to(ROOT)
                        findings.append(f"{rel}: matched {label}")
        self.assertEqual(findings, [], msg="Secret-scanner pattern(s) found:\n" + "\n".join(findings))


if __name__ == "__main__":
    unittest.main()
