"""Redaction helpers for PEM private-key material."""

import re

PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 -]*PRIVATE KEY)-----.*?-----END \1-----",
    re.DOTALL,
)


def redact_pem_secrets(text: str) -> str:
    """Scrub PEM private key blocks from log or error text."""
    return PRIVATE_KEY_BLOCK_RE.sub("[REDACTED PRIVATE KEY]", text)
