"""Privacy-by-design cryptographic primitives aligned with Chile Ley 21.719."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Optional

from fastapi import HTTPException


def get_privacy_pepper() -> str:
    """Return the HMAC pepper from SECRET_KEY or fail closed (HTTP 503)."""
    pepper = os.getenv("SECRET_KEY", "").strip()
    if len(pepper) < 16:
        raise HTTPException(
            status_code=503,
            detail="Security configuration incomplete: SECRET_KEY must be at least 16 characters.",
        )
    return pepper


def pseudonymize_identifier(value: str) -> str:
    """Create a deterministic HMAC-SHA256 pseudonym for ARSOP+ audit trails without storing raw PII."""
    clean = str(value or "").strip().lower()
    pepper = get_privacy_pepper()
    return hmac.new(pepper.encode("utf-8"), clean.encode("utf-8"), hashlib.sha256).hexdigest()


def mask_email(email_addr: str) -> str:
    """Mask an email address for safe logging and UI display."""
    clean = str(email_addr or "").strip().lower()
    if "@" not in clean:
        return "***"
    local, domain = clean.split("@", 1)
    prefix = local[:2] if len(local) >= 2 else local[:1]
    return f"{prefix}***@{domain}"


def scope_otp_hmac(purpose: str, tenant_id: str, identifier: str, code: str) -> str:
    """Bind an OTP hash to its purpose, tenant, and user identifier to prevent cross-tenant replay."""
    msg = (
        f"{purpose.strip().lower()}|{tenant_id.strip().lower()}|"
        f"{identifier.strip().lower()}|{code.strip()}"
    )
    pepper = get_privacy_pepper()
    return hmac.new(pepper.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def build_unsubscribe_token(email_addr: str) -> str:
    """Generate a stateless HMAC-signed opt-out token."""
    clean = str(email_addr or "").strip().lower()
    payload = _b64url_encode(
        json.dumps({"e": clean, "ts": int(time.time())}, separators=(",", ":")).encode("utf-8")
    )
    pepper = get_privacy_pepper()
    sig = hmac.new(pepper.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"{payload}.{sig}"


def verify_unsubscribe_token(token: str, max_age_seconds: int = 60 * 60 * 24 * 30) -> Optional[str]:
    """Validate signature and expiration of an opt-out token. Returns normalized email or None."""
    if not token or "." not in token:
        return None
    payload, received_sig = token.rsplit(".", 1)
    pepper = get_privacy_pepper()
    expected_sig = hmac.new(
        pepper.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()[:32]
    if not hmac.compare_digest(received_sig, expected_sig):
        return None
    try:
        data = json.loads(_b64url_decode(payload).decode("utf-8"))
        email = str(data.get("e", "")).strip().lower()
        issued_at = int(data.get("ts", 0))
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
    if not email or (int(time.time()) - issued_at) > max_age_seconds:
        return None
    return email
