"""Official Meta WhatsApp Cloud API webhook verification and X-Hub-Signature-256 enforcement."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse

router = APIRouter(prefix="/webhooks/whatsapp", tags=["whatsapp-cloud-api"])


def verify_meta_webhook_signature(request: Request, raw_body: bytes) -> None:
    """Validate Meta X-Hub-Signature-256 (sha256=<hmac>) using constant-time comparison."""
    app_secret = os.getenv("WHATSAPP_APP_SECRET", "").strip()
    require_sig = os.getenv("WHATSAPP_REQUIRE_SIGNATURE", "true").strip().lower() in (
        "1",
        "true",
        "yes",
    )

    if not app_secret:
        if require_sig:
            raise HTTPException(
                status_code=503, detail="WHATSAPP_APP_SECRET is not configured on the server."
            )
        return

    sig_header = (request.headers.get("x-hub-signature-256") or "").strip()
    if not sig_header.startswith("sha256="):
        raise HTTPException(status_code=401, detail="Missing X-Hub-Signature-256 header.")

    received_hex = sig_header[7:].strip()
    expected_hex = hmac.new(app_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(received_hex.lower(), expected_hex.lower()):
        raise HTTPException(status_code=401, detail="Invalid X-Hub-Signature-256 signature.")


@router.get("")
def verify_meta_whatsapp_webhook(
    hub_mode: Optional[str] = Query(default=None, alias="hub.mode"),
    hub_verify_token: Optional[str] = Query(default=None, alias="hub.verify_token"),
    hub_challenge: Optional[str] = Query(default=None, alias="hub.challenge"),
) -> PlainTextResponse:
    """Handle Meta Developer Portal webhook challenge handshake."""
    expected_token = os.getenv("WHATSAPP_VERIFY_TOKEN", "").strip()
    if not expected_token:
        raise HTTPException(status_code=503, detail="WHATSAPP_VERIFY_TOKEN is not configured.")

    if (
        hub_mode == "subscribe"
        and hub_verify_token is not None
        and hmac.compare_digest(hub_verify_token, expected_token)
    ):
        return PlainTextResponse(content=str(hub_challenge or ""), status_code=200)

    raise HTTPException(status_code=403, detail="Invalid Meta verification token.")


@router.post("")
async def receive_meta_whatsapp_webhook(request: Request) -> Dict[str, Any]:
    """Verify cryptographic signature and accept incoming WhatsApp Cloud API events."""
    raw_body = await request.body()
    verify_meta_webhook_signature(request, raw_body)
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload.") from exc

    return {
        "status": "accepted",
        "object": payload.get("object"),
        "entries": len(payload.get("entry", [])) if isinstance(payload.get("entry"), list) else 0,
    }
