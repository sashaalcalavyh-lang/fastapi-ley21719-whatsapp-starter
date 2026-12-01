import hashlib
import hmac
import json

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.main import app
from app.privacy import (
    build_unsubscribe_token,
    get_privacy_pepper,
    mask_email,
    pseudonymize_identifier,
    scope_otp_hmac,
    verify_unsubscribe_token,
)

client = TestClient(app)


def test_privacy_pepper_fails_closed_when_weak(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "short")
    with pytest.raises(HTTPException) as exc:
        get_privacy_pepper()
    assert exc.value.status_code == 503


def test_pseudonymize_mask_and_tenant_scoped_otp(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "super-secret-pepper-at-least-16-chars")
    assert pseudonymize_identifier("User@Example.COM ") == pseudonymize_identifier("user@example.com")
    assert mask_email("sasha@example.com") == "sa***@example.com"
    otp_a = scope_otp_hmac("login", "tenant-a", "+56911112222", "123456")
    otp_b = scope_otp_hmac("login", "tenant-b", "+56911112222", "123456")
    assert otp_a != otp_b


def test_unsubscribe_token_roundtrip_and_tampering(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "super-secret-pepper-at-least-16-chars")
    token = build_unsubscribe_token("User@Example.com")
    assert verify_unsubscribe_token(token) == "user@example.com"
    assert verify_unsubscribe_token(token + "tampered") is None

    res = client.get("/privacy/opt-out", params={"token": token})
    assert res.status_code == 200
    assert res.json()["masked_email"] == "us***@example.com"


def test_whatsapp_webhook_challenge(monkeypatch):
    monkeypatch.setenv("WHATSAPP_VERIFY_TOKEN", "my_verify_token_123")
    ok = client.get(
        "/webhooks/whatsapp",
        params={
            "hub.mode": "subscribe",
            "hub.verify_token": "my_verify_token_123",
            "hub.challenge": "987654",
        },
    )
    assert ok.status_code == 200
    assert ok.text == "987654"

    bad = client.get(
        "/webhooks/whatsapp",
        params={
            "hub.mode": "subscribe",
            "hub.verify_token": "wrong_token",
            "hub.challenge": "987654",
        },
    )
    assert bad.status_code == 403


def test_whatsapp_webhook_hmac_signature(monkeypatch):
    secret = "meta_app_secret_for_testing"
    monkeypatch.setenv("WHATSAPP_APP_SECRET", secret)
    monkeypatch.setenv("WHATSAPP_REQUIRE_SIGNATURE", "true")

    body = json.dumps({"object": "whatsapp_business_account", "entry": [{"id": "1"}]}).encode("utf-8")
    valid_sig = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()

    res_ok = client.post(
        "/webhooks/whatsapp",
        content=body,
        headers={"Content-Type": "application/json", "X-Hub-Signature-256": valid_sig},
    )
    assert res_ok.status_code == 200
    assert res_ok.json() == {"status": "accepted", "object": "whatsapp_business_account", "entries": 1}

    res_bad = client.post(
        "/webhooks/whatsapp",
        content=body,
        headers={"Content-Type": "application/json", "X-Hub-Signature-256": "sha256=deadbeef"},
    )
    assert res_bad.status_code == 401
