# FastAPI Ley 21.719 & WhatsApp Cloud API Starter

Open-source FastAPI reference implementation providing privacy-by-design cryptographic primitives aligned with Chile's Data Protection Law (**Ley 21.719**) and hardened webhook verification for Meta's official **WhatsApp Cloud API**.

## Included Modules
- **`app/privacy.py`**: Fail-closed HMAC pepper validation (`SECRET_KEY` >= 16 chars), deterministic HMAC-SHA256 pseudonymization for ARSOP+ audit trails, stateless signed opt-out tokens, and tenant-scoped OTP HMAC hashing.
- **`app/whatsapp_webhook.py`**: Official Meta `hub.challenge` handshake (`GET /webhooks/whatsapp`) and constant-time `X-Hub-Signature-256` verification (`POST /webhooks/whatsapp`).

## Quick Start

    cp .env.example .env
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    pytest -v
    uvicorn app.main:app --reload

## Roadmap
- Async PostgreSQL / SQLAlchemy models for explicit opt-in consent timestamps and audit purging
- Ephemeral audio/media deletion workers for voice-to-text pipelines
- PyPI packaging (`fastapi-ley21719`)

## License
MIT
