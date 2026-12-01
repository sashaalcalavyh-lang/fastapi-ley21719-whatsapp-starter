"""Reference FastAPI application for Ley 21.719 privacy primitives and WhatsApp Cloud API webhooks."""

from fastapi import FastAPI, HTTPException

from app.privacy import mask_email, pseudonymize_identifier, verify_unsubscribe_token
from app.whatsapp_webhook import router as whatsapp_router

app = FastAPI(
    title="FastAPI Ley 21.719 & WhatsApp Cloud API Starter",
    version="0.1.0",
)
app.include_router(whatsapp_router)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/privacy/opt-out")
def opt_out_with_token(token: str) -> dict:
    """Example stateless opt-out endpoint returning only masked/pseudonymized identifiers."""
    email = verify_unsubscribe_token(token)
    if not email:
        raise HTTPException(status_code=400, detail="Invalid or expired opt-out token.")
    return {
        "status": "opted_out",
        "masked_email": mask_email(email),
        "audit_subject_hmac": pseudonymize_identifier(email),
    }
