import hashlib
import hmac
import json
from datetime import datetime

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.schemas.siem import LogEntryCreate
from app.api.v1.logs import _process_log_entry


router = APIRouter()


def _verify_signature(body: bytes, signature: str) -> bool:
    secret = settings.WEBHOOK_SECRET
    if not secret:
        # No secret configured – accept all
        return True
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not signature:
        return False
    return hmac.compare_digest(expected, signature)


@router.post("", status_code=status.HTTP_202_ACCEPTED)
async def receive_webhook(
    request: Request,
    x_webhook_source: str = Header("external"),
    x_webhook_event: str = Header("log"),
    x_webhook_signature: str | None = Header(default=None, alias="X-Webhook-Signature"),
    db: AsyncSession = Depends(get_db),
):
    body = await request.body()

    if not _verify_signature(body, x_webhook_signature or ""):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid signature")

    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    log_data = LogEntryCreate(
        timestamp=_parse_timestamp(payload.get("timestamp")),
        level=payload.get("level", "info"),
        source=payload.get("source", x_webhook_source),
        message=payload.get("message", payload.get("summary", "Webhook event")),
        raw_data=payload,
        ip_address=payload.get("source_ip"),
        user=payload.get("user"),
        category=payload.get("category", x_webhook_event),
    )

    log = await _process_log_entry(log_data, db)

    return {
        "status": "accepted",
        "log_id": log.id,
        "source": x_webhook_source,
        "event": x_webhook_event,
    }


def _parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
