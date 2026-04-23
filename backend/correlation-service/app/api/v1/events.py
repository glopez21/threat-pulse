import json
from fastapi import APIRouter
from typing import List

from app.core.config import settings
from app.schemas.correlation import EventInput, EventBatchInput, CorrelationAlertResponse
from app.services.correlation_engine import engine

router = APIRouter()


@router.post("", response_model=List[CorrelationAlertResponse])
async def submit_event(event: EventInput):
    alerts = engine.process_event(event.model_dump())
    return alerts


@router.post("/batch", response_model=List[CorrelationAlertResponse])
async def submit_event_batch(batch: EventBatchInput):
    all_alerts = []
    events_data = [e.model_dump() for e in batch.events]
    alerts = engine.analyze(events_data)
    all_alerts.extend(alerts)
    if all_alerts:
        redis_client = engine._get_redis()
        for alert in all_alerts:
            redis_client.publish(settings.ALERT_CHANNEL, json.dumps(alert))
    return all_alerts
