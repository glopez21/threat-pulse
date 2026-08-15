"""Enforcement API endpoints."""

from fastapi import APIRouter

from app.services.correlation_engine import engine
from app.services.enforcer import ENFORCEMENT_RULES

router = APIRouter(prefix="/enforce", tags=["enforcement"])


@router.get("/rules")
def list_enforcement_rules():
    return {"rules": ENFORCEMENT_RULES}


@router.get("/log")
def get_action_log(limit: int = 50):
    return {"actions": engine._enforcer.get_action_log(limit=limit)}


@router.get("/stats")
def get_enforcement_stats():
    return engine._enforcer.get_stats()
