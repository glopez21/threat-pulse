from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from typing import Any, Dict, List, Optional


router = APIRouter()


def get_engine(request: Request):
    engine = getattr(request.app.state, "automation_engine", None)
    if not engine:
        raise HTTPException(status_code=503, detail="Automation engine unavailable")
    return engine


def get_workflows(request: Request):
    manager = getattr(request.app.state, "workflow_manager", None)
    if not manager:
        raise HTTPException(status_code=503, detail="Workflow manager unavailable")
    return manager


class ActionRequest(BaseModel):
    action: str = Field(..., description="block_ip, disable_user, quarantine_host, notify, soar_webhook")
    data: Dict[str, Any] = Field(default_factory=dict)


class WorkflowRunRequest(BaseModel):
    name: str
    context: Optional[Dict[str, Any]] = None


class WorkflowDefinition(BaseModel):
    name: str
    description: Optional[str] = None
    defaults: Optional[Dict[str, Any]] = None
    schedule: Optional[Dict[str, Any]] = None
    steps: List[Dict[str, Any]]


@router.post("/actions")
async def execute_action(payload: ActionRequest, engine=Depends(get_engine)):
    try:
        result = engine.execute_action(payload.action, payload.data)
        return {"status": "ok", "result": result}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/actions")
async def recent_actions(limit: int = 50, engine=Depends(get_engine)):
    return engine.recent_actions(limit)


@router.get("/workflows")
async def list_workflows(manager=Depends(get_workflows)):
    return manager.list_workflows()


@router.post("/workflows/run")
async def run_workflow(payload: WorkflowRunRequest, manager=Depends(get_workflows)):
    try:
        result = await manager.run_workflow(payload.name, payload.context)
        return result
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/workflows/reload")
async def reload_workflows(manager=Depends(get_workflows)):
    manager.reload()
    await manager.start_scheduler()
    return {"status": "reloaded", "workflows": manager.list_workflows()}


@router.post("/workflows")
async def create_workflow(payload: WorkflowDefinition, manager=Depends(get_workflows)):
    try:
        workflow = manager.upsert_workflow(payload.model_dump())
        await manager.start_scheduler()
        return {"status": "saved", "workflow": workflow}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.delete("/workflows/{name}")
async def delete_workflow(name: str, manager=Depends(get_workflows)):
    try:
        manager.delete_workflow(name)
        await manager.start_scheduler()
        return {"status": "deleted", "name": name}
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
