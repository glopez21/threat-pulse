from app.services.action_registry import execute_action, get_action, get_actions
from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/actions", tags=["actions"])


@router.get("")
async def list_actions():
    return {"actions": get_actions()}


@router.get("/{action_name}")
async def get_action_detail(action_name: str):
    action = get_action(action_name)
    if not action:
        raise HTTPException(status_code=404, detail=f"Action '{action_name}' not found")
    return {"action": action_name, "details": action}


@router.post("/{action_name}/test")
async def test_action(action_name: str, parameters: dict = {}):
    result = await execute_action(action_name, parameters)
    return result
