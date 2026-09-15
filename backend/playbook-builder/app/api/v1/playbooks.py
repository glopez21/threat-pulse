from app.database import get_db
from app.models.execution import PlaybookExecution
from app.models.playbook import Playbook
from app.models.step import PlaybookStep
from app.schemas.playbooks import (
    PlaybookCreate,
    PlaybookResponse,
    PlaybookStepCreate,
    PlaybookStepResponse,
    PlaybookUpdate,
)
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter(prefix="/playbooks", tags=["playbooks"])


@router.get("", response_model=list[PlaybookResponse])
async def list_playbooks(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Playbook).order_by(Playbook.created_at.desc()))
    return result.scalars().all()


@router.post("", response_model=PlaybookResponse, status_code=status.HTTP_201_CREATED)
async def create_playbook(data: PlaybookCreate, db: AsyncSession = Depends(get_db)):
    pb = Playbook(**data.model_dump())
    db.add(pb)
    await db.commit()
    await db.refresh(pb)
    return pb


@router.get("/{playbook_id}", response_model=PlaybookResponse)
async def get_playbook(playbook_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Playbook).where(Playbook.id == playbook_id))
    pb = result.scalar_one_or_none()
    if not pb:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found")
    return pb


@router.put("/{playbook_id}", response_model=PlaybookResponse)
async def update_playbook(
    playbook_id: int, data: PlaybookUpdate, db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(Playbook).where(Playbook.id == playbook_id))
    pb = result.scalar_one_or_none()
    if not pb:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found")
    update_data = data.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        setattr(pb, key, value)
    await db.commit()
    await db.refresh(pb)
    return pb


@router.delete("/{playbook_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_playbook(playbook_id: int, db: AsyncSession = Depends(get_db)):
    await db.execute(delete(PlaybookExecution).where(PlaybookExecution.playbook_id == playbook_id))
    await db.execute(delete(PlaybookStep).where(PlaybookStep.playbook_id == playbook_id))
    await db.execute(delete(Playbook).where(Playbook.id == playbook_id))
    await db.commit()


@router.get("/{playbook_id}/steps", response_model=list[PlaybookStepResponse])
async def list_steps(playbook_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(PlaybookStep)
        .where(PlaybookStep.playbook_id == playbook_id)
        .order_by(PlaybookStep.step_order)
    )
    return result.scalars().all()


@router.post(
    "/{playbook_id}/steps", response_model=PlaybookStepResponse, status_code=status.HTTP_201_CREATED
)
async def add_step(playbook_id: int, data: PlaybookStepCreate, db: AsyncSession = Depends(get_db)):
    step = PlaybookStep(playbook_id=playbook_id, **data.model_dump())
    db.add(step)
    await db.commit()
    await db.refresh(step)
    return step


@router.get("/templates/list")
async def list_templates():
    templates = {
        "malware_containment": {
            "name": "Malware Containment",
            "description": "Automated response to malware detection — enrich, block, isolate, notify",  # noqa: E501
            "trigger_type": "event",
            "steps": [
                {
                    "step_order": 1,
                    "name": "Enrich Indicators",
                    "action": "enrich_ioc",
                    "parameters": {"sources": ["virustotal", "abuseipdb"]},
                },
                {
                    "step_order": 2,
                    "name": "Block Malicious IPs",
                    "action": "block_ip",
                    "parameters": {"duration": "24h"},
                    "auto_approve": False,
                },
                {
                    "step_order": 3,
                    "name": "Isolate Host",
                    "action": "isolate_host",
                    "parameters": {},
                    "auto_approve": False,
                },
                {
                    "step_order": 4,
                    "name": "Create Ticket",
                    "action": "create_ticket",
                    "parameters": {"priority": "high"},
                },
                {
                    "step_order": 5,
                    "name": "Notify SOC",
                    "action": "notify_slack",
                    "parameters": {"message": "Malware playbook executed"},
                },
            ],
        },
        "phishing_response": {
            "name": "Phishing Response",
            "description": "Standard phishing incident response workflow",
            "trigger_type": "alert",
            "steps": [
                {
                    "step_order": 1,
                    "name": "Collect Email Artifacts",
                    "action": "collect_evidence",
                    "parameters": {"types": ["email_headers", "attachments"]},
                },
                {
                    "step_order": 2,
                    "name": "Enrich URLs",
                    "action": "enrich_ioc",
                    "parameters": {"sources": ["virustotal"]},
                },
                {
                    "step_order": 3,
                    "name": "Block Indicators",
                    "action": "block_ip",
                    "parameters": {"duration": "72h"},
                },
                {
                    "step_order": 4,
                    "name": "Create Incident Ticket",
                    "action": "create_ticket",
                    "parameters": {"priority": "medium"},
                },
            ],
        },
        "ioc_enrichment": {
            "name": "IOC Enrichment Pipeline",
            "description": "Automatically enrich new IOCs from multiple threat intel sources",
            "trigger_type": "event",
            "steps": [
                {
                    "step_order": 1,
                    "name": "Query VirusTotal",
                    "action": "enrich_ioc",
                    "parameters": {"sources": ["virustotal"]},
                },
                {
                    "step_order": 2,
                    "name": "Query AbuseIPDB",
                    "action": "enrich_ioc",
                    "parameters": {"sources": ["abuseipdb"]},
                },
                {
                    "step_order": 3,
                    "name": "Create Enrichment Ticket",
                    "action": "create_ticket",
                    "parameters": {"priority": "low"},
                },
            ],
        },
    }
    return {"templates": templates}
