from app.database import get_db
from app.models.checklist import IRChecklist
from app.schemas.checklists import IRChecklistCreate, IRChecklistResponse
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter(prefix="/checklists", tags=["checklists"])

IR_CHECKLIST_SEEDS = [
    {
        "name": "Malware Infection Response",
        "incident_type": "malware",
        "description": "Standard response steps for malware infection incidents",
        "severity": "high",
        "steps": [
            {
                "order": 1,
                "title": "Identify infected hosts",
                "description": "Use EDR to find all affected endpoints",
                "status": "pending",
            },
            {
                "order": 2,
                "title": "Isolate affected systems",
                "description": "Network isolate compromised hosts",
                "status": "pending",
            },
            {
                "order": 3,
                "title": "Collect forensic evidence",
                "description": "Memory dumps, disk images, logs",
                "status": "pending",
            },
            {
                "order": 4,
                "title": "Determine infection vector",
                "description": "Analyze logs and telemetry for entry point",
                "status": "pending",
            },
            {
                "order": 5,
                "title": "Remove malware",
                "description": "Clean infected systems with EDR tools",
                "status": "pending",
            },
            {
                "order": 6,
                "title": "Restore from backup",
                "description": "Restore clean system state",
                "status": "pending",
            },
            {
                "order": 7,
                "title": "Post-incident review",
                "description": "Document lessons learned",
                "status": "pending",
            },
        ],
    },
    {
        "name": "Phishing Incident Response",
        "incident_type": "phishing",
        "description": "Response steps for reported phishing emails",
        "severity": "medium",
        "steps": [
            {
                "order": 1,
                "title": "Collect email artifacts",
                "description": "Save email headers and attachments",
                "status": "pending",
            },
            {
                "order": 2,
                "title": "Analyze URLs and attachments",
                "description": "Submit to sandbox and threat intel",
                "status": "pending",
            },
            {
                "order": 3,
                "title": "Identify affected users",
                "description": "Check who received and clicked",
                "status": "pending",
            },
            {
                "order": 4,
                "title": "Block malicious indicators",
                "description": "Add to blocklist and filter rules",
                "status": "pending",
            },
            {
                "order": 5,
                "title": "Reset affected credentials",
                "description": "Force password reset for affected users",
                "status": "pending",
            },
        ],
    },
    {
        "name": "Ransomware Triage",
        "incident_type": "ransomware",
        "description": "Critical response steps for ransomware events",
        "severity": "critical",
        "steps": [
            {
                "order": 1,
                "title": "Isolate all affected systems",
                "description": "Disconnect from network immediately",
                "status": "pending",
            },
            {
                "order": 2,
                "title": "Preserve evidence",
                "description": "Capture memory and disk before cleanup",
                "status": "pending",
            },
            {
                "order": 3,
                "title": "Identify ransomware variant",
                "description": "Check file extensions, ransom note, TTPs",
                "status": "pending",
            },
            {
                "order": 4,
                "title": "Check for decryptors",
                "description": "Consult NoMoreRansom and threat intel",
                "status": "pending",
            },
            {
                "order": 5,
                "title": "Contain spread",
                "description": "Block C2 IOCs on network devices",
                "status": "pending",
            },
            {
                "order": 6,
                "title": "Restore from offline backups",
                "description": "Verify backup integrity before restore",
                "status": "pending",
            },
        ],
    },
]


@router.get("", response_model=list[IRChecklistResponse])
async def list_checklists(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(IRChecklist).order_by(IRChecklist.created_at.desc()))
    checklists = result.scalars().all()
    if not checklists:
        for seed in IR_CHECKLIST_SEEDS:
            db.add(IRChecklist(**seed))
        await db.commit()
        result = await db.execute(select(IRChecklist).order_by(IRChecklist.created_at.desc()))
        checklists = result.scalars().all()
    return checklists


@router.post("", response_model=IRChecklistResponse, status_code=status.HTTP_201_CREATED)
async def create_checklist(data: IRChecklistCreate, db: AsyncSession = Depends(get_db)):
    cl = IRChecklist(**data.model_dump())
    db.add(cl)
    await db.commit()
    await db.refresh(cl)
    return cl


@router.get("/{checklist_id}", response_model=IRChecklistResponse)
async def get_checklist(checklist_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(IRChecklist).where(IRChecklist.id == checklist_id))
    cl = result.scalar_one_or_none()
    if not cl:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Checklist not found")
    return cl
