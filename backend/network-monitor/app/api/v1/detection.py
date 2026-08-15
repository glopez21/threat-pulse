from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List, Optional
from datetime import datetime, timezone

from app.core.database import get_db
from app.schemas.network import (
    SignatureCreate,
    SignatureResponse,
    IntrusionAlertResponse,
    PortScanResponse,
)
from app.models.network import DetectionSignature, IntrusionAlert, PortScanDetection


router = APIRouter()


@router.get("/signatures", response_model=List[SignatureResponse])
async def list_signatures(enabled_only: bool = False, db: AsyncSession = Depends(get_db)):
    stmt = select(DetectionSignature)
    if enabled_only:
        stmt = stmt.where(DetectionSignature.is_enabled == True)
    result = await db.execute(stmt)
    return result.scalars().all()


@router.post(
    "/signatures", response_model=SignatureResponse, status_code=status.HTTP_201_CREATED
)
async def create_signature(sig_data: SignatureCreate, db: AsyncSession = Depends(get_db)):
    signature = DetectionSignature(**sig_data.model_dump())
    db.add(signature)
    await db.commit()
    await db.refresh(signature)
    return signature


@router.get("/signatures/{sig_id}", response_model=SignatureResponse)
async def get_signature(sig_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(DetectionSignature).where(DetectionSignature.id == sig_id)
    )
    sig = result.scalar_one_or_none()
    if not sig:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Signature not found"
        )
    return sig


@router.delete("/signatures/{sig_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_signature(sig_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(DetectionSignature).where(DetectionSignature.id == sig_id)
    )
    sig = result.scalar_one_or_none()
    if not sig:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Signature not found"
        )
    await db.delete(sig)
    await db.commit()


@router.get("/alerts", response_model=List[IntrusionAlertResponse])
async def list_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    source_ip: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
):
    stmt = select(IntrusionAlert)

    if severity:
        stmt = stmt.where(IntrusionAlert.severity == severity)
    if status:
        stmt = stmt.where(IntrusionAlert.status == status)
    if source_ip:
        stmt = stmt.where(IntrusionAlert.source_ip == source_ip)

    result = await db.execute(
        stmt.order_by(IntrusionAlert.created_at.desc()).offset(skip).limit(limit)
    )
    return result.scalars().all()


@router.get("/alerts/{alert_id}", response_model=IntrusionAlertResponse)
async def get_alert(alert_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(IntrusionAlert).where(IntrusionAlert.id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found"
        )
    return alert


@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(alert_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(IntrusionAlert).where(IntrusionAlert.id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found"
        )
    alert.status = "acknowledged"
    alert.acknowledged_at = datetime.now(timezone.utc)
    await db.commit()
    return {"status": "acknowledged"}


@router.get("/port-scans", response_model=List[PortScanResponse])
async def list_port_scans(
    source_ip: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
):
    stmt = select(PortScanDetection)
    if source_ip:
        stmt = stmt.where(PortScanDetection.source_ip == source_ip)
    result = await db.execute(
        stmt.order_by(PortScanDetection.created_at.desc())
        .offset(skip)
        .limit(limit)
    )
    return result.scalars().all()
