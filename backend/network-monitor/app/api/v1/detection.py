from datetime import UTC, datetime

from app.core.database import get_db
from app.models.network import DetectionSignature, IntrusionAlert, PortScanDetection
from app.schemas.network import (
    IntrusionAlertResponse,
    PortScanResponse,
    SignatureCreate,
    SignatureResponse,
)
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter()


@router.get("/signatures", response_model=list[SignatureResponse])
async def list_signatures(enabled_only: bool = False, db: AsyncSession = Depends(get_db)):
    stmt = select(DetectionSignature)
    if enabled_only:
        stmt = stmt.where(DetectionSignature.is_enabled)
    result = await db.execute(stmt)
    return result.scalars().all()


@router.post("/signatures", response_model=SignatureResponse, status_code=status.HTTP_201_CREATED)
async def create_signature(sig_data: SignatureCreate, db: AsyncSession = Depends(get_db)):
    signature = DetectionSignature(**sig_data.model_dump())
    db.add(signature)
    await db.commit()
    await db.refresh(signature)
    return signature


@router.get("/signatures/{sig_id}", response_model=SignatureResponse)
async def get_signature(sig_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(DetectionSignature).where(DetectionSignature.id == sig_id))
    sig = result.scalar_one_or_none()
    if not sig:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Signature not found")
    return sig


@router.delete("/signatures/{sig_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_signature(sig_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(DetectionSignature).where(DetectionSignature.id == sig_id))
    sig = result.scalar_one_or_none()
    if not sig:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Signature not found")
    await db.delete(sig)
    await db.commit()


@router.get("/alerts", response_model=list[IntrusionAlertResponse])
async def list_alerts(
    severity: str | None = None,
    status: str | None = None,
    source_ip: str | None = None,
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
    result = await db.execute(select(IntrusionAlert).where(IntrusionAlert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return alert


@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(alert_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(IntrusionAlert).where(IntrusionAlert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    alert.status = "acknowledged"
    alert.acknowledged_at = datetime.now(UTC)
    await db.commit()
    return {"status": "acknowledged"}


@router.get("/port-scans", response_model=list[PortScanResponse])
async def list_port_scans(
    source_ip: str | None = None,
    skip: int = 0,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
):
    stmt = select(PortScanDetection)
    if source_ip:
        stmt = stmt.where(PortScanDetection.source_ip == source_ip)
    result = await db.execute(
        stmt.order_by(PortScanDetection.created_at.desc()).offset(skip).limit(limit)
    )
    return result.scalars().all()
