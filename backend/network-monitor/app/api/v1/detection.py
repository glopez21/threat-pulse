from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.schemas.network import (
    SignatureCreate,
    SignatureResponse,
    IntrusionAlertResponse,
    PortScanResponse,
)
from app.models.network import DetectionSignature, IntrusionAlert, PortScanDetection
from app.services.network_service import IntrusionDetector

router = APIRouter()


@router.get("/signatures", response_model=List[SignatureResponse])
async def list_signatures(enabled_only: bool = False, db: Session = Depends(get_db)):
    query = db.query(DetectionSignature)
    if enabled_only:
        query = query.filter(DetectionSignature.is_enabled == True)
    return query.all()


@router.post(
    "/signatures", response_model=SignatureResponse, status_code=status.HTTP_201_CREATED
)
async def create_signature(sig_data: SignatureCreate, db: Session = Depends(get_db)):
    signature = DetectionSignature(**sig_data.model_dump())
    db.add(signature)
    db.commit()
    db.refresh(signature)
    return signature


@router.get("/signatures/{sig_id}", response_model=SignatureResponse)
async def get_signature(sig_id: int, db: Session = Depends(get_db)):
    sig = db.query(DetectionSignature).filter(DetectionSignature.id == sig_id).first()
    if not sig:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Signature not found"
        )
    return sig


@router.delete("/signatures/{sig_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_signature(sig_id: int, db: Session = Depends(get_db)):
    sig = db.query(DetectionSignature).filter(DetectionSignature.id == sig_id).first()
    if not sig:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Signature not found"
        )
    db.delete(sig)
    db.commit()


@router.get("/alerts", response_model=List[IntrusionAlertResponse])
async def list_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    source_ip: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
):
    query = db.query(IntrusionAlert)

    if severity:
        query = query.filter(IntrusionAlert.severity == severity)
    if status:
        query = query.filter(IntrusionAlert.status == status)
    if source_ip:
        query = query.filter(IntrusionAlert.source_ip == source_ip)

    return (
        query.order_by(IntrusionAlert.created_at.desc()).offset(skip).limit(limit).all()
    )


@router.get("/alerts/{alert_id}", response_model=IntrusionAlertResponse)
async def get_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(IntrusionAlert).filter(IntrusionAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found"
        )
    return alert


@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(IntrusionAlert).filter(IntrusionAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found"
        )
    alert.status = "acknowledged"
    alert.acknowledged_at = datetime.utcnow()
    db.commit()
    return {"status": "acknowledged"}


from datetime import datetime


@router.get("/port-scans", response_model=List[PortScanResponse])
async def list_port_scans(
    source_ip: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
):
    query = db.query(PortScanDetection)
    if source_ip:
        query = query.filter(PortScanDetection.source_ip == source_ip)
    return (
        query.order_by(PortScanDetection.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )
