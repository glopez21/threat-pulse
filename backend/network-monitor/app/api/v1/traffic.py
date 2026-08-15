from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import Optional, List
from datetime import datetime, timedelta, timezone

from app.core.database import get_db
from app.schemas.network import FlowIngest, FlowResponse, TrafficStats
from app.models.network import NetworkFlow
from app.services.network_service import TrafficAnalyzer

router = APIRouter()


@router.post(
    "/ingest", response_model=FlowResponse, status_code=status.HTTP_201_CREATED
)
async def ingest_flow(flow_data: FlowIngest, db: AsyncSession = Depends(get_db)):
    duration = None
    if flow_data.start_time and flow_data.end_time:
        duration = int((flow_data.end_time - flow_data.start_time).total_seconds())

    flow = NetworkFlow(
        source_ip=flow_data.source_ip,
        source_port=flow_data.source_port,
        destination_ip=flow_data.destination_ip,
        destination_port=flow_data.destination_port,
        protocol=flow_data.protocol,
        bytes_in=flow_data.bytes_in,
        bytes_out=flow_data.bytes_out,
        packets_in=flow_data.packets_in,
        packets_out=flow_data.packets_out,
        flags=flow_data.flags,
        start_time=flow_data.start_time,
        end_time=flow_data.end_time,
        duration=duration,
    )
    db.add(flow)
    await db.commit()
    await db.refresh(flow)
    return flow


@router.get("/flows", response_model=List[FlowResponse])
async def get_flows(
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    skip: int = 0,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
):
    stmt = select(NetworkFlow)

    if source_ip:
        stmt = stmt.where(NetworkFlow.source_ip == source_ip)
    if destination_ip:
        stmt = stmt.where(NetworkFlow.destination_ip == destination_ip)
    if protocol:
        stmt = stmt.where(NetworkFlow.protocol == protocol)
    if start_time:
        stmt = stmt.where(NetworkFlow.start_time >= start_time)
    if end_time:
        stmt = stmt.where(NetworkFlow.start_time <= end_time)

    result = await db.execute(
        stmt.order_by(NetworkFlow.start_time.desc()).offset(skip).limit(limit)
    )
    return result.scalars().all()


@router.get("/stats", response_model=TrafficStats)
async def get_traffic_stats(hours: int = 24, db: AsyncSession = Depends(get_db)):
    stats = await TrafficAnalyzer.calculate_stats(db, hours)

    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=hours)

    return TrafficStats(
        total_flows=stats["total_flows"],
        total_bytes=stats["total_bytes"],
        total_packets=stats["total_packets"],
        top_talkers=stats["top_talkers"],
        top_protocols=stats["protocol_distribution"],
        time_range={"start": start, "end": now},
    )


@router.get("/{flow_id}", response_model=FlowResponse)
async def get_flow(flow_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(NetworkFlow).where(NetworkFlow.id == flow_id)
    )
    flow = result.scalar_one_or_none()
    if not flow:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Flow not found"
        )
    return flow
