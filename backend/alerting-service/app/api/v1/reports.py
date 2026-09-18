"""SOC reporting API (docs/REPORTING.md).

Per-alert reports, the daily digest, the supervisor queue, and the
draft -> ready_for_review -> reviewed workflow.
"""

import logging
from datetime import UTC, date, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.report import ReportRecord
from app.schemas.report import ReportResponse, ReportReviewRequest
from app.services.reporting import generate_alert_report, generate_or_get_daily

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/reports", tags=["reports"])


def _parse_date(value: str | None) -> date:
    if not value:
        return datetime.now(UTC).date()
    try:
        return date.fromisoformat(value)
    except ValueError as e:
        raise HTTPException(
            status_code=422, detail=f"invalid date {value!r}, expected YYYY-MM-DD"
        ) from e


@router.get("/alert/{alert_id}", response_model=ReportResponse)
async def get_alert_report(alert_id: int, db: AsyncSession = Depends(get_db)):
    """Generate (or refresh) the markdown report for a single alert."""
    report = await generate_alert_report(db, alert_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return report


@router.get("/daily", response_model=ReportResponse)
async def get_daily_report(
    date: str | None = Query(None, description="UTC day as YYYY-MM-DD (defaults to today)"),
    regenerate: bool = Query(False, description="Re-render even if a draft already exists"),
    db: AsyncSession = Depends(get_db),
):
    """Return the daily digest for a UTC day, generating a draft if absent."""
    day = _parse_date(date)
    report = await generate_or_get_daily(db, day, regenerate=regenerate)
    if report is None:
        raise HTTPException(status_code=404, detail=f"No triaged alerts on {day.isoformat()}")
    return report


@router.get("", response_model=list[ReportResponse])
async def list_reports(
    report_type: str | None = Query(None, description="per_alert | daily"),
    status: str | None = Query(None, description="draft | ready_for_review | reviewed"),
    limit: int = Query(50, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
):
    """List stored reports; the supervisor queue uses status=ready_for_review."""
    query = select(ReportRecord).order_by(ReportRecord.id.desc()).limit(limit)
    if report_type:
        query = query.where(ReportRecord.report_type == report_type)
    if status:
        query = query.where(ReportRecord.status == status)
    result = await db.execute(query)
    return result.scalars().all()


@router.post("/daily/{report_id}/ready", response_model=ReportResponse)
async def mark_daily_ready(report_id: int, db: AsyncSession = Depends(get_db)):
    """Move a daily digest to ready_for_review (supervisor handoff)."""
    report = await db.get(ReportRecord, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    if report.report_type != "daily":
        raise HTTPException(status_code=422, detail="Only daily digests use the ready handoff")
    report.status = "ready_for_review"
    report.marked_ready_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(report)
    return report


@router.post("/{report_id}/review", response_model=ReportResponse)
async def review_report(
    report_id: int,
    body: ReportReviewRequest,
    db: AsyncSession = Depends(get_db),
):
    """Mark a report reviewed by the SOC chief / senior engineer."""
    report = await db.get(ReportRecord, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    report.status = "reviewed"
    report.reviewed_at = datetime.now(UTC)
    report.reviewer = body.reviewer
    report.review_notes = body.review_notes
    await db.commit()
    await db.refresh(report)
    return report


@router.get("/{report_id}/download")
async def download_report(report_id: int, db: AsyncSession = Depends(get_db)):
    """Download a stored report as raw markdown."""
    report = await db.get(ReportRecord, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return Response(
        content=report.markdown,
        media_type="text/markdown",
        headers={
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition": f'attachment; filename="report-{report.id}.md"',
        },
    )
