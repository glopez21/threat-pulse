"""Pydantic schemas for the SOC reporting API."""

from datetime import date, datetime

from pydantic import BaseModel, ConfigDict, Field


class ReportResponse(BaseModel):
    """A stored report artifact with review-workflow fields."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    report_type: str
    entity_id: int | None = None
    report_date: date | None = None
    status: str
    markdown: str
    generated_at: datetime | None = None
    marked_ready_at: datetime | None = None
    reviewed_at: datetime | None = None
    reviewer: str | None = None
    review_notes: str | None = None


class ReportReviewRequest(BaseModel):
    """Mark a report reviewed by the SOC chief / senior engineer."""

    reviewer: str = Field(..., min_length=1, max_length=100)
    review_notes: str | None = None
