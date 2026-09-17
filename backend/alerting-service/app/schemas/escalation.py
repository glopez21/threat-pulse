"""Pydantic schema for the Tier-1 -> Tier-2 escalation case package."""

from pydantic import BaseModel, Field


class EscalationPackage(BaseModel):
    """
    Structured case hand-off sent to Augur's dedicated escalation endpoint
    (POST /api/v1/integrations/threatpulse/escalation) when an alert is
    escalated. Carries the full Tier-1 context -- evidence, UEBA context,
    related alerts and the case timeline -- so Tier-2 can triage without
    re-querying ThreatPulse (ops strategy item 1.4).

    Mirrored on the Augur side by ThreatPulseEscalation
    (app/modules/integrations/threatpulse.py); keep both in sync.
    """

    package_type: str = "threatpulse_escalation"
    package_version: str = "1"
    escalation_id: str = Field(..., min_length=1, max_length=200)
    alert_id: int
    title: str = Field(..., min_length=1, max_length=500)
    message: str = ""
    severity: str = "medium"
    source: str = "unknown"
    source_ip: str | None = None
    user: str | None = None
    analyst: str | None = None
    notes: str | None = None
    occurrences: int = 1
    first_seen_at: str | None = None
    last_seen_at: str | None = None
    created_at: str | None = None
    mitre_techniques: list[str] = []
    kill_chain_stage: str | None = None
    lifecycle: dict = {}
    timeline: list[dict] = []
    metadata: dict = {}
    related_alerts: list[dict] = []
    ueba_context: list[dict] = []
