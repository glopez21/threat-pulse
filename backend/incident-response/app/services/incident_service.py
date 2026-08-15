from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.incident import (
    Incident,
    Playbook,
    PlaybookExecution,
    TimelineEntry,
    Evidence,
)


class IncidentService:
    @staticmethod
    async def create_incident(
        db: AsyncSession, incident_data: Dict[str, Any], created_by: int
    ) -> Incident:
        incident = Incident(
            title=incident_data["title"],
            description=incident_data.get("description"),
            severity=incident_data["severity"],
            category=incident_data.get("category"),
            source=incident_data.get("source"),
            ttp_ids=incident_data.get("ttp_ids"),
            indicators=incident_data.get("indicators"),
            created_by=created_by,
            status="open",
        )
        db.add(incident)
        await db.commit()
        await db.refresh(incident)

        timeline = TimelineEntry(
            incident_id=incident.id,
            entry_type="status_change",
            title="Incident Created",
            description=f"Incident created with severity: {incident.severity}",
            created_by=created_by,
        )
        db.add(timeline)
        await db.commit()

        return incident

    @staticmethod
    async def update_status(
        db: AsyncSession, incident_id: int, status: str, user_id: int
    ) -> Optional[Incident]:
        result = await db.execute(select(Incident).where(Incident.id == incident_id))
        incident = result.scalar_one_or_none()
        if not incident:
            return None

        old_status = incident.status
        incident.status = status

        if status == "resolved":
            incident.resolved_at = datetime.now(timezone.utc)

        timeline = TimelineEntry(
            incident_id=incident.id,
            entry_type="status_change",
            title=f"Status changed: {old_status} \u2192 {status}",
            created_by=user_id,
        )
        db.add(timeline)
        await db.commit()
        await db.refresh(incident)
        return incident

    @staticmethod
    async def assign_incident(
        db: AsyncSession, incident_id: int, analyst_id: int, assigned_by: int
    ) -> Optional[Incident]:
        result = await db.execute(select(Incident).where(Incident.id == incident_id))
        incident = result.scalar_one_or_none()
        if not incident:
            return None

        incident.assigned_to = analyst_id
        incident.status = "in_progress"

        timeline = TimelineEntry(
            incident_id=incident.id,
            entry_type="assignment",
            title=f"Assigned to analyst #{analyst_id}",
            metadata={"assigned_to": analyst_id, "assigned_by": assigned_by},
            created_by=assigned_by,
        )
        db.add(timeline)
        await db.commit()
        await db.refresh(incident)
        return incident


class PlaybookService:
    @staticmethod
    def get_default_playbooks() -> List[Dict[str, Any]]:
        return [
            {
                "name": "Malware Containment",
                "description": "Isolate infected host and collect evidence",
                "playbook_type": "containment",
                "steps": [
                    {
                        "order": 1,
                        "action": "isolate_host",
                        "description": "Isolate compromised host",
                        "automated": True,
                    },
                    {
                        "order": 2,
                        "action": "collect_memory",
                        "description": "Collect memory dump",
                        "automated": False,
                    },
                    {
                        "order": 3,
                        "action": "block_ioc",
                        "description": "Block indicators of compromise",
                        "automated": True,
                    },
                    {
                        "order": 4,
                        "action": "notify",
                        "description": "Notify security team",
                        "automated": True,
                    },
                ],
            },
            {
                "name": "Phishing Response",
                "description": "Investigate and contain phishing attempt",
                "playbook_type": "investigation",
                "steps": [
                    {
                        "order": 1,
                        "action": "analyze_email",
                        "description": "Analyze email headers and content",
                        "automated": False,
                    },
                    {
                        "order": 2,
                        "action": "block_sender",
                        "description": "Block sender domain",
                        "automated": True,
                    },
                    {
                        "order": 3,
                        "action": "quarantine",
                        "description": "Quarantine affected emails",
                        "automated": True,
                    },
                    {
                        "order": 4,
                        "action": "scan_endpoints",
                        "description": "Scan affected endpoints",
                        "automated": True,
                    },
                ],
            },
            {
                "name": "Brute Force Attack",
                "description": "Respond to brute force authentication attempts",
                "playbook_type": "mitigation",
                "steps": [
                    {
                        "order": 1,
                        "action": "block_ip",
                        "description": "Block attacking IP addresses",
                        "automated": True,
                    },
                    {
                        "order": 2,
                        "action": "reset_passwords",
                        "description": "Force password reset for affected accounts",
                        "automated": False,
                    },
                    {
                        "order": 3,
                        "action": "enable_mfa",
                        "description": "Enable MFA for affected users",
                        "automated": False,
                    },
                    {
                        "order": 4,
                        "action": "monitor",
                        "description": "Enable enhanced monitoring",
                        "automated": True,
                    },
                ],
            },
        ]

    @staticmethod
    async def execute_playbook(
        db: AsyncSession, incident_id: int, playbook_id: int, executed_by: int
    ) -> Optional[PlaybookExecution]:
        result = await db.execute(select(Playbook).where(Playbook.id == playbook_id))
        playbook = result.scalar_one_or_none()
        if not playbook:
            return None

        execution = PlaybookExecution(
            incident_id=incident_id,
            playbook_id=playbook_id,
            executed_by=executed_by,
            status="running",
            started_at=datetime.now(timezone.utc),
        )
        db.add(execution)

        timeline = TimelineEntry(
            incident_id=incident_id,
            entry_type="playbook",
            title=f"Playbook started: {playbook.name}",
            metadata={"playbook_id": playbook_id, "execution_id": execution.id},
            created_by=executed_by,
        )
        db.add(timeline)
        await db.commit()
        await db.refresh(execution)

        results = {"steps_completed": [], "automated_actions": []}

        for step in playbook.steps:
            if step.get("automated"):
                results["automated_actions"].append(step["action"])

            results["steps_completed"].append(
                {"step": step["order"], "action": step["action"], "completed": True}
            )

        execution.status = "completed"
        execution.current_step = len(playbook.steps)
        execution.results = results
        execution.completed_at = datetime.now(timezone.utc)

        timeline = TimelineEntry(
            incident_id=incident_id,
            entry_type="playbook",
            title=f"Playbook completed: {playbook.name}",
            metadata={"execution_id": execution.id, "results": results},
            created_by=executed_by,
        )
        db.add(timeline)

        await db.commit()
        await db.refresh(execution)
        return execution


class EvidenceService:
    @staticmethod
    async def add_evidence(
        db: AsyncSession, incident_id: int, evidence_data: Dict[str, Any], collected_by: int
    ) -> Evidence:
        chain = [
            {
                "action": "collected",
                "by": collected_by,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        ]

        evidence = Evidence(
            incident_id=incident_id,
            evidence_type=evidence_data["evidence_type"],
            filename=evidence_data.get("filename"),
            file_path=evidence_data.get("file_path"),
            file_hash=evidence_data.get("file_hash"),
            description=evidence_data.get("description"),
            collected_by=collected_by,
            chain_of_custody=chain,
            tags=evidence_data.get("tags"),
        )
        db.add(evidence)

        timeline = TimelineEntry(
            incident_id=incident_id,
            entry_type="evidence",
            title=f"Evidence collected: {evidence_data['evidence_type']}",
            metadata={
                "evidence_id": evidence.id,
                "filename": evidence_data.get("filename"),
            },
            created_by=collected_by,
        )
        db.add(timeline)
        await db.commit()
        await db.refresh(evidence)
        return evidence

    @staticmethod
    async def update_custody(
        db: AsyncSession, evidence_id: int, action: str, user_id: int
    ) -> Optional[Evidence]:
        result = await db.execute(select(Evidence).where(Evidence.id == evidence_id))
        evidence = result.scalar_one_or_none()
        if not evidence:
            return None

        chain = evidence.chain_of_custody or []
        chain.append(
            {
                "action": action,
                "by": user_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )
        evidence.chain_of_custody = chain

        await db.commit()
        await db.refresh(evidence)
        return evidence
