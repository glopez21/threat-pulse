import re
import json
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
import redis

from app.models.security import LogEntry, DetectionRule, Alert, ThreatIntelligence
from app.core.config import settings


class LogProcessor:
    @staticmethod
    def normalize_log(log_data: Dict[str, Any]) -> Dict[str, Any]:
        normalized = {}

        if "message" in log_data:
            normalized["message"] = log_data["message"]

            msg_lower = log_data["message"].lower()

            if any(k in msg_lower for k in ["error", "failed", "failure"]):
                normalized["level"] = "ERROR"
            elif any(k in msg_lower for k in ["warning", "warn"]):
                normalized["level"] = "WARNING"
            elif any(k in msg_lower for k in ["critical", "fatal", "emergency"]):
                normalized["level"] = "CRITICAL"
            elif "debug" in msg_lower:
                normalized["level"] = "DEBUG"
            else:
                normalized["level"] = "INFO"

        ip_pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
        if "message" in log_data:
            match = re.search(ip_pattern, log_data["message"])
            if match:
                normalized["ip_address"] = match.group()

        categories = {
            "authentication": ["login", "auth", "password", "session", "token"],
            "authorization": [
                "permission",
                "access",
                "denied",
                "forbidden",
                "unauthorized",
            ],
            "network": ["connection", "network", "firewall", "port", "ip"],
            "system": ["system", "service", "daemon", "process"],
            "application": ["application", "app", "error", "exception"],
        }

        if "message" in normalized:
            msg = normalized["message"].lower()
            for cat, keywords in categories.items():
                if any(k in msg for k in keywords):
                    normalized["category"] = cat
                    break

        return normalized

    @staticmethod
    def parse_syslog(message: str) -> Dict[str, Any]:
        syslog_pattern = r"<(\d+)>(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(\S+):\s+(.*)"
        match = re.match(syslog_pattern, message)

        if match:
            priority, timestamp, host, process, content = match.groups()
            severity = int(priority) & 0x07

            level_map = {
                0: "EMERGENCY",
                1: "ALERT",
                2: "CRITICAL",
                3: "ERROR",
                4: "WARNING",
                5: "NOTICE",
                6: "INFO",
                7: "DEBUG",
            }

            return {
                "timestamp": datetime.now(timezone.utc),
                "level": level_map.get(severity, "INFO"),
                "source": host,
                "message": content,
                "normalized_data": {"host": host, "process": process},
            }

        return {"message": message}


class ThreatDetector:
    @staticmethod
    async def check_log(db: AsyncSession, log: LogEntry) -> List[Dict[str, Any]]:
        alerts = []

        result = await db.execute(select(DetectionRule).where(DetectionRule.is_enabled == True))
        rules = result.scalars().all()

        for rule in rules:
            matched = False

            if rule.pattern:
                try:
                    if re.search(rule.pattern, log.message, re.IGNORECASE):
                        matched = True
                except:
                    pass

            if not matched and rule.conditions:
                conditions = rule.conditions

                if conditions.get("level") and log.level == conditions["level"]:
                    matched = True
                if conditions.get("category") and log.category == conditions["category"]:
                    matched = True
                if conditions.get("ip_blacklist"):
                    ip = log.ip_address
                    if ip:
                        result = await db.execute(
                            select(ThreatIntelligence).where(
                                ThreatIntelligence.indicator_value == ip,
                                ThreatIntelligence.indicator_type == "ip",
                            )
                        )
                        is_blacklisted = result.scalar_one_or_none()
                        if is_blacklisted:
                            matched = True

            if matched:
                alert = Alert(
                    title=f"{rule.name} - {log.source}",
                    description=f"Detected by rule: {rule.description or rule.name}",
                    severity=rule.severity,
                    status="open",
                    rule_id=rule.id,
                    log_entry_id=log.id,
                    source_ip=log.ip_address,
                )
                alerts.append(alert)

        _publish_to_correlation(log)
        return alerts

    @staticmethod
    async def check_threat_intelligence(db: AsyncSession, ip: str) -> Optional[ThreatIntelligence]:
        if not ip:
            return None
        result = await db.execute(
            select(ThreatIntelligence).where(
                ThreatIntelligence.indicator_value == ip,
                ThreatIntelligence.indicator_type == "ip",
            )
        )
        return result.scalar_one_or_none()


class AlertManager:
    @staticmethod
    async def create_alert(db: AsyncSession, alert_data: Dict[str, Any]) -> Alert:
        alert = Alert(**alert_data)
        db.add(alert)
        await db.commit()
        await db.refresh(alert)
        return alert

    @staticmethod
    async def acknowledge_alert(db: AsyncSession, alert_id: int, username: str) -> Optional[Alert]:
        result = await db.execute(select(Alert).where(Alert.id == alert_id))
        alert = result.scalar_one_or_none()
        if alert:
            alert.status = "acknowledged"
            alert.acknowledged_by = username
            alert.acknowledged_at = datetime.now(timezone.utc)
            await db.commit()
            await db.refresh(alert)
        return alert

    @staticmethod
    async def resolve_alert(db: AsyncSession, alert_id: int, action: str) -> Optional[Alert]:
        result = await db.execute(select(Alert).where(Alert.id == alert_id))
        alert = result.scalar_one_or_none()
        if alert:
            alert.status = "resolved"
            alert.action_taken = action
            await db.commit()
            await db.refresh(alert)
        return alert


def _get_redis_client() -> redis.Redis:
    return redis.from_url(
        settings.REDIS_URL,
        decode_responses=True,
        socket_keepalive=True,
        health_check_interval=30,
    )


_SEVERITY_MAP = {
    "critical": "critical", "crit": "critical",
    "error": "high", "err": "high",
    "warning": "medium", "warn": "medium",
    "info": "low", "informational": "low",
    "debug": "info", "trace": "info",
}


def _publish_to_correlation(log: LogEntry):
    try:
        r = _get_redis_client()
        severity = _SEVERITY_MAP.get((log.level or "").lower(), "info")
        event_data = {
            "timestamp": log.timestamp.isoformat()
            if log.timestamp
            else datetime.now(timezone.utc).isoformat(),
            "source": log.source_name,
            "level": log.level,
            "severity": severity,
            "message": log.message,
            "source_ip": log.ip_address,
            "user": log.user,
            "category": log.category,
            "raw_data": log.raw_data,
        }
        r.publish(settings.CORRELATION_CHANNEL, json.dumps(event_data))
    except Exception as e:
        print(f"Warning: Failed to publish to correlation service: {e}")
