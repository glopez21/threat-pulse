import re
import json
from datetime import datetime
from typing import Optional, Dict, Any, List
from sqlalchemy.orm import Session
import redis

from app.models.security import LogEntry, DetectionRule, Alert, ThreatIntelligence
from app.schemas.siem import LogEntryCreate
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
                "timestamp": datetime.utcnow(),
                "level": level_map.get(severity, "INFO"),
                "source": host,
                "message": content,
                "normalized_data": {"host": host, "process": process},
            }

        return {"message": message}


class ThreatDetector:
    @staticmethod
    def check_log(db: Session, log: LogEntry) -> List[Dict[str, Any]]:
        alerts = []

        rules = db.query(DetectionRule).filter(DetectionRule.is_enabled == True).all()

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
                        is_blacklisted = (
                            db.query(ThreatIntelligence)
                            .filter(
                                ThreatIntelligence.indicator_value == ip,
                                ThreatIntelligence.indicator_type == "ip",
                            )
                            .first()
                        )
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
    def check_threat_intelligence(db: Session, ip: str) -> Optional[ThreatIntelligence]:
        if not ip:
            return None
        return (
            db.query(ThreatIntelligence)
            .filter(
                ThreatIntelligence.indicator_value == ip,
                ThreatIntelligence.indicator_type == "ip",
            )
            .first()
        )


class AlertManager:
    @staticmethod
    def create_alert(db: Session, alert_data: Dict[str, Any]) -> Alert:
        alert = Alert(**alert_data)
        db.add(alert)
        db.commit()
        db.refresh(alert)
        return alert

    @staticmethod
    def acknowledge_alert(db: Session, alert_id: int, username: str) -> Optional[Alert]:
        alert = db.query(Alert).filter(Alert.id == alert_id).first()
        if alert:
            alert.status = "acknowledged"
            alert.acknowledged_by = username
            alert.acknowledged_at = datetime.utcnow()
            db.commit()
            db.refresh(alert)
        return alert

    @staticmethod
    def resolve_alert(db: Session, alert_id: int, action: str) -> Optional[Alert]:
        alert = db.query(Alert).filter(Alert.id == alert_id).first()
        if alert:
            alert.status = "resolved"
            alert.action_taken = action
            db.commit()
            db.refresh(alert)
        return alert


def _get_redis_client() -> redis.Redis:
    return redis.from_url(settings.REDIS_URL, decode_responses=True)


def _publish_to_correlation(log: LogEntry):
    try:
        r = _get_redis_client()
        event_data = {
            "timestamp": log.timestamp.isoformat()
            if log.timestamp
            else datetime.utcnow().isoformat(),
            "source": log.source_name,
            "level": log.level,
            "message": log.message,
            "source_ip": log.ip_address,
            "user": log.user,
            "category": log.category,
            "raw_data": log.raw_data,
        }
        r.publish(settings.CORRELATION_CHANNEL, json.dumps(event_data))
    except Exception as e:
        print(f"Warning: Failed to publish to correlation service: {e}")
