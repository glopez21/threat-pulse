from typing import Any


class Rule:
    name: str = ""
    description: str = ""
    severity_levels: dict[str, float] = {"low": 0.3, "medium": 0.6, "high": 0.8, "critical": 0.9}

    def evaluate(
        self, features: dict[str, Any], historical: dict[str, Any] | None = None
    ) -> dict | None:
        raise NotImplementedError


class ImpossibleTravelRule(Rule):
    name = "impossible_travel"
    description = "User authenticated from two geolocations within impossible transit time"

    def evaluate(
        self, features: dict[str, Any], historical: dict[str, Any] | None = None
    ) -> dict | None:
        geo_distance = features.get("geo_distance_from_prev", 0)
        time_delta_minutes = features.get("time_delta_minutes", 60)
        if geo_distance <= 0 or time_delta_minutes <= 0:
            return None
        speed_kmh = (geo_distance / time_delta_minutes) * 60
        max_reasonable_speed = 1000
        if speed_kmh > max_reasonable_speed:
            severity = "critical" if speed_kmh > 5000 else "high"
            return {
                "rule": self.name,
                "severity": severity,
                "score": min(speed_kmh / max_reasonable_speed, 1.0),
                "evidence": {
                    "geo_distance_km": geo_distance,
                    "time_delta_minutes": time_delta_minutes,
                    "speed_kmh": round(speed_kmh, 1),
                    "max_reasonable_speed": max_reasonable_speed,
                    "locations": features.get("locations", []),
                },
                "recommended_action": "Verify with user, force password reset, review data access logs",  # noqa: E501
            }
        return None


class DataHoardingRule(Rule):
    name = "data_hoarding"
    description = "User accessing abnormally large volumes of sensitive data"

    def evaluate(
        self, features: dict[str, Any], historical: dict[str, Any] | None = None
    ) -> dict | None:
        files_accessed = features.get("files_accessed", 0)
        sensitive_access = features.get("sensitive_access_count", 0)
        bytes_read = features.get("bytes_read", 0)
        mean_files = (historical or {}).get("mean_files_accessed", 100)
        std_files = (historical or {}).get("std_files_accessed", 50)
        if std_files == 0:
            std_files = 1
        z_score = (files_accessed - mean_files) / std_files
        if z_score > 5 and files_accessed > 1000:
            return {
                "rule": self.name,
                "severity": "high" if sensitive_access > 10 else "medium",
                "score": min(z_score / 10, 1.0),
                "evidence": {
                    "files_accessed": files_accessed,
                    "sensitive_access_count": sensitive_access,
                    "bytes_read": bytes_read,
                    "z_score": round(z_score, 2),
                    "baseline_mean": mean_files,
                },
                "recommended_action": "Review data access logs, verify business need, check for data exfiltration",  # noqa: E501
            }
        return None


class SuspiciousProcessTreeRule(Rule):
    name = "suspicious_process_tree"
    description = (
        "Unusual parent-child process relationship indicating potential privilege escalation"
    )

    SUSPICIOUS_PARENTS = {
        "powershell.exe": ["explorer.exe", "cmd.exe"],
        "cmd.exe": ["explorer.exe"],
        "wscript.exe": ["explorer.exe"],
        "psexec.exe": ["services.exe"],
    }
    SUSPICIOUS_COMMANDS = [
        "-enc",
        "-encodedcommand",
        "-bypass",
        "-noprofile",
        "invoke-command",
        "invoke-expression",
        "iex",
        "downloadstring",
        "downloadfile",
        "mimikatz",
        "sekurlsa",
        "lsadump",
        "net user",
        "net localgroup",
    ]

    def evaluate(
        self, features: dict[str, Any], historical: dict[str, Any] | None = None
    ) -> dict | None:
        parent_name = features.get("parent_process", "").lower()
        child_name = features.get("process_name", "").lower()
        command_line = features.get("command_line", "").lower()
        user = features.get("user", "")
        child_process_ratio = features.get("child_process_ratio", 0)
        features.get("cmd_line_entropy", 0)
        suspicious_cmd = any(c in command_line for c in self.SUSPICIOUS_COMMANDS)
        suspicious_parent = (
            child_name in self.SUSPICIOUS_PARENTS
            and parent_name not in self.SUSPICIOUS_PARENTS.get(child_name, [])
        )
        historical_mean = (historical or {}).get("child_process_ratio_mean", 0)
        if suspicious_cmd or (suspicious_parent and child_process_ratio > historical_mean):
            severity = "critical" if suspicious_cmd and suspicious_parent else "high"
            return {
                "rule": self.name,
                "severity": severity,
                "score": 0.9 if suspicious_cmd else 0.7,
                "evidence": {
                    "parent_process": parent_name,
                    "child_process": child_name,
                    "command_line": command_line,
                    "user": user,
                    "suspicious_command": suspicious_cmd,
                    "suspicious_parent": suspicious_parent,
                },
                "recommended_action": "Investigate process tree, check user context, review command line arguments",  # noqa: E501
            }
        return None


class C2BeaconingRule(Rule):
    name = "c2_beaconing"
    description = "Periodic network connections indicating potential C2 communication"

    def evaluate(
        self, features: dict[str, Any], historical: dict[str, Any] | None = None
    ) -> dict | None:
        beaconing_score = features.get("beaconing_score", 0)
        unique_destinations = features.get("unique_destinations", 0)
        bytes_per_conn = features.get("bytes_per_connection_avg", 0)
        if beaconing_score > 0.8 and unique_destinations <= 5:
            return {
                "rule": self.name,
                "severity": "high",
                "score": beaconing_score,
                "evidence": {
                    "beaconing_score": beaconing_score,
                    "unique_destinations": unique_destinations,
                    "bytes_per_connection_avg": bytes_per_conn,
                    "period_seconds": features.get("beacon_period_seconds"),
                },
                "recommended_action": "Block destination IPs at perimeter, investigate process on source host, check for persistence mechanisms",  # noqa: E501
            }
        return None


class AuthAnomalyRule(Rule):
    name = "auth_anomaly"
    description = "Suspicious authentication pattern: elevated failed logins, off-hours activity, or unusual volume"  # noqa: E501

    def evaluate(
        self, features: dict[str, Any], historical: dict[str, Any] | None = None
    ) -> dict | None:
        logon_count = features.get("logon_count", 0)
        failed_ratio = features.get("failed_logon_ratio", 0.0)
        off_hours_ratio = features.get("off_hours_ratio", 0.0)
        hour_entropy = features.get("hour_entropy", 0.0)
        unique_geos = features.get("unique_geos", 1)

        if logon_count >= 5 and failed_ratio > 0.5:
            score = min(0.5 + failed_ratio * 0.4, 0.95)
            return {
                "rule": self.name,
                "severity": "critical" if failed_ratio > 0.8 else "high",
                "score": round(score, 3),
                "evidence": {
                    "logon_count": logon_count,
                    "failed_logon_ratio": failed_ratio,
                    "off_hours_ratio": off_hours_ratio,
                    "hour_entropy": hour_entropy,
                    "unique_geos": unique_geos,
                },
                "recommended_action": "Verify the account owner, force password reset, review geo history, check for credential stuffing",  # noqa: E501
            }
        if logon_count >= 3 and off_hours_ratio > 0.8:
            return {
                "rule": self.name,
                "severity": "medium",
                "score": 0.6,
                "evidence": {
                    "logon_count": logon_count,
                    "failed_logon_ratio": failed_ratio,
                    "off_hours_ratio": off_hours_ratio,
                },
                "recommended_action": "Verify the account owner for off-hours access",
            }
        return None


class CrossAxisFusionRule(Rule):
    name = "cross_axis_fusion"
    description = "Multiple behavioral axes showing anomalies simultaneously"

    def evaluate(
        self, features: dict[str, Any], historical: dict[str, Any] | None = None
    ) -> dict | None:
        auth_score = features.get("auth_anomaly_score", 0)
        net_score = features.get("net_anomaly_score", 0)
        data_score = features.get("data_anomaly_score", 0)
        proc_score = features.get("proc_anomaly_score", 0)
        axis_scores = {
            "auth": auth_score,
            "network": net_score,
            "data": data_score,
            "process": proc_score,
        }
        anomalous_axes = [k for k, v in axis_scores.items() if v > 0.6]
        if len(anomalous_axes) >= 2:
            max_score = max(auth_score, net_score, data_score, proc_score)
            severity = "critical" if len(anomalous_axes) >= 3 else "high"
            return {
                "rule": self.name,
                "severity": severity,
                "score": max_score,
                "evidence": {f"{k}_score": v for k, v in axis_scores.items()},
                "recommended_action": "Escalate to senior analyst, consider account compromise, isolate host if critical",  # noqa: E501
            }
        return None


RULES = (
    AuthAnomalyRule(),
    ImpossibleTravelRule(),
    DataHoardingRule(),
    SuspiciousProcessTreeRule(),
    C2BeaconingRule(),
    CrossAxisFusionRule(),
)
