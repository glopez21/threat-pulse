"""
================================================================================
DATABASE MODULE
================================================================================
Contains all database operations for the SIEM system.
================================================================================
"""

import sqlite3

from config import DATABASE_PATH

# =============================================================================
# DATABASE INITIALIZATION
# =============================================================================


def init_db():
    """
    Initialize SQLite database with required tables.

    Tables:
    - logs: Raw log entries
    - alerts: Detected threats/alerts
    - users: User accounts
    - api_tokens: API access tokens
    - alert_history: History of sent notifications
    """
    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()

    # Logs table - stores raw log data
    c.execute("""CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        source TEXT,
        level TEXT,
        message TEXT,
        raw_data TEXT,
        source_ip TEXT,
        user_agent TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )""")

    # Alerts table - stores detected threats
    c.execute("""CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        severity TEXT,
        signature TEXT,
        message TEXT,
        source_ip TEXT,
        source_name TEXT,
        raw_log_id INTEGER,
        acknowledged INTEGER DEFAULT 0,
        acknowledged_by TEXT,
        acknowledged_at TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (raw_log_id) REFERENCES logs (id)
    )""")

    # Users table
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL,
        email TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        last_login TEXT
    )""")

    # API Tokens table
    c.execute("""CREATE TABLE IF NOT EXISTS api_tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT UNIQUE NOT NULL,
        token_hash TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        last_used TEXT,
        is_active INTEGER DEFAULT 1
    )""")

    # Alert history for notification tracking
    c.execute("""CREATE TABLE IF NOT EXISTS alert_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_id INTEGER,
        notification_type TEXT,
        recipient TEXT,
        status TEXT,
        sent_at TEXT DEFAULT CURRENT_TIMESTAMP,
        response TEXT,
        FOREIGN KEY (alert_id) REFERENCES alerts (id)
    )""")

    # Create indexes for faster queries
    c.execute("CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_logs_source ON logs(source)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_logs_level ON logs(level)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)")

    conn.commit()
    conn.close()
    print("[*] Database initialized successfully")


# =============================================================================
# LOG OPERATIONS
# =============================================================================


def insert_log(timestamp, source, level, message, raw_data, source_ip="unknown", user_agent=""):
    """Insert a log entry into the database."""
    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()
    c.execute(
        """INSERT INTO logs (timestamp, source, level, message, raw_data, source_ip, user_agent)
                 VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (timestamp, source, level, message, raw_data, source_ip, user_agent),
    )
    log_id = c.lastrowid
    conn.commit()
    conn.close()
    return log_id


def insert_logs_batch(logs):
    """Insert multiple log entries in a batch."""
    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()

    inserted = 0
    for entry in logs:
        c.execute(
            """INSERT INTO logs (timestamp, source, level, message, raw_data, source_ip, user_agent)
                     VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                entry["timestamp"],
                entry["source"],
                entry["level"],
                entry["message"],
                entry["raw_data"],
                entry.get("source_ip", "unknown"),
                entry.get("user_agent", ""),
            ),
        )
        inserted += 1

    conn.commit()
    conn.close()
    return inserted


def get_logs(level=None, source=None, limit=100, offset=0):
    """Query logs with optional filters."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    query = "SELECT * FROM logs WHERE 1=1"
    params = []

    if level:
        query += " AND level = ?"
        params.append(level)
    if source:
        query += " AND source = ?"
        params.append(source)

    query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    c.execute(query, params)
    logs = [dict(row) for row in c.fetchall()]
    conn.close()

    return logs


def get_log_by_id(log_id):
    """Get a specific log entry by ID."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    c.execute("SELECT * FROM logs WHERE id = ?", (log_id,))
    row = c.fetchone()
    conn.close()

    return dict(row) if row else None


# =============================================================================
# ALERT OPERATIONS
# =============================================================================


def insert_alert(timestamp, severity, signature, message, source_ip, source_name, raw_log_id=None):
    """Insert an alert into the database."""
    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()
    c.execute(
        """INSERT INTO alerts (timestamp, severity, signature, message, source_ip, source_name, raw_log_id)
                 VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (timestamp, severity, signature, message, source_ip, source_name, raw_log_id),
    )
    alert_id = c.lastrowid
    conn.commit()
    conn.close()
    return alert_id


def insert_alerts_batch(alerts):
    """Insert multiple alerts in a batch."""
    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()

    inserted = 0
    for alert in alerts:
        c.execute(
            """INSERT INTO alerts (timestamp, severity, signature, message, source_ip, source_name, raw_log_id)
                     VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                alert["timestamp"],
                alert["severity"],
                alert["signature"],
                alert["message"],
                alert["source_ip"],
                alert["source_name"],
                alert.get("raw_log_id"),
            ),
        )
        inserted += 1

    conn.commit()
    conn.close()
    return inserted


def get_alerts(severity=None, acknowledged=None, limit=50):
    """Query alerts with optional filters."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    query = "SELECT * FROM alerts WHERE 1=1"
    params = []

    if severity:
        query += " AND severity = ?"
        params.append(severity)
    if acknowledged is not None:
        query += " AND acknowledged = ?"
        params.append(1 if acknowledged else 0)

    query += " ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)

    c.execute(query, params)
    alerts = [dict(row) for row in c.fetchall()]
    conn.close()

    return alerts


def get_alert_by_id(alert_id):
    """Get a specific alert with associated log data."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    c.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,))
    alert = c.fetchone()

    if not alert:
        conn.close()
        return None

    alert_dict = dict(alert)

    # Get associated log if exists
    if alert["raw_log_id"]:
        c.execute("SELECT * FROM logs WHERE id = ?", (alert["raw_log_id"],))
        log = c.fetchone()
        if log:
            alert_dict["log"] = dict(log)

    conn.close()
    return alert_dict


def acknowledge_alert(alert_id, user):
    """Acknowledge an alert."""
    from datetime import datetime

    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()

    c.execute(
        """UPDATE alerts
                 SET acknowledged = 1, acknowledged_by = ?, acknowledged_at = ?
                 WHERE id = ?""",
        (user, datetime.now().isoformat(), alert_id),
    )

    conn.commit()
    affected = c.rowcount
    conn.close()

    return affected > 0


# =============================================================================
# STATISTICS
# =============================================================================


def get_stats():
    """Get dashboard statistics."""
    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()

    # Total counts
    c.execute("SELECT COUNT(*) FROM logs")
    total_logs = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts")
    total_alerts = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0")
    unacknowledged_alerts = c.fetchone()[0]

    # Logs by level
    c.execute("SELECT level, COUNT(*) as count FROM logs GROUP BY level")
    by_level = {row[0]: row[1] for row in c.fetchall()}

    # Alerts by severity
    c.execute("SELECT severity, COUNT(*) as count FROM alerts GROUP BY severity")
    by_severity = {row[0]: row[1] for row in c.fetchall()}

    # Alerts over time (last 7 days)
    c.execute("""SELECT DATE(timestamp) as date, COUNT(*) as count
                 FROM alerts
                 WHERE timestamp >= DATE('now', '-7 days')
                 GROUP BY DATE(timestamp)
                 ORDER BY date""")
    alerts_over_time = [{"date": row[0], "count": row[1]} for row in c.fetchall()]

    # Top log sources
    c.execute(
        """SELECT source, COUNT(*) as count FROM logs GROUP BY source ORDER BY count DESC LIMIT 5"""
    )
    top_sources = [{"source": row[0], "count": row[1]} for row in c.fetchall()]

    # Top source IPs
    c.execute(
        """SELECT source_ip, COUNT(*) as count FROM logs WHERE source_ip != 'unknown' GROUP BY source_ip ORDER BY count DESC LIMIT 5"""  # noqa: E501
    )
    top_ips = [{"ip": row[0], "count": row[1]} for row in c.fetchall()]

    # Alerts by type
    c.execute(
        """SELECT signature, COUNT(*) as count FROM alerts GROUP BY signature ORDER BY count DESC LIMIT 5"""  # noqa: E501
    )
    top_signatures = [{"type": row[0], "count": row[1]} for row in c.fetchall()]

    conn.close()

    return {
        "total_logs": total_logs,
        "total_alerts": total_alerts,
        "unacknowledged_alerts": unacknowledged_alerts,
        "by_level": by_level,
        "by_severity": by_severity,
        "alerts_over_time": alerts_over_time,
        "top_sources": top_sources,
        "top_ips": top_ips,
        "top_signatures": top_signatures,
    }


# =============================================================================
# NOTIFICATION HISTORY
# =============================================================================


def log_notification(alert_id, notification_type, recipient, status, response=""):
    """Log notification history."""
    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()
    c.execute(
        """INSERT INTO alert_history (alert_id, notification_type, recipient, status, response)
                 VALUES (?, ?, ?, ?, ?)""",
        (alert_id, notification_type, recipient, status, response),
    )
    conn.commit()
    conn.close()
