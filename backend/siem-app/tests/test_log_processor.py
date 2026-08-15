"""Tests for LogProcessor normalization and syslog parsing."""

from app.services.security_service import LogProcessor


class TestNormalizeLog:
    def test_error_level_detection(self):
        result = LogProcessor.normalize_log({"message": "Failed password for root"})
        assert result["level"] == "ERROR"

    def test_warning_level_detection(self):
        result = LogProcessor.normalize_log({"message": "Disk space warning at 90%"})
        assert result["level"] == "WARNING"

    def test_critical_level_detection(self):
        result = LogProcessor.normalize_log({"message": "Critical: kernel panic"})
        assert result["level"] == "CRITICAL"

    def test_info_level_default(self):
        result = LogProcessor.normalize_log({"message": "User logged in"})
        assert result["level"] == "INFO"

    def test_debug_level(self):
        result = LogProcessor.normalize_log({"message": "Debug: connection pool initialized"})
        assert result["level"] == "DEBUG"

    def test_no_message_returns_empty(self):
        result = LogProcessor.normalize_log({"other": "data"})
        assert "level" not in result

    def test_ip_extraction(self):
        result = LogProcessor.normalize_log({"message": "Connection from 192.168.1.100 denied"})
        assert result["ip_address"] == "192.168.1.100"

    def test_multiple_ips_extracts_first(self):
        result = LogProcessor.normalize_log({
            "message": "Connection from 10.0.0.1 to 10.0.0.2"
        })
        assert result["ip_address"] == "10.0.0.1"

    def test_no_ip(self):
        result = LogProcessor.normalize_log({"message": "just a log message"})
        assert "ip_address" not in result

    def test_category_authentication(self):
        result = LogProcessor.normalize_log({"message": "Login failed: invalid password"})
        assert result["category"] == "authentication"

    def test_category_network(self):
        result = LogProcessor.normalize_log({"message": "Firewall blocked connection"})
        assert result["category"] == "network"

    def test_category_system(self):
        result = LogProcessor.normalize_log({"message": "System service crashed"})
        assert result["category"] == "system"

    def test_category_application(self):
        result = LogProcessor.normalize_log({"message": "Application error: null pointer"})
        assert result["category"] == "application"

    def test_category_authorization(self):
        result = LogProcessor.normalize_log({"message": "Access denied for user"})
        assert result["category"] == "authorization"

    def test_combined_attributes(self):
        result = LogProcessor.normalize_log({
            "message": "Failed ssh login from 10.0.0.5"
        })
        assert result["level"] == "ERROR"
        assert result["ip_address"] == "10.0.0.5"
        assert result["category"] == "authentication"

    def test_preserves_original_message(self):
        msg = "Original message"
        result = LogProcessor.normalize_log({"message": msg})
        assert result["message"] == msg


class TestParseSyslog:
    def test_valid_syslog(self):
        msg = "<14>Jan  1 12:34:56 hostname sshd: Failed password for root"
        result = LogProcessor.parse_syslog(msg)
        assert result["level"] == "INFO"
        assert result["source"] == "hostname"
        assert "Failed password" in result["message"]

    def test_syslog_priority_severity(self):
        msg = "<2>Jan  1 00:00:00 host prog: critical error"
        result = LogProcessor.parse_syslog(msg)
        assert result["level"] == "CRITICAL"

    def test_not_syslog_format(self):
        result = LogProcessor.parse_syslog("just a regular message")
        assert result["message"] == "just a regular message"
        assert "level" not in result

    def test_empty_message(self):
        result = LogProcessor.parse_syslog("")
        assert result["message"] == ""

    def test_syslog_with_host_and_process(self):
        msg = "<13>Feb 15 10:30:00 webserver nginx: 10.0.0.1 GET /admin"
        result = LogProcessor.parse_syslog(msg)
        assert result["normalized_data"]["host"] == "webserver"
        assert result["normalized_data"]["process"] == "nginx"
