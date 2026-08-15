"""Tests for DockerStatsCollector."""

from threatpulse_agent.collectors.docker_stats import DockerStatsCollector, _parse_bytes


class TestParseBytes:
    def test_bytes(self):
        assert _parse_bytes("1024B") == 1024

    def test_kibibytes(self):
        assert _parse_bytes("1KiB") == 1024

    def test_mebibytes(self):
        assert _parse_bytes("1MiB") == 1024 ** 2

    def test_gibibytes(self):
        assert _parse_bytes("1GiB") == 1024 ** 3

    def test_float_value(self):
        assert _parse_bytes("1.5MiB") == int(1.5 * 1024 ** 2)

    def test_zero(self):
        assert _parse_bytes("0B") == 0

    def test_empty(self):
        assert _parse_bytes("") == 0

    def test_no_units(self):
        assert _parse_bytes("1024") == 1024

    def test_invalid(self):
        assert _parse_bytes("nope") == 0


class TestDockerStatsCollector:
    def test_init(self):
        c = DockerStatsCollector(source="test-host")
        assert c.source == "test-host"

    def test_collect_no_docker(self):
        c = DockerStatsCollector(source="test-host")
        entries = c.collect()
        assert isinstance(entries, list)
