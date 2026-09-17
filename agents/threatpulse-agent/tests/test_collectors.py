"""Tests for collectors."""

import tempfile
from pathlib import Path


from threatpulse_agent.collectors.file import FileCollector, FileRegistry


class TestFileRegistry:
    def test_new_registry(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            path = f.name
        reg = FileRegistry(path)
        assert reg.get_position("/nonexistent") == 0
        Path(path).unlink(missing_ok=True)

    def test_set_and_get_position(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as f:
            path = f.name
        reg = FileRegistry(path)
        reg.set_position("/tmp/test.log", 42)
        assert reg.get_position("/tmp/test.log") == 42
        Path(path).unlink(missing_ok=True)

    def test_rotation_detection(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as f:
            path = f.name
        reg = FileRegistry(path)
        tmpfile = tempfile.NamedTemporaryFile(delete=False)
        tmpfile.write(b"hello\n")
        tmpfile.close()
        reg.set_position(tmpfile.name, 6)
        pos = reg.get_position(tmpfile.name)
        assert pos == 6
        Path(tmpfile.name).unlink()
        Path(path).unlink(missing_ok=True)


class TestFileCollector:
    def test_collect_new_lines(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "test.log"
            log_file.write_text("line1\nline2\nline3\n")

            collector = FileCollector(
                source="test-host", log_dir=tmpdir, registry_path=Path(tmpdir) / "registry.json"
            )
            collector.add_file("test.log")

            entries = collector.collect()
            assert len(entries) == 3
            assert entries[0]["message"] == "line1"
            assert entries[1]["message"] == "line2"
            assert entries[2]["source"] == "test-host"

    def test_incremental_collect(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "test.log"
            log_file.write_text("line1\nline2\n")

            collector = FileCollector(
                source="test", log_dir=tmpdir, registry_path=Path(tmpdir) / "registry.json"
            )
            collector.add_file("test.log")

            entries1 = collector.collect()
            assert len(entries1) == 2

            log_file.write_text("line1\nline2\nline3\nline4\n")
            entries2 = collector.collect()
            assert len(entries2) == 2
            assert entries2[0]["message"] == "line3"

    def test_empty_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "empty.log"
            log_file.write_text("")

            collector = FileCollector(
                source="test", log_dir=tmpdir, registry_path=Path(tmpdir) / "registry.json"
            )
            collector.add_file("empty.log")

            entries = collector.collect()
            assert len(entries) == 0

    def test_nonexistent_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            collector = FileCollector(
                source="test", log_dir=tmpdir, registry_path=Path(tmpdir) / "registry.json"
            )
            collector.add_file("nonexistent.log")
            entries = collector.collect()
            assert len(entries) == 0

    def test_rotation_detection(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "rotated.log"
            log_file.write_text("old\ncontent\n")

            collector = FileCollector(
                source="test", log_dir=tmpdir, registry_path=Path(tmpdir) / "registry.json"
            )
            collector.add_file("rotated.log")

            collector.collect()

            # real rotation: old file renamed, new file (new inode) takes its place
            log_file.rename(Path(tmpdir) / "rotated.log.1")
            log_file.write_text("new\ncontent\n")
            entries = collector.collect()
            assert len(entries) == 2
            assert entries[0]["message"] == "new"

    def test_level_detection(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "level.log"
            log_file.write_text("normal line\nERROR: something broke\nwarning: disk full\n")

            collector = FileCollector(
                source="test", log_dir=tmpdir, registry_path=Path(tmpdir) / "registry.json"
            )
            collector.add_file("level.log")

            entries = collector.collect()
            assert len(entries) == 3
            assert entries[0]["level"] == "info"
            assert entries[1]["level"] == "error"
            assert entries[2]["level"] == "warning"
