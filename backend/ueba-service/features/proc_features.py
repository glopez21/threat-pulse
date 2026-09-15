import math
from collections import Counter
from datetime import UTC, datetime, timedelta

from db.database import async_session_factory
from db.models import ProcEvent
from sqlalchemy import select


class ProcessFeatureEngine:
    async def compute_features(self, host_id: str, window_hours: int = 1) -> dict[str, float]:
        since = datetime.now(UTC) - timedelta(hours=window_hours)
        events = await self._fetch_events(host_id, since)
        return self._extract(events)

    async def _fetch_events(self, host_id: str, since: datetime) -> list[ProcEvent]:
        async with async_session_factory() as session:
            stmt = (
                select(ProcEvent)
                .where(ProcEvent.host_id == host_id, ProcEvent.timestamp >= since)
                .order_by(ProcEvent.timestamp)
            )
            result = await session.execute(stmt)
            return list(result.scalars().all())

    def _extract(self, events: list[ProcEvent]) -> dict[str, float]:
        total = len(events)
        if total == 0:
            return {
                "unique_processes": 0.0,
                "child_process_ratio": 0.0,
                "anomalous_parent_score": 0.0,
                "dll_load_count": 0.0,
                "cmd_line_entropy": 0.0,
                "script_interpreter_count": 0.0,
            }

        processes = set()
        child_count = 0
        dll_count = 0
        script_count = 0
        cmd_lines = []
        suspicious_parents = {
            "cmd.exe",
            "powershell.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "rundll32.exe",
        }

        for e in events:
            if e.process_name:
                processes.add(e.process_name)
            if e.parent_process_name and e.parent_process_name.lower() in suspicious_parents:
                child_count += 1
            if e.dll_loaded:
                dll_count += len(e.dll_loaded) if isinstance(e.dll_loaded, list) else 0
            if e.command_line:
                cmd_lines.append(e.command_line)
            if e.process_name and e.process_name.lower() in (
                "python.exe",
                "powershell.exe",
                "cmd.exe",
                "wscript.exe",
                "cscript.exe",
                "bash",
                "sh",
                "perl",
                "ruby",
            ):
                script_count += 1

        cmd_entropy = 0.0
        if cmd_lines:
            combined = " ".join(cmd_lines)
            if combined:
                counts = Counter(combined)
                total_chars = len(combined)
                cmd_entropy = -sum(
                    (c / total_chars) * math.log2(c / total_chars) for c in counts.values()
                )

        return {
            "unique_processes": float(len(processes)),
            "child_process_ratio": float(child_count / total),
            "anomalous_parent_score": float(min(child_count, 10) / 10.0),
            "dll_load_count": float(dll_count),
            "cmd_line_entropy": float(cmd_entropy),
            "script_interpreter_count": float(script_count),
        }
