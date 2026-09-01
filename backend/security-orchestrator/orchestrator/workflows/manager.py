"""Workflow manager for scheduled security automations."""

from __future__ import annotations

import asyncio
import copy
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from orchestrator.automation import AutomationEngine


class WorkflowManager:
    def __init__(self, automation: AutomationEngine, workflow_file: Path):
        self.automation = automation
        self.workflow_file = workflow_file
        self.workflow_file.parent.mkdir(parents=True, exist_ok=True)
        self.workflows: List[Dict[str, Any]] = []
        self.tasks: Dict[str, asyncio.Task] = {}
        self._lock = asyncio.Lock()
        self.reload()

    # ------------------------------------------------------------------
    def reload(self) -> None:
        if not self.workflow_file.exists():
            self.workflow_file.write_text(yaml.safe_dump({"workflows": []}))
        data = yaml.safe_load(self.workflow_file.read_text()) or {}
        self.workflows = data.get("workflows", [])

    def list_workflows(self) -> List[Dict[str, Any]]:
        return copy.deepcopy(self.workflows)

    async def run_workflow(self, name: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        workflow = self._get_workflow(name)
        if not workflow:
            raise ValueError(f"Workflow '{name}' not found")

        context_data = {**workflow.get("defaults", {}), **(context or {})}
        results = []
        for step in workflow.get("steps", []):
            step_type = step.get("action")
            if not step_type:
                continue
            rendered = _render_step(step, context_data)
            result = self.automation.execute_action(step_type, rendered)
            results.append(result)

        return {"workflow": name, "steps_executed": results}

    def upsert_workflow(self, workflow: Dict[str, Any]) -> Dict[str, Any]:
        if "name" not in workflow:
            raise ValueError("Workflow must include name")

        name = workflow["name"]
        index = self._index_of(name)
        if index is None:
            self.workflows.append(workflow)
        else:
            self.workflows[index] = workflow
        self._persist()
        return workflow

    def delete_workflow(self, name: str) -> None:
        index = self._index_of(name)
        if index is None:
            raise ValueError(f"Workflow '{name}' not found")
        del self.workflows[index]
        self._persist()

    # ------------------------------------------------------------------
    async def start_scheduler(self) -> None:
        async with self._lock:
            await self.stop_scheduler()
            for workflow in self.workflows:
                schedule = workflow.get("schedule", {})
                interval = schedule.get("interval_seconds") or schedule.get("interval_minutes", 0) * 60
                if interval:
                    self.tasks[workflow["name"]] = asyncio.create_task(
                        self._run_interval(workflow["name"], interval)
                    )

    async def stop_scheduler(self) -> None:
        for task in self.tasks.values():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        self.tasks = {}

    # ------------------------------------------------------------------
    async def _run_interval(self, workflow_name: str, interval: int) -> None:
        while True:
            try:
                await self.run_workflow(workflow_name)
            except Exception as exc:  # pragma: no cover - best effort logging
                print(f"[workflow] {workflow_name} error: {exc}")
            await asyncio.sleep(interval)

    def _get_workflow(self, name: str) -> Optional[Dict[str, Any]]:
        for workflow in self.workflows:
            if workflow.get("name") == name:
                return copy.deepcopy(workflow)
        return None

    def _index_of(self, name: str) -> Optional[int]:
        for idx, workflow in enumerate(self.workflows):
            if workflow.get("name") == name:
                return idx
        return None

    def _persist(self) -> None:
        payload = {"workflows": self.workflows}
        self.workflow_file.write_text(
            yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)
        )


def _render_step(step: Dict[str, Any], context: Dict[str, Any]) -> Dict[str, Any]:
    rendered = {}
    for key, value in step.items():
        rendered[key] = _render_value(value, context)
    # Remove non-automation keys
    rendered.pop("action", None)
    return rendered


def _render_value(value: Any, context: Dict[str, Any]) -> Any:
    if isinstance(value, str):
        return _template(value, context)
    if isinstance(value, dict):
        return {k: _render_value(v, context) for k, v in value.items()}
    if isinstance(value, list):
        return [_render_value(v, context) for v in value]
    return value


def _template(value: str, context: Dict[str, Any]) -> str:
    result = value
    for key, ctx_value in context.items():
        placeholder = f"{{{{{key}}}}}"
        if placeholder in result:
            result = result.replace(placeholder, str(ctx_value))
    return result
