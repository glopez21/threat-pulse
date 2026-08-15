"""Playbook execution engine."""

import logging
from datetime import UTC, datetime
from typing import Any

from app.services.action_registry import execute_action

logger = logging.getLogger(__name__)


class PlaybookExecutor:
    """Executes playbook steps sequentially with error handling."""

    @staticmethod
    async def execute(
        playbook: dict[str, Any],
        steps: list[dict[str, Any]],
        trigger_event: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        results = []
        status = "running"
        error = None

        for step in steps:
            step_result = {
                "step_id": step.get("id"),
                "step_name": step.get("name", "unknown"),
                "action": step.get("action"),
                "status": "running",
            }

            try:
                action_result = await execute_action(
                    step.get("action", ""),
                    step.get("parameters", {}),
                )

                step_result["status"] = "completed"
                step_result["result"] = action_result
                results.append(step_result)

            except Exception as e:
                logger.error("Step %s failed: %s", step.get("name"), e)
                step_result["status"] = "failed"
                step_result["error"] = str(e)
                results.append(step_result)

                if step.get("on_failure"):
                    logger.info("Following failure handler: %s", step["on_failure"])
                else:
                    status = "failed"
                    error = str(e)
                    break

        if status != "failed":
            status = "completed"

        return {
            "status": status,
            "step_results": results,
            "error": error,
            "completed_at": datetime.now(UTC).isoformat(),
        }
