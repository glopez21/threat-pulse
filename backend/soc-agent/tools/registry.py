from tools.base import BaseTool
from tools.blocking import BlockIOC, DisableUser, IsolateHost
from tools.incident import GetIncident, UpdateIncident
from tools.notification import NotifyAnalyst
from tools.siem import QuerySIEM, SearchLogs
from tools.threat_intel import LookupThreatIntel


class ToolRegistry:
    def __init__(self):
        self._tools: dict[str, BaseTool] = {}

    def register(self, tool: BaseTool):
        self._tools[tool.name] = tool

    def get(self, name: str) -> BaseTool | None:
        return self._tools.get(name)

    def list_definitions(self) -> list[dict]:
        return [tool.get_definition() for tool in self._tools.values()]

    def list_names(self) -> list[str]:
        return list(self._tools.keys())


def create_default_registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(LookupThreatIntel())
    registry.register(QuerySIEM())
    registry.register(SearchLogs())
    registry.register(GetIncident())
    registry.register(UpdateIncident())
    registry.register(BlockIOC())
    registry.register(IsolateHost())
    registry.register(DisableUser())
    registry.register(NotifyAnalyst())
    return registry
