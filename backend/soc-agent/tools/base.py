from abc import ABC, abstractmethod


class BaseTool(ABC):
    name: str = ""
    description: str = ""
    parameters: dict = {}
    requires_confirmation: bool = False

    @abstractmethod
    async def execute(self, **params) -> dict:
        raise NotImplementedError

    def get_definition(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
            "requires_confirmation": self.requires_confirmation,
        }
