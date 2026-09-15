from abc import ABC, abstractmethod


class BaseAnomalyModel(ABC):
    @abstractmethod
    async def train(self, feature_matrix: list[dict[str, float]]) -> None: ...

    @abstractmethod
    async def predict(self, feature_vector: dict[str, float]) -> dict[str, float]: ...

    @abstractmethod
    def save(self, path: str) -> None: ...

    @abstractmethod
    def load(self, path: str) -> None: ...
