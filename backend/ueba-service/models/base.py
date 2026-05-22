from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional


class BaseAnomalyModel(ABC):
    @abstractmethod
    async def train(self, feature_matrix: List[Dict[str, float]]) -> None:
        ...

    @abstractmethod
    async def predict(self, feature_vector: Dict[str, float]) -> Dict[str, float]:
        ...

    @abstractmethod
    def save(self, path: str) -> None:
        ...

    @abstractmethod
    def load(self, path: str) -> None:
        ...
