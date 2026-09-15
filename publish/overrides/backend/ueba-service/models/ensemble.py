"""UEBA ensemble anomaly scorer — Community Edition.

Combines two statistical anomaly detectors (z-score and isolation forest)
into a weighted score. The private edition additionally fuses Local Outlier
Factor scoring and a cross-axis correlation penalty.
"""

import json

from models.isolation_forest import IsolationForestModel
from models.zscore import ZScoreModel


class EnsembleScorer:
    def __init__(
        self,
        zscore_weight: float = 0.5,
        if_weight: float = 0.5,
    ):
        self.zscore_weight = zscore_weight
        self.if_weight = if_weight
        self.zscore_model = ZScoreModel()
        self.if_model = IsolationForestModel()
        self.feature_history: list[dict[str, float]] = []
        self.feature_names: list[str] = []

    async def train(self, feature_matrix: list[dict[str, float]]) -> None:
        if not feature_matrix:
            return
        self.feature_history = feature_matrix
        self.feature_names = list(feature_matrix[0].keys())

        await self.zscore_model.train(feature_matrix)
        await self.if_model.train(feature_matrix)

    async def predict(self, feature_vector: dict[str, float]) -> dict[str, float]:
        z_scores = await self.zscore_model.predict(feature_vector)
        if_scores = await self.if_model.predict(feature_vector)

        z_anomaly = z_scores.get("overall", 0.0)
        if_anomaly = if_scores.get("overall", 0.0)

        weighted = self.zscore_weight * z_anomaly + self.if_weight * if_anomaly

        return {
            "overall": min(weighted, 1.0),
            "zscore": z_anomaly,
            "isolation_forest": if_anomaly,
        }

    def save(self, path: str) -> None:
        self.zscore_model.save(path + ".zscore")
        self.if_model.save(path + ".if")
        data = {
            "feature_names": self.feature_names,
            "zscore_weight": self.zscore_weight,
            "if_weight": self.if_weight,
        }
        with open(path + ".ensemble", "w") as f:
            json.dump(data, f)

    def load(self, path: str) -> None:
        self.zscore_model.load(path + ".zscore")
        self.if_model.load(path + ".if")
        with open(path + ".ensemble") as f:
            data = json.load(f)
        self.feature_names = data["feature_names"]
        self.zscore_weight = data["zscore_weight"]
        self.if_weight = data["if_weight"]
