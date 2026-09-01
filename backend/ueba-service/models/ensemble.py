import json
from typing import Dict, List, Optional

import numpy as np
from sklearn.neighbors import LocalOutlierFactor

from models.isolation_forest import IsolationForestModel
from models.zscore import ZScoreModel


class EnsembleScorer:
    def __init__(
        self,
        zscore_weight: float = 0.4,
        if_weight: float = 0.4,
        lof_weight: float = 0.2,
    ):
        self.zscore_weight = zscore_weight
        self.if_weight = if_weight
        self.lof_weight = lof_weight
        self.zscore_model = ZScoreModel()
        self.if_model = IsolationForestModel()
        self.lof: Optional[LocalOutlierFactor] = None
        self.feature_history: List[Dict[str, float]] = []
        self.feature_names: List[str] = []
        self.correlation_matrix: Optional[np.ndarray] = None

    async def train(self, feature_matrix: List[Dict[str, float]]) -> None:
        if not feature_matrix:
            return
        self.feature_history = feature_matrix
        self.feature_names = list(feature_matrix[0].keys())

        await self.zscore_model.train(feature_matrix)
        await self.if_model.train(feature_matrix)

        X = np.array([[row[f] for f in self.feature_names] for row in feature_matrix])
        if len(X) >= 10:
            self.lof = LocalOutlierFactor(novelty=True, contamination=0.1)
            self.lof.fit(X)

        with np.errstate(divide="ignore", invalid="ignore"):
            self.correlation_matrix = np.corrcoef(X.T)
        self.correlation_matrix = np.nan_to_num(self.correlation_matrix)

    async def predict(self, feature_vector: Dict[str, float]) -> Dict[str, float]:
        z_scores = await self.zscore_model.predict(feature_vector)
        if_scores = await self.if_model.predict(feature_vector)

        z_anomaly = z_scores.get("overall", 0.0)
        if_anomaly = if_scores.get("overall", 0.0)
        lof_anomaly = 0.0

        if self.lof is not None and self.feature_names:
            x = np.array([[feature_vector.get(f, 0.0) for f in self.feature_names]])
            lof_anomaly = self.lof.score_samples(x)[0]
            lof_anomaly = 1.0 - (lof_anomaly + 0.5)
            lof_anomaly = min(max(lof_anomaly, 0.0), 1.0)

        weighted = (
            self.zscore_weight * z_anomaly
            + self.if_weight * if_anomaly
            + self.lof_weight * lof_anomaly
        )

        cross_axis_penalty = 0.0
        if self.correlation_matrix is not None and self.feature_names:
            values = np.array([feature_vector.get(f, 0.0) for f in self.feature_names])
            for i in range(len(self.feature_names)):
                for j in range(i + 1, len(self.feature_names)):
                    corr = self.correlation_matrix[i, j]
                    expected = corr * values[j]
                    deviation = abs(values[i] - expected)
                    if deviation > 3.0:
                        cross_axis_penalty += 0.05

        final_score = min(weighted + cross_axis_penalty, 1.0)

        return {
            "overall": final_score,
            "zscore": z_anomaly,
            "isolation_forest": if_anomaly,
            "lof": lof_anomaly,
            "cross_axis_penalty": cross_axis_penalty,
        }

    def save(self, path: str) -> None:
        self.zscore_model.save(path + ".zscore")
        self.if_model.save(path + ".if")
        data = {
            "feature_names": self.feature_names,
            "zscore_weight": self.zscore_weight,
            "if_weight": self.if_weight,
            "lof_weight": self.lof_weight,
            "correlation_matrix": self.correlation_matrix.tolist() if self.correlation_matrix is not None else None,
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
        self.lof_weight = data["lof_weight"]
        if data.get("correlation_matrix"):
            self.correlation_matrix = np.array(data["correlation_matrix"])
