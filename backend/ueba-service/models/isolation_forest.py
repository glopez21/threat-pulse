import json
import pickle
from typing import Any, Dict, List, Optional

import numpy as np
from sklearn.ensemble import IsolationForest

from ueba_service.models.base import BaseAnomalyModel


class IsolationForestModel(BaseAnomalyModel):
    def __init__(self, n_estimators: int = 100, contamination: float = 0.1):
        self.n_estimators = n_estimators
        self.contamination = contamination
        self.model: Optional[IsolationForest] = None
        self.feature_names: List[str] = []

    async def train(self, feature_matrix: List[Dict[str, float]]) -> None:
        if not feature_matrix:
            return
        self.feature_names = list(feature_matrix[0].keys())
        X = np.array([[row[f] for f in self.feature_names] for row in feature_matrix])
        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=42,
        )
        self.model.fit(X)

    async def predict(self, feature_vector: Dict[str, float]) -> Dict[str, float]:
        if self.model is None:
            return {"overall": 0.0}

        x = np.array([[feature_vector.get(f, 0.0) for f in self.feature_names]])
        anomaly_score = self.model.score_samples(x)[0]
        normalized = 1.0 - (anomaly_score + 0.5)
        return {"overall": min(max(normalized, 0.0), 1.0)}

    def save(self, path: str) -> None:
        if self.model is None:
            return
        data = {
            "feature_names": self.feature_names,
            "model": pickle.dumps(self.model),
        }
        with open(path, "wb") as f:
            pickle.dump(data, f)

    def load(self, path: str) -> None:
        with open(path, "rb") as f:
            data = pickle.load(f)
        self.feature_names = data["feature_names"]
        self.model = pickle.loads(data["model"])
