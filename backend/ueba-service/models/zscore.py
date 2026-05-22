import json
import math
from collections import deque
from typing import Any, Dict, List, Optional

from ueba_service.models.base import BaseAnomalyModel


class ZScoreModel(BaseAnomalyModel):
    def __init__(self, window_size: int = 100, z_threshold: float = 2.5):
        self.window_size = window_size
        self.z_threshold = z_threshold
        self.history: Dict[str, deque] = {}
        self.means: Dict[str, float] = {}
        self.stds: Dict[str, float] = {}
        self.feature_names: List[str] = []

    async def train(self, feature_matrix: List[Dict[str, float]]) -> None:
        if not feature_matrix:
            return
        self.feature_names = list(feature_matrix[0].keys())
        for fname in self.feature_names:
            values = [row[fname] for row in feature_matrix]
            self.history[fname] = deque(values, maxlen=self.window_size)
            self.means[fname] = sum(values) / len(values)
            variance = sum((v - self.means[fname]) ** 2 for v in values) / len(values)
            self.stds[fname] = math.sqrt(variance) if variance > 0 else 1e-10

    async def predict(self, feature_vector: Dict[str, float]) -> Dict[str, float]:
        scores = {}
        overall = 0.0
        count = 0

        for fname, value in feature_vector.items():
            if fname in self.means and fname in self.stds:
                z = abs((value - self.means[fname]) / self.stds[fname]) if self.stds[fname] > 0 else 0.0
                scores[fname] = z / 5.0
                overall += scores[fname]
                count += 1

                if fname in self.history:
                    self.history[fname].append(value)
                    vals = list(self.history[fname])
                    self.means[fname] = sum(vals) / len(vals)
                    variance = sum((v - self.means[fname]) ** 2 for v in vals) / len(vals)
                    self.stds[fname] = math.sqrt(variance) if variance > 0 else 1e-10
            else:
                scores[fname] = 0.0

        overall_score = overall / max(count, 1)
        scores["overall"] = min(overall_score, 1.0)
        return scores

    def save(self, path: str) -> None:
        data = {
            "window_size": self.window_size,
            "z_threshold": self.z_threshold,
            "feature_names": self.feature_names,
            "means": self.means,
            "stds": self.stds,
        }
        with open(path, "w") as f:
            json.dump(data, f)

    def load(self, path: str) -> None:
        with open(path) as f:
            data = json.load(f)
        self.window_size = data["window_size"]
        self.z_threshold = data["z_threshold"]
        self.feature_names = data["feature_names"]
        self.means = data["means"]
        self.stds = data["stds"]
