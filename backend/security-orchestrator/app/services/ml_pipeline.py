import asyncio
import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pandas as pd
import redis.asyncio as redis
from joblib import dump, load

from app.core.config import settings

logger = logging.getLogger(__name__)

MODEL_DIR = Path("models_data")
MODEL_DIR.mkdir(exist_ok=True)


class MLPipeline:
    def __init__(self):
        self.redis_client: redis.Redis | None = None
        self.pubsub: redis.client.PubSub | None = None
        self._running = False
        self._task: asyncio.Task | None = None

        self.collected_events: list[dict[str, Any]] = []
        self.max_collected = 10000
        self._last_flush = datetime.now(UTC)

    async def connect(self) -> None:
        try:
            self.redis_client = redis.from_url(
                settings.redis_url, encoding="utf-8", decode_responses=True
            )
            await self.redis_client.ping()
            logger.info("ML pipeline connected to Redis")
        except Exception as e:
            logger.error("ML pipeline Redis connect failed: %s", e)

    async def disconnect(self) -> None:
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        if self.pubsub:
            await self.pubsub.close()
        if self.redis_client:
            await self.redis_client.close()

    async def _subscribe(self) -> None:
        assert self.redis_client is not None
        self.pubsub = self.redis_client.pubsub()
        await self.pubsub.subscribe("siem:events")
        logger.info("ML pipeline subscribed to siem:events")

        self._running = True
        while self._running:
            try:
                msg = await self.pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if msg:
                    data = msg.get("data")
                    if data:
                        await self._collect_event(data)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("ML pipeline subscribe error: %s", e)
                await asyncio.sleep(1)

    async def _collect_event(self, raw: str) -> None:
        try:
            event = json.loads(raw)
            features = self._extract_features(event)
            if features:
                self.collected_events.append(features)
                if len(self.collected_events) >= self.max_collected:
                    self.collected_events.pop(0)
        except json.JSONDecodeError:
            pass
        except Exception as e:
            logger.error("ML collect error: %s", e)

    def _extract_features(self, event: dict) -> dict[str, Any] | None:
        features = {
            "timestamp": event.get("timestamp", datetime.now(UTC).isoformat()),
            "event_type": event.get("event_type", "unknown"),
            "severity": event.get("severity", "info"),
        }
        numeric = event.get("bytes_sent"), event.get("bytes_received")
        if any(v is not None for v in numeric):
            features["bytes_sent"] = float(event.get("bytes_sent", 0))
            features["bytes_received"] = float(event.get("bytes_received", 0))
        else:
            return None

        features["packets_sent"] = float(event.get("packets_sent", 0))
        features["packets_received"] = float(event.get("packets_received", 0))
        features["failed_connections"] = float(
            event.get("failed_logins", event.get("failed_connections", 0))
        )
        return features

    def get_training_data(self, data_type: str, hours: int = 24) -> pd.DataFrame:
        cutoff = datetime.now(UTC) - timedelta(hours=hours)
        recent = [
            e
            for e in self.collected_events
            if e.get("timestamp", "").startswith(cutoff.strftime("%Y-%m-%d"))
        ]
        if not recent:
            recent = self.collected_events[-500:] if self.collected_events else []

        if data_type == "network":
            cols = [
                "bytes_sent",
                "bytes_received",
                "packets_sent",
                "packets_received",
                "failed_connections",
            ]
            rows = [{c: e.get(c, 0) for c in cols} for e in recent]
            return pd.DataFrame(rows) if rows else pd.DataFrame(columns=cols)
        return pd.DataFrame()

    def get_collected_count(self) -> int:
        return len(self.collected_events)

    def get_collected_stats(self) -> dict:
        return {
            "total_collected": len(self.collected_events),
            "memory_usage_bytes": len(json.dumps(self.collected_events)),
        }

    async def start(self) -> None:
        if self._task and not self._task.done():
            return
        await self.connect()
        self._task = asyncio.create_task(self._subscribe())
        logger.info("ML pipeline started")

    async def stop(self) -> None:
        await self.disconnect()
        logger.info("ML pipeline stopped")


ml_pipeline = MLPipeline()


def save_model(detector: Any, name: str = "anomaly_detector") -> str:
    path = MODEL_DIR / f"{name}.pkl"
    data = {
        "models": detector.models,
        "scalers": detector.scalers,
        "pca": detector.pca,
        "baselines": detector.baselines,
        "feature_importance": detector.feature_importance,
        "contamination": detector.contamination,
        "n_estimators": detector.n_estimators,
    }
    dump(data, path)
    logger.info("Model saved to %s", path)
    return str(path)


def load_model(detector: Any, name: str = "anomaly_detector") -> bool:
    path = MODEL_DIR / f"{name}.pkl"
    if not path.exists():
        logger.warning("No saved model at %s", path)
        return False
    try:
        data = load(path)
        detector.models = data["models"]
        detector.scalers = data["scalers"]
        detector.pca = data.get("pca", {})
        detector.baselines = data["baselines"]
        detector.feature_importance = data.get("feature_importance", {})
        detector.contamination = data["contamination"]
        detector.n_estimators = data["n_estimators"]
        logger.info("Model loaded from %s", path)
        return True
    except Exception as e:
        logger.error("Failed to load model: %s", e)
        return False


def list_saved_models() -> list[dict]:
    models = []
    for p in MODEL_DIR.glob("*.pkl"):
        data = load(p)
        models.append(
            {
                "name": p.stem,
                "path": str(p),
                "size_bytes": p.stat().st_size,
                "models_loaded": list(data.get("models", {}).keys()),
                "samples_trained": {
                    k: v.get("samples_trained", 0) for k, v in data.get("baselines", {}).items()
                },
            }
        )
    return models


def delete_model(name: str = "anomaly_detector") -> bool:
    path = MODEL_DIR / f"{name}.pkl"
    if path.exists():
        path.unlink()
        logger.info("Deleted model %s", path)
        return True
    return False
