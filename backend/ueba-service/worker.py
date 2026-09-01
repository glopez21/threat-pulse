"""
UEBA scoring worker.

Periodically computes per-entity behavior features across each axis
(auth / network / data / process), scores them with the ensemble anomaly
model and the rule engine, persists UserScore rows, and raises UebaAlerts
(plus publishes to the ueba:alerts Redis channel) when behavior looks
anomalous.

Runs as a background asyncio task started from the FastAPI lifespan.
"""

import asyncio
import logging
import time
from datetime import datetime, timezone
from typing import Dict, List, Tuple

from sqlalchemy import func, select

from alerting.publisher import AlertPublisher
from config import settings
from db.database import async_session_factory
from db.models import AuthEvent, DataEvent, NetEvent, ProcEvent, UebaAlert, UserScore
from features.auth_features import AuthFeatureEngine
from features.data_features import DataFeatureEngine
from features.net_features import NetFeatureEngine
from features.proc_features import ProcessFeatureEngine
from models.ensemble import EnsembleScorer
from rules.engine import RuleEngine

logger = logging.getLogger(__name__)


def _severity_for(score: float) -> str:
    if score >= 0.8:
        return "critical"
    if score >= 0.6:
        return "high"
    if score >= 0.3:
        return "medium"
    return "low"


SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class UebaScoringWorker:
    def __init__(self, interval_seconds: int = 60, window_hours: int = 1):
        self.interval_seconds = interval_seconds
        self.window_hours = window_hours
        self.rule_engine = RuleEngine()
        self.auth_features = AuthFeatureEngine()
        self.net_features = NetFeatureEngine()
        self.data_features = DataFeatureEngine()
        self.proc_features = ProcessFeatureEngine()
        # per (axis, entity) ensemble scorers so baselines form independently
        self.scorers: Dict[str, EnsembleScorer] = {}
        self.history: Dict[str, List[Dict[str, float]]] = {}
        # last raised alert per (axis|entity|rule): (unix_ts, severity_rank)
        self._last_alert: Dict[str, Tuple[int, int]] = {}
        self._task: asyncio.Task | None = None

    async def _discover_entities(self) -> Dict[str, List[str]]:
        async with async_session_factory() as session:
            auth_ids = (await session.execute(select(AuthEvent.user_id).distinct())).scalars().all()
            net_ids = (await session.execute(select(NetEvent.host_id).distinct())).scalars().all()
            data_ids = (await session.execute(select(DataEvent.user_id).distinct())).scalars().all()
            proc_ids = (await session.execute(select(ProcEvent.host_id).distinct())).scalars().all()
        return {
            "auth": [u for u in auth_ids if u],
            "network": [h for h in net_ids if h],
            "data": [u for u in data_ids if u],
            "process": [h for h in proc_ids if h],
        }

    def _axis_engine(self, axis: str, entity: str):
        if axis == "auth":
            return (self.auth_features, entity)
        if axis == "network":
            return (self.net_features, entity)
        if axis == "data":
            return (self.data_features, entity)
        if axis == "process":
            return (self.proc_features, entity)
        return (None, None)

    async def _score_axis(self, axis: str, entity: str, features: Dict[str, float]) -> float:
        key = f"{axis}:{entity}"
        self.history.setdefault(key, []).append(features)
        if len(self.history[key]) > 200:
            self.history[key] = self.history[key][-200:]

        scorer = self.scorers.get(key)
        if scorer is None:
            scorer = EnsembleScorer()
            self.scorers[key] = scorer

        # Train on accumulated history once we have a few samples.
        if len(self.history[key]) >= 5 and scorer.feature_names == []:
            try:
                await scorer.train(self.history[key])
            except Exception as e:
                logger.warning("UEBA training failed for %s: %s", key, e)
        if scorer.feature_names:
            try:
                result = await scorer.predict(features)
                return float(result.get("overall", 0.0))
            except Exception as e:
                logger.warning("UEBA predict failed for %s: %s", key, e)
        return 0.0

    async def process_axis(self, axis: str, entities: List[str]) -> None:
        async with async_session_factory() as session:
            for entity in entities:
                engine, arg = self._axis_engine(axis, entity)
                if engine is None:
                    continue
                features = await engine.compute_features(arg, self.window_hours)
                stat_score = await self._score_axis(axis, entity, features)

                rule_results = self.rule_engine.evaluate_all(features, axis=axis)
                rule_score = max((r.get("score", 0.0) for r in rule_results), default=0.0)
                rule_sev = ""
                for r in rule_results:
                    rule_sev = max([rule_sev, r.get("severity", "")], key=lambda s: {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(s, 0))

                score = max(stat_score, rule_score)

                row = UserScore(
                    user_id=entity,
                    axis=axis,
                    timestamp=datetime.now(timezone.utc),
                    score=round(score, 4),
                    features=features,
                    model_version="ensemble-v1",
                )
                session.add(row)

                if score >= settings.SCORE_THRESHOLD_LOW or rule_results:
                    severity = _severity_for(score)
                    rule_name = rule_results[0]["rule"] if rule_results else ""
                    title = rule_name.replace("_", " ").title() if rule_results else f"UEBA anomaly detected"
                    detail = rule_results[0].get("recommended_action", "") if rule_results else ""
                    new_rank = SEVERITY_RANK.get(severity, 0)

                    alert_key = f"{axis}|{entity}|{rule_name or 'ensemble'}"
                    now = int(time.time())
                    last_ts, last_rank = self._last_alert.get(alert_key, (0, 0))
                    cooled_down = (now - last_ts) >= settings.ALERT_MIN_INTERVAL_SECONDS
                    escalated = new_rank > last_rank

                    if not (cooled_down or escalated):
                        logger.debug(
                            "Suppressing duplicate UEBA alert %s on %s user=%s (last %ss ago)",
                            severity, axis, entity, now - last_ts,
                        )
                    else:
                        self._last_alert[alert_key] = (now, max(new_rank, last_rank))
                        alert = UebaAlert(
                            user_id=entity,
                            timestamp=datetime.now(timezone.utc),
                            score=round(score, 4),
                            severity=severity,
                            title=title,
                            detail=detail,
                            evidence=features,
                            recommended_action=rule_results[0].get("recommended_action", "") if rule_results else "",
                            status="open",
                            rule_name=rule_name,
                            axis=axis,
                        )
                        session.add(alert)
                        attacker_ip = None
                        if axis == "auth" and isinstance(engine, AuthFeatureEngine):
                            try:
                                attacker_ip = await engine.attacker_ip(arg, self.window_hours)
                            except Exception as e:
                                logger.debug("attacker_ip lookup failed: %s", e)
                        await AlertPublisher.publish(
                            user_id=entity,
                            score=round(score, 4),
                            severity=severity,
                            title=title,
                            detail=detail,
                            evidence=list(features.items()),
                            recommended_action=alert.recommended_action,
                            rule_name=rule_name,
                            axis=axis,
                            source_ip=attacker_ip,
                        )
                        logger.info("UEBA alert: %s on %s user=%s score=%.3f", severity, axis, entity, score)
            await session.commit()

    async def run_once(self) -> None:
        entities = await self._discover_entities()
        for axis in ("auth", "network", "data", "process"):
            try:
                await self.process_axis(axis, entities[axis])
            except Exception as e:
                logger.error("UEBA error processing axis %s: %s", axis, e)

    async def run_loop(self) -> None:
        logger.info("UEBA scoring worker started (interval=%ss)", self.interval_seconds)
        while True:
            try:
                await self.run_once()
            except Exception as e:
                logger.error("UEBA worker cycle error: %s", e)
            await asyncio.sleep(self.interval_seconds)

    async def start(self) -> None:
        if self._task and not self._task.done():
            return
        self._task = asyncio.create_task(self.run_loop())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass


ueba_worker = UebaScoringWorker()
