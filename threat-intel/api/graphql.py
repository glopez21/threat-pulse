from typing import Optional, List
from dataclasses import dataclass
from datetime import datetime
import hashlib
import time


@dataclass
class GraphQLConfig:
    enabled: bool = True
    introspection_enabled: bool = True
    playground_enabled: bool = True


class RateLimiter:
    def __init__(self, requests_per_minute: int = 60, burst: int = 10):
        self.requests_per_minute = requests_per_minute
        self.burst = burst
        self._storage: dict[str, list[float]] = {}

    def _get_key(self, identifier: str, endpoint: str) -> str:
        return hashlib.sha256(f"{identifier}:{endpoint}".encode()).hexdigest()

    def check(self, identifier: str, endpoint: str = "default") -> tuple[bool, int]:
        key = self._get_key(identifier, endpoint)
        now = time.time()
        window_start = now - 60

        if key not in self._storage:
            self._storage[key] = []

        self._storage[key] = [t for t in self._storage[key] if t > window_start]

        if len(self._storage[key]) >= self.requests_per_minute:
            return False, self.requests_per_minute - len(self._storage[key])

        if len(self._storage[key]) >= self.burst:
            oldest_in_window = self._storage[key][0]
            wait_time = int(oldest_in_window + 1 - now)
            if wait_time > 0:
                return False, wait_time

        self._storage[key].append(now)
        return True, self.requests_per_minute - len(self._storage[key])

    def reset(self, identifier: str, endpoint: str = "default"):
        key = self._get_key(identifier, endpoint)
        if key in self._storage:
            del self._storage[key]


class WebhookManager:
    def __init__(self):
        self._webhooks: dict[str, dict] = {}

    def register(
        self,
        name: str,
        url: str,
        events: List[str],
        secret: Optional[str] = None,
        enabled: bool = True,
    ) -> dict:
        webhook = {
            "id": len(self._webhooks) + 1,
            "name": name,
            "url": url,
            "events": events,
            "secret": secret,
            "enabled": enabled,
            "created_at": datetime.now().isoformat(),
        }
        self._webhooks[name] = webhook
        return webhook

    def unregister(self, name: str) -> bool:
        if name in self._webhooks:
            del self._webhooks[name]
            return True
        return False

    def get(self, name: str) -> Optional[dict]:
        return self._webhooks.get(name)

    def list_all(self) -> List[dict]:
        return list(self._webhooks.values())

    def for_event(self, event: str) -> List[dict]:
        return [w for w in self._webhooks.values() if event in w["events"] and w["enabled"]]


rate_limiter = RateLimiter()
webhook_manager = WebhookManager()


def create_rate_limiter(requests_per_minute: int = 60, burst: int = 10) -> RateLimiter:
    return RateLimiter(requests_per_minute, burst)


def create_webhook_manager() -> WebhookManager:
    return WebhookManager()


rate_limiter_instance = RateLimiter(
    requests_per_minute=int(__import__("os").getenv("RATE_LIMIT", "60")),
    burst=int(__import__("os").getenv("RATE_BURST", "10")),
)
)