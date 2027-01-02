"""Redis cache & sliding-window rate limiter with graceful in-memory fallback."""

from __future__ import annotations

import json
import threading
import time
from collections import defaultdict, deque
from typing import Any

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class CacheService:
    """Provides key-value TTL caching and sliding-window rate limiting."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._memory_store: dict[str, tuple[float, str]] = {}
        self._rate_windows: dict[str, deque[float]] = defaultdict(deque)
        self._redis = None
        self.backend = "memory"
        self._connect()

    def _connect(self) -> None:
        settings = get_settings()
        if not settings.redis_url:
            return
        try:
            import redis

            client = redis.from_url(
                settings.redis_url,
                decode_responses=True,
                socket_connect_timeout=2,
                socket_timeout=2,
            )
            client.ping()
            self._redis = client
            self.backend = "redis"
            logger.info("Connected to Redis cache backend")
        except Exception as exc:
            logger.warning(f"Redis unavailable, falling back to in-memory store: {exc}")
            self._redis = None
            self.backend = "memory"

    def ping(self) -> dict[str, Any]:
        if self._redis is not None:
            try:
                self._redis.ping()
                return {"backend": "redis", "healthy": True}
            except Exception as exc:
                return {"backend": "redis", "healthy": False, "error": str(exc)}
        return {"backend": "memory", "healthy": True}

    def get_json(self, key: str) -> Any | None:
        if self._redis is not None:
            try:
                raw = self._redis.get(key)
                return json.loads(raw) if raw else None
            except Exception:
                pass
        with self._lock:
            entry = self._memory_store.get(key)
            if not entry:
                return None
            expires_at, raw = entry
            if time.monotonic() > expires_at:
                del self._memory_store[key]
                return None
            return json.loads(raw)

    def set_json(self, key: str, value: Any, ttl_seconds: int = 30) -> None:
        raw = json.dumps(value, default=str)
        if self._redis is not None:
            try:
                self._redis.setex(key, ttl_seconds, raw)
                return
            except Exception:
                pass
        with self._lock:
            self._memory_store[key] = (time.monotonic() + ttl_seconds, raw)

    def pop_json(self, key: str) -> Any | None:
        """Read and remove a key atomically so CSRF state values are strictly single-use."""
        if self._redis is not None:
            try:
                if hasattr(self._redis, "getdel"):
                    raw = self._redis.getdel(key)
                else:
                    pipe = self._redis.pipeline()
                    pipe.get(key)
                    pipe.delete(key)
                    raw = pipe.execute()[0]
                return json.loads(raw) if raw else None
            except Exception:
                pass
        with self._lock:
            entry = self._memory_store.pop(key, None)
            if not entry:
                return None
            expires_at, raw = entry
            if time.monotonic() > expires_at:
                return None
            return json.loads(raw)

    def check_rate_limit(self, bucket: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Return (allowed, remaining) for a sliding time window."""
        now = time.time()
        window_start = now - window_seconds

        if self._redis is not None:
            try:
                key = f"rl:{bucket}"
                pipe = self._redis.pipeline()
                pipe.zremrangebyscore(key, 0, window_start)
                pipe.zadd(key, {f"{now}:{time.monotonic_ns()}": now})
                pipe.zcard(key)
                pipe.expire(key, window_seconds + 2)
                results = pipe.execute()
                count = int(results[2])
                allowed = count <= limit
                return allowed, max(0, limit - count)
            except Exception:
                pass

        with self._lock:
            q = self._rate_windows[bucket]
            while q and q[0] < window_start:
                q.popleft()
            if len(q) >= limit:
                return False, 0
            q.append(now)
            return True, max(0, limit - len(q))


cache_service = CacheService()
