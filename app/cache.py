"""Redis cache and token blocklist.

If Redis is not configured (unit tests), an in-memory dict is used instead.
"""
import json
import logging
import time

import redis

log = logging.getLogger(__name__)

_client = None
_memory: dict[str, tuple[float, str]] = {}
_ttl_default = 60


def init_app(app) -> None:
    global _client, _ttl_default
    _ttl_default = app.config.get("CACHE_TTL_SECONDS", 60)
    url = app.config.get("REDIS_URL")
    if url:
        _client = redis.Redis.from_url(url, socket_timeout=2, decode_responses=True)
    else:
        _client = None


def _set(key: str, value: str, ttl: int) -> None:
    if _client is not None:
        try:
            _client.setex(key, ttl, value)
            return
        except redis.RedisError as exc:
            log.warning("redis set failed: %s", exc)
    _memory[key] = (time.time() + ttl, value)


def _get(key: str) -> str | None:
    if _client is not None:
        try:
            return _client.get(key)
        except redis.RedisError as exc:
            log.warning("redis get failed: %s", exc)
    item = _memory.get(key)
    if item and item[0] > time.time():
        return item[1]
    _memory.pop(key, None)
    return None


def _delete_prefix(prefix: str) -> None:
    if _client is not None:
        try:
            for key in _client.scan_iter(match=f"{prefix}*", count=100):
                _client.delete(key)
            return
        except redis.RedisError as exc:
            log.warning("redis delete failed: %s", exc)
    for key in [k for k in _memory if k.startswith(prefix)]:
        _memory.pop(key, None)


def get_json(key: str):
    raw = _get(key)
    return json.loads(raw) if raw else None


def set_json(key: str, value, ttl: int | None = None) -> None:
    _set(key, json.dumps(value, default=str), ttl or _ttl_default)


def invalidate_user_orders(user_id: int) -> None:
    _delete_prefix(f"orders:user:{user_id}:")


def revoke_token(jti: str, ttl_seconds: int) -> None:
    _set(f"jwt:revoked:{jti}", "1", ttl_seconds)


def is_token_revoked(jti: str) -> bool:
    return _get(f"jwt:revoked:{jti}") == "1"


def incr_counter(key: str, window_seconds: int) -> int:
    """Fixed-window counter used for rate limiting."""
    if _client is not None:
        try:
            pipe = _client.pipeline()
            pipe.incr(key)
            pipe.expire(key, window_seconds, nx=True)
            return int(pipe.execute()[0])
        except redis.RedisError as exc:
            log.warning("redis incr failed: %s", exc)
    expires, value = _memory.get(key, (time.time() + window_seconds, "0"))
    if expires < time.time():
        expires, value = time.time() + window_seconds, "0"
    new_value = int(value) + 1
    _memory[key] = (expires, str(new_value))
    return new_value


def get_counter(key: str) -> int:
    raw = _get(key)
    try:
        return int(raw) if raw else 0
    except ValueError:
        return 0


def reset_counter(key: str) -> None:
    if _client is not None:
        try:
            _client.delete(key)
            return
        except redis.RedisError as exc:
            log.warning("redis delete failed: %s", exc)
    _memory.pop(key, None)
