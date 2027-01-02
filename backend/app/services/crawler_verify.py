"""Verify crawler identity with reverse DNS plus forward confirmation.

Provides both synchronous (`verify_crawler`) and non-blocking cached async
(`verify_crawler_async`) helpers so FastAPI async routes never stall the event loop.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import threading
import time

_DOMAINS = {
    "googlebot": (".googlebot.com", ".google.com"),
    "bingbot": (".search.msn.com",),
}

_DNS_CACHE_TTL_SECONDS = 600
_DNS_CACHE_MAX_SIZE = 512
_dns_cache_lock = threading.Lock()
_dns_cache: dict[tuple[str, str], tuple[float, bool]] = {}


def claimed_crawler(user_agent: str) -> str | None:
    ua = (user_agent or "").lower()
    return next((name for name in _DOMAINS if name in ua), None)


def clear_dns_cache() -> None:
    with _dns_cache_lock:
        _dns_cache.clear()


def verify_crawler(name: str, ip: str) -> bool:
    """True only if the IP's hostname is in the vendor domain and resolves back to the IP."""
    try:
        address = ipaddress.ip_address(ip)
        host = socket.gethostbyaddr(ip)[0].rstrip(".").lower()
        if not host.endswith(_DOMAINS[name]):
            return False
        return any(ipaddress.ip_address(i[4][0]) == address for i in socket.getaddrinfo(host, None))
    except (OSError, ValueError, KeyError):
        return False


def _verify_crawler_cached(name: str, ip: str) -> bool:
    key = (name, ip)
    now = time.monotonic()
    with _dns_cache_lock:
        cached = _dns_cache.get(key)
        if cached and now < cached[0]:
            return cached[1]

    result = verify_crawler(name, ip)
    with _dns_cache_lock:
        if len(_dns_cache) >= _DNS_CACHE_MAX_SIZE:
            # Drop expired entries first, then oldest if still full
            expired = [k for k, (exp, _) in _dns_cache.items() if now >= exp]
            for k in expired:
                del _dns_cache[k]
            if len(_dns_cache) >= _DNS_CACHE_MAX_SIZE:
                _dns_cache.pop(next(iter(_dns_cache)), None)
        _dns_cache[key] = (now + _DNS_CACHE_TTL_SECONDS, result)
    return result


async def verify_crawler_async(name: str, ip: str) -> bool:
    """Offload blocking reverse/forward DNS verification to a worker thread with TTL caching."""
    return await asyncio.to_thread(_verify_crawler_cached, name, ip)
