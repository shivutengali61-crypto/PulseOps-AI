"""Verify crawler identity with reverse DNS plus forward confirmation."""

from __future__ import annotations

import ipaddress
import socket

_DOMAINS = {
    "googlebot": (".googlebot.com", ".google.com"),
    "bingbot": (".search.msn.com",),
}


def claimed_crawler(user_agent: str) -> str | None:
    ua = (user_agent or "").lower()
    return next((name for name in _DOMAINS if name in ua), None)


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
