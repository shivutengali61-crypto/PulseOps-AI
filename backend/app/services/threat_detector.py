"""Evidence-backed API Cybersecurity & Threat Detection Rule Engine."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote


@dataclass(frozen=True)
class ThreatRule:
    rule_id: str
    category: str
    title: str
    severity: str
    score: float
    cwe: str
    owasp: str
    pattern: re.Pattern[str]


THREAT_RULES: tuple[ThreatRule, ...] = (
    ThreatRule(
        rule_id="THR-SQLI-001",
        category="sqli",
        title="SQL Injection Pattern Detected",
        severity="critical",
        score=92.0,
        cwe="CWE-89",
        owasp="API8:2023 Security Misconfiguration",
        pattern=re.compile(
            r"(\bunion\s+(all\s+)?select\b|\bor\s+1\s*=\s*1\b|\band\s+1\s*=\s*1\b|;\s*(drop|delete|insert|update|alter)\s+|'\s*or\s*'|--\s*$|/\*.*?\*/|sleep\s*\(\s*\d+|benchmark\s*\()",
            re.IGNORECASE,
        ),
    ),
    ThreatRule(
        rule_id="THR-XSS-002",
        category="xss",
        title="Cross-Site Scripting (XSS) Payload",
        severity="high",
        score=78.0,
        cwe="CWE-79",
        owasp="API8:2023 Injection",
        pattern=re.compile(
            r"(<\s*script\b|javascript\s*:|onerror\s*=|onload\s*=|onmouseover\s*=|document\.cookie|eval\s*\()",
            re.IGNORECASE,
        ),
    ),
    ThreatRule(
        rule_id="THR-PATH-003",
        category="path_traversal",
        title="Path Traversal / LFI Attempt",
        severity="high",
        score=82.0,
        cwe="CWE-22",
        owasp="API1:2023 BOLA / Traversal",
        pattern=re.compile(
            r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|/proc/self)",
            re.IGNORECASE,
        ),
    ),
    ThreatRule(
        rule_id="THR-CMD-004",
        category="cmd_injection",
        title="OS Command Injection Attempt",
        severity="critical",
        score=95.0,
        cwe="CWE-78",
        owasp="API8:2023 Injection",
        pattern=re.compile(
            r"(;\s*(cat|ls|id|whoami|curl|wget|nc|bash|sh|chmod|rm)\b|\|\s*(bash|sh|nc|cat)\b|\$\([^)]+\)|`[^`]+`)",
            re.IGNORECASE,
        ),
    ),
    ThreatRule(
        rule_id="THR-SSRF-005",
        category="ssrf",
        title="Server-Side Request Forgery (SSRF) Probe",
        severity="critical",
        score=90.0,
        cwe="CWE-918",
        owasp="API7:2023 SSRF",
        pattern=re.compile(
            r"(169\.254\.169\.254|metadata\.google\.internal|http://127\.0\.0\.1|http://localhost|file:///|gopher://)",
            re.IGNORECASE,
        ),
    ),
    ThreatRule(
        rule_id="THR-SSTI-006",
        category="injection",
        title="Template Injection (SSTI) Probe",
        severity="high",
        score=80.0,
        cwe="CWE-1336",
        owasp="API8:2023 Injection",
        pattern=re.compile(r"(\{\{[^}]*(__class__|__mro__|config|self)[^}]*\}\}|\$\{[^}]*7\*7[^}]*\})", re.IGNORECASE),
    ),
    ThreatRule(
        rule_id="THR-SCAN-007",
        category="reconnaissance",
        title="Sensitive File / Admin Endpoint Probe",
        severity="medium",
        score=58.0,
        cwe="CWE-200",
        owasp="API9:2023 Improper Inventory",
        pattern=re.compile(r"(/\.env|/\.git/|/wp-admin|/phpmyadmin|/actuator/env|/server-status|/backup\.sql)", re.IGNORECASE),
    ),
)


def inspect_request_for_threats(
    *,
    path: str,
    payload: str = "",
    user_agent: str = "",
    method: str = "GET",
    status_code: int = 200,
    failed_auth_count_1m: int = 0,
    requests_per_min: int = 0,
) -> dict[str, Any]:
    """Inspect an HTTP request with URL-decoding and behavioral signals, returning structured evidence."""
    decoded_surface = unquote(unquote(f"{path} {payload} {user_agent}"))
    matches: list[dict[str, Any]] = []
    max_score = 0.0

    for rule in THREAT_RULES:
        found = rule.pattern.search(decoded_surface)
        if found:
            snippet = found.group(0)[:120]
            matches.append(
                {
                    "rule_id": rule.rule_id,
                    "category": rule.category,
                    "title": rule.title,
                    "severity": rule.severity,
                    "score": rule.score,
                    "cwe": rule.cwe,
                    "owasp": rule.owasp,
                    "matched_evidence": snippet,
                }
            )
            max_score = max(max_score, rule.score)

    # Behavioral: brute-force credential stuffing
    if failed_auth_count_1m >= 12 or ("/login" in path.lower() and status_code in {401, 403} and failed_auth_count_1m >= 6):
        score = min(94.0, 60.0 + failed_auth_count_1m * 1.5)
        matches.append(
            {
                "rule_id": "THR-BRUTE-101",
                "category": "brute_force",
                "title": "Brute-Force / Credential Stuffing Signal",
                "severity": "critical" if failed_auth_count_1m >= 20 else "high",
                "score": round(score, 1),
                "cwe": "CWE-307",
                "owasp": "API2:2023 Broken Authentication",
                "matched_evidence": f"{failed_auth_count_1m} failed auth attempts in 60s on {path}",
            }
        )
        max_score = max(max_score, score)

    # Behavioral: DDoS / API abuse burst
    if requests_per_min >= 180:
        score = min(96.0, 55.0 + (requests_per_min - 180) * 0.15)
        matches.append(
            {
                "rule_id": "THR-DDOS-102",
                "category": "ddos",
                "title": "Abnormal Traffic Surge / API Abuse",
                "severity": "critical" if requests_per_min >= 350 else "high",
                "score": round(score, 1),
                "cwe": "CWE-770",
                "owasp": "API4:2023 Unrestricted Resource Consumption",
                "matched_evidence": f"{requests_per_min} req/min from single source IP",
            }
        )
        max_score = max(max_score, score)

    # Multi-signal correlation bonus (capped at 100)
    combined_score = min(100.0, max_score + max(0, len(matches) - 1) * 6.0)
    severity = "none"
    if combined_score >= 85:
        severity = "critical"
    elif combined_score >= 65:
        severity = "high"
    elif combined_score >= 40:
        severity = "medium"
    elif combined_score > 0:
        severity = "low"

    return {
        "threat_score": round(combined_score, 1),
        "severity": severity,
        "labels": [m["category"] for m in matches],
        "matches": matches,
        "method": method.upper(),
    }
