"""Hybrid Behavioral + ML (IsolationForest) Bot Detection & Traffic Classification Engine.

Categories:
- legitimate_human: Standard browser/mobile traffic with normal cadence
- legitimate_automation: Authorized crawlers, webhooks, health checks, SDK integrations
- suspicious_bot: Automated/headless/high-rate patterns lacking malicious exploit payloads
- malicious_bot: Credential stuffing, aggressive scraping, exploit probes, abusive bursts
"""

from __future__ import annotations

import re
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

from app.services.crawler_verify import claimed_crawler, verify_crawler

_GOOD_BOT_UA = re.compile(
    r"(googlebot|bingbot|duckduckbot|slackbot|stripe-webhook|github-hookshot|prometheus|datadog|uptime|pulseops-ai-monitor|pingdom)",
    re.IGNORECASE,
)
_HEADLESS_OR_SCRIPT_UA = re.compile(
    r"(headlesschrome|phantomjs|selenium|puppeteer|playwright|scrapy|python-requests|go-http-client|curl/|wget/|libwww-perl|nikto|sqlmap|nmap|masscan)",
    re.IGNORECASE,
)
_BROWSER_UA = re.compile(r"(mozilla/5\.0.*?(chrome|safari|firefox|edg))", re.IGNORECASE)
_ATTACK_TOOL_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|acunetix|burp|dirbuster|gobuster|wpscan)", re.IGNORECASE)


class BotIntelligenceClassifier:
    """Combines transparent heuristic signals with an IsolationForest anomaly score.

    Note: The IsolationForest is fitted on synthetic uniform baseline samples
    representing normal human/API cadence rather than production traffic logs.
    """

    def __init__(self) -> None:
        # Synthetic baseline manifold representing normal human/API cadence (not real traffic logs).
        # Features: [req_per_min, unique_paths_per_min, auth_fail_ratio, avg_interval_ms_inv, payload_risk]
        rng = np.random.default_rng(42)
        human_baseline = np.column_stack(
            [
                rng.uniform(1, 35, 180),        # req/min
                rng.uniform(1, 10, 180),        # unique paths/min
                rng.uniform(0.0, 0.08, 180),    # auth fail ratio
                rng.uniform(0.0005, 0.02, 180), # cadence regularity inverse
                rng.uniform(0.0, 5.0, 180),     # threat score
            ]
        )
        self._model = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=42,
        )
        self._model.fit(human_baseline)

    def classify(
        self,
        *,
        user_agent: str,
        path: str,
        requests_per_min: int = 12,
        unique_paths_per_min: int = 3,
        auth_fail_ratio: float = 0.0,
        avg_interval_ms: float = 1200.0,
        threat_score: float = 0.0,
        has_authorized_api_key: bool = False,
        source_ip: str | None = None,
        crawler_verified: bool | None = None,
    ) -> dict[str, Any]:
        ua = (user_agent or "").strip()
        signals: list[str] = []
        risk = 0.0

        # A Googlebot/Bingbot name is only a claim until DNS confirms the source IP.
        crawler = claimed_crawler(ua)
        if crawler and not has_authorized_api_key:
            is_verified = (
                crawler_verified
                if crawler_verified is not None
                else bool(source_ip and verify_crawler(crawler, source_ip))
            )
            impersonation = not is_verified
        else:
            impersonation = False
        if impersonation:
            signals.append(f"unverified_{crawler}_claim")
            risk += 40

        # 1. Legitimate verified automation check (never blindly block good bots!)
        if not impersonation and (_GOOD_BOT_UA.search(ua) or has_authorized_api_key) and threat_score < 20 and auth_fail_ratio < 0.2 and requests_per_min < 240:
            signals.append("authorized_integration_or_known_crawler" if not has_authorized_api_key else "verified_api_key")
            return {
                "bot_class": "legitimate_automation",
                "bot_risk_score": round(min(22.0, 8.0 + requests_per_min * 0.05), 1),
                "confidence": 0.91,
                "ml_anomaly_score": 0.12,
                "signals": signals,
                "recommendation": "allow_and_observe",
            }

        # 2. Signal extraction
        if not ua:
            risk += 24
            signals.append("missing_user_agent")
        elif _ATTACK_TOOL_UA.search(ua):
            risk += 62
            signals.append("security_scanner_user_agent")
        elif _HEADLESS_OR_SCRIPT_UA.search(ua):
            risk += 30
            signals.append("automation_or_headless_ua")
        elif _BROWSER_UA.search(ua):
            risk -= 8
            signals.append("standard_browser_signature")

        if requests_per_min >= 180:
            risk += 38
            signals.append(f"extreme_request_velocity_{requests_per_min}rpm")
        elif requests_per_min >= 75:
            risk += 22
            signals.append(f"elevated_request_velocity_{requests_per_min}rpm")

        if avg_interval_ms < 120:
            risk += 22
            signals.append("machine_speed_cadence")
        elif avg_interval_ms < 350:
            risk += 10
            signals.append("rapid_inter_request_timing")

        if unique_paths_per_min >= 25:
            risk += 24
            signals.append("possible_scraping_enumeration")

        if auth_fail_ratio >= 0.5 and ("login" in path.lower() or "auth" in path.lower() or "token" in path.lower()):
            risk += 36
            signals.append("credential_stuffing_behavior")
        elif auth_fail_ratio >= 0.35:
            risk += 18
            signals.append("high_error_or_auth_fail_ratio")

        if threat_score >= 60:
            risk += 35
            signals.append("exploit_payload_correlation")
        elif threat_score >= 30:
            risk += 18
            signals.append("suspicious_payload_correlation")

        # 3. ML anomaly score from IsolationForest
        inv_interval = 1.0 / max(avg_interval_ms, 10.0)
        vec = np.array([[requests_per_min, unique_paths_per_min, auth_fail_ratio, inv_interval, threat_score]])
        raw_df = float(self._model.decision_function(vec)[0])
        # Map negative decision_function values toward higher anomaly score [0, 1]
        ml_anomaly = round(float(np.clip(0.5 - raw_df * 2.2, 0.0, 1.0)), 3)
        if ml_anomaly >= 0.72:
            risk += 18
            signals.append(f"ml_isolation_forest_outlier_{ml_anomaly}")

        final_risk = round(max(0.0, min(100.0, risk)), 1)

        if final_risk >= 68:
            bot_class = "malicious_bot"
            recommendation = "propose_rate_limit_or_block"
            confidence = min(0.97, 0.76 + (final_risk - 68) * 0.006)
        elif final_risk >= 36:
            bot_class = "suspicious_bot"
            recommendation = "challenge_and_monitor"
            confidence = min(0.89, 0.65 + (final_risk - 36) * 0.007)
        else:
            bot_class = "legitimate_human"
            recommendation = "allow"
            confidence = min(0.95, 0.74 + (36 - final_risk) * 0.005)
            if not signals:
                signals.append("normal_behavioral_baseline")

        return {
            "bot_class": bot_class,
            "bot_risk_score": final_risk,
            "confidence": round(confidence, 2),
            "ml_anomaly_score": ml_anomaly,
            "signals": signals,
            "recommendation": recommendation,
        }


bot_classifier = BotIntelligenceClassifier()
