# PulseOps AI

**AI-Powered API Security, Observability & Autonomous Threat Intelligence Platform**

> **Monitor · Protect · Detect · Investigate · Respond**  
> Built for **Day 04 — 30 Days, 30 GitHub Repositories Challenge**

PulseOps AI combines real-time API availability monitoring, hybrid ML + behavioral bot identification, OWASP API security threat detection, encrypted database protection with tamper-evident SHA-256 audit chaining, predictive latency drift forecasting, and a 6-agent AI incident investigation pipeline governed by a human-in-the-loop mitigation policy gate.

---

## Core Capabilities

| Module | What It Implements |
|---|---|
| **Intelligent API Monitoring** | Async `httpx` health probes, TLS verification enforced, SSRF protection (blocks loopback/private/metadata IPs), bounded retries with exponential backoff, circuit breaker (`closed` → `open` → `half_open`), SLI/SLO uptime, P50/P95/P99 latency. |
| **Bot Intelligence Classifier** | Hybrid heuristic + Scikit-learn `IsolationForest` classifier distinguishing `legitimate_human`, `legitimate_automation` (Googlebot, Prometheus, webhooks, verified API keys), `suspicious_bot`, and `malicious_bot` (credential stuffing, aggressive scraping, scanners). |
| **Cybersecurity Threat Engine** | Evidence-backed rule engine (`THR-SQLI-001` to `THR-DDOS-102`) with CWE & OWASP API Top 10 mappings, double-URL decoding, brute-force and surge detection, and multi-signal threat scoring. |
| **Database Security & Audit Chain** | SQLAlchemy 2.0 parameterized ORM (PostgreSQL primary + SQLite WAL fallback), Fernet (`AES-128-CBC + HMAC-SHA256`) encryption at rest for API credentials, bcrypt password hashing, JWT + SHA-256-hashed API key RBAC (`viewer`/`analyst`/`admin`), DB anomaly scoring (mass export, privilege escalation, off-hours spikes), and a verifiable **SHA-256 tamper-evident audit hash chain**. |
| **6-Agent AI Investigation** | Specialized pipeline: Threat Detection Agent → Bot Intelligence Agent → API Reliability Agent → Database Security Agent → Root Cause Synthesis Agent (optional Gemini REST API with `x-goog-api-key` header, nonce-delimited prompt-injection defense, secret redaction & Pydantic validation; deterministic evidence-backed fallback when unset) → Incident Response Policy Agent. |
| **Controlled Mitigation Policy Gate** | AI agents **never** execute destructive actions autonomously. Proposed mitigations (`rate_limit_ip`, `block_ip`, `quarantine_token`, `enable_circuit_breaker`, `alert_oncall`) enter `pending_approval`, require analyst/admin review, record full audit links, and support rollback. |
| **Predictive Intelligence** | Least-squares latency slope forecasting, z-score anomaly detection, and SLA breach prediction. |
| **Real-Time Alerting & Notifications** | Encrypted Slack, Discord, generic HTTPS webhook (SSRF-guarded), and email log channels with severity routing, deduplication cooldown suppression, escalation tiers (L1–L3), test dispatch, and delivery history. |
| **Live SSE Event Stream** | Thread-safe async Server-Sent Events bus (`/api/v1/stream/events`) pushing live traffic telemetry, incidents, and alert deliveries into the dashboard with a Live/Pause toggle and event ticker. |
| **Identity, MFA & Sessions** | RFC 6238 TOTP multi-factor authentication (Fernet-encrypted secrets + 6 one-time SHA-256 recovery backup codes), active session/device tracking with immediate JWT revocation, OAuth2/SSO provider readiness, and scoped API key management UI. |
| **Historical Reliability Reports** | 7/30/90-day uptime heatmap grid, SLA/SLO error-budget compliance table, MTTD/MTTR trend charts, and CSV + printable HTML/PDF executive report exports. |
| **SOC & Reliability Dashboard** | React 19, TypeScript, Tailwind CSS v4, Recharts, and Lucide Icons workbench with live telemetry charts, interactive attack/bot simulator, live payload classifier sandbox, incident timelines, agent traces, approval queue, and audit chain verifier. |

---

## Project Structure

```
PulseOps-AI/
├── backend/
│   ├── main.py                         # FastAPI app, security headers, rate limiter, lifespan scheduler
│   ├── app/
│   │   ├── api/                        # routes.py, schemas.py, deps.py (JWT/API-key RBAC)
│   │   ├── core/                       # config.py, security.py (bcrypt/JWT/Fernet/hash), cache.py (Redis/mem), logging.py
│   │   ├── db/                         # database.py, models.py, repository.py (audit chain)
│   │   ├── services/
│   │   │   ├── monitoring_engine.py    # SSRF-guarded probes, retries, circuit breaker, percentiles
│   │   │   ├── threat_detector.py      # OWASP API security rules & evidence scoring
│   │   │   ├── bot_detector.py         # Hybrid ML (IsolationForest) + behavioral classifier
│   │   │   ├── db_security_monitor.py  # DB anomaly detection & security posture
│   │   │   ├── predictive_engine.py    # Latency drift slope & z-score forecasting
│   │   │   ├── incident_manager.py     # Deduplication, lifecycle, MTTD/MTTR KPIs
│   │   │   ├── agentic_orchestrator.py # 6-agent investigation pipeline + Gemini defense
│   │   │   ├── policy_engine.py        # Human-in-the-loop approval & rollback gate
│   │   │   └── simulator.py            # Demo seeding & live attack/bot scenarios
│   │   └── workers/scheduler.py        # Fault-isolated background monitoring loop
│   └── tests/                          # Pytest unit & end-to-end integration tests
├── frontend/                           # React 19 + TypeScript + Tailwind CSS v4 + Recharts
├── docker/nginx.conf
├── docs/                               # ARCHITECTURE.md, SECURITY.md
├── Dockerfile.backend
├── Dockerfile.frontend
├── docker-compose.yml                  # PostgreSQL 16 + Redis 7 + Backend + Frontend
├── .github/workflows/ci.yml            # Pytest + Frontend typecheck & build
├── requirements.txt
└── .env.example
```

---

## Quick Start (Local, Zero-Infra)

### 1. Backend (FastAPI + SQLite WAL + in-memory cache fallback)

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --app-dir backend --reload --port 8000
```

Interactive OpenAPI docs: `http://localhost:8000/docs`

### 2. Frontend (React + TypeScript + Tailwind CSS)

```bash
cd frontend
npm install
npm run dev
```

Dashboard: `http://localhost:5173`

Demo RBAC accounts (seeded automatically when `SEED_DEMO_DATA=true`):
- **Admin:** `admin@pulseops.dev` / `PulseOps!Admin2026`
- **SOC Analyst:** `analyst@pulseops.dev` / `PulseOps!Analyst2026`

### 3. Full Production Stack (Docker Compose)

```bash
cp .env.example .env
docker compose up --build
```

Runs **PostgreSQL 16**, **Redis 7**, **FastAPI Backend** (`:8000`), and **React/Nginx Frontend** (`:3000`).

---

## Running Tests & Build Checks

```bash
# Backend unit & integration tests
pytest -v

# Frontend TypeScript check & production build
cd frontend && npm run build
```

---

## Security Notes

See [docs/SECURITY.md](docs/SECURITY.md) for threat model details, SSRF controls, encryption-at-rest key management, prompt-injection mitigations, and human-in-the-loop agent governance.

---

### Development Approach

Built through manual coding with AI assistance, focusing on understanding core concepts, designing scalable architecture, writing maintainable code, and validating functionality through automated testing.

