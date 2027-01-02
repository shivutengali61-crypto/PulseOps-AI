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
| **Bot Intelligence Classifier** | Hybrid heuristic + Scikit-learn `IsolationForest` (**trained on synthetic uniform baseline samples, not real production traffic logs**) distinguishing `legitimate_human`, `legitimate_automation` (Googlebot, Prometheus, webhooks, verified API keys), `suspicious_bot`, and `malicious_bot`. |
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

## Model & Data Caveats

- **Bot-detection ML model (`backend/app/services/bot_detector.py`):** The `IsolationForest` anomaly detector is fitted at startup on **180 synthetic uniform baseline samples** generated with `numpy.random.default_rng(42)` (not real-world production traffic logs). For production use, retrain it on labeled/historical traffic from your own services.
- **Demo seeding:** `SEED_DEMO_DATA` is **`false` by default** and no default passwords are hardcoded in the repository. If you enable `SEED_DEMO_DATA=true` locally to populate sample endpoints, traffic, incidents, and alert channels, you must supply your own `DEMO_ADMIN_EMAIL` / `DEMO_ADMIN_PASSWORD` (and optional analyst) values in `.env`. Never reuse local demo credentials on a deployed copy.

---

## Project Structure

```
PulseOps-AI/
├── backend/
│   ├── main.py                         # FastAPI app, security headers, rate limiter, lifespan scheduler
│   ├── app/
│   │   ├── api/                        # routes.py, schemas.py, deps.py (JWT/API-key RBAC)
│   │   ├── core/                       # config.py, security.py (bcrypt/JWT/Fernet/hash), cache.py (Redis/mem), logging.py, events.py
│   │   ├── db/                         # database.py, models.py, repository.py (audit chain)
│   │   ├── services/
│   │   │   ├── monitoring_engine.py    # SSRF-guarded probes, retries, circuit breaker, percentiles
│   │   │   ├── threat_detector.py      # OWASP API security rules & evidence scoring
│   │   │   ├── bot_detector.py         # Hybrid ML (synthetic baseline IsolationForest) + behavioral classifier
│   │   │   ├── db_security_monitor.py  # DB anomaly detection & security posture
│   │   │   ├── predictive_engine.py    # Latency drift slope & z-score forecasting
│   │   │   ├── incident_manager.py     # Deduplication, lifecycle, MTTD/MTTR KPIs
│   │   │   ├── alerting_engine.py      # Slack/Discord/Webhook/Email alerts, dedup & escalation
│   │   │   ├── reporting_service.py    # Uptime heatmaps, SLA/SLO reports, CSV/HTML exports
│   │   │   ├── agentic_orchestrator.py # 6-agent investigation pipeline + Gemini defense
│   │   │   ├── policy_engine.py        # Human-in-the-loop approval & rollback gate
│   │   │   └── simulator.py            # Opt-in demo seeding & live attack/bot scenarios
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
cp .env.example .env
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

### 3. Authentication & Optional Local Sample Data

By default, no accounts or sample telemetry are seeded (`SEED_DEMO_DATA=false`). Either:
- Sign up for a read-only `viewer` account via the UI or `POST /api/v1/auth/register`,
- Configure optional **Google / GitHub OAuth 2.0 (PKCE S256)** by setting `GOOGLE_OAUTH_CLIENT_ID` / `GOOGLE_OAUTH_CLIENT_SECRET` or `GITHUB_OAUTH_CLIENT_ID` / `GITHUB_OAUTH_CLIENT_SECRET` in `.env` (callback URL: `<OAUTH_REDIRECT_BASE_URL>/api/v1/auth/oauth/<provider>/callback`; new accounts default to `viewer`), **or**
- For local exploration only, set `SEED_DEMO_DATA=true` along with strong unique `DEMO_ADMIN_EMAIL` and `DEMO_ADMIN_PASSWORD` values in `.env`. Never use those credentials on a deployed instance.

### 4. Full Production Stack (Docker Compose)

```bash
cp .env.example .env
# Set strong JWT_SECRET_KEY, DATA_ENCRYPTION_KEY, and POSTGRES_PASSWORD in .env
docker compose up --build
```

Runs **PostgreSQL 16**, **Redis 7**, **FastAPI Backend** (`:8000`), and **React/Nginx Frontend** (`:3000`).

---

## Running Tests & Build Checks

```bash
# Backend unit & integration tests (uses ephemeral generated test credentials)
pytest -v

# Frontend TypeScript check & production build
cd frontend && npm run build
```

---

## Security Notes

See [docs/SECURITY.md](docs/SECURITY.md) for threat model details, SSRF controls, encryption-at-rest key management, prompt-injection mitigations, and human-in-the-loop agent governance.

---

### Development Approach

Built with an AI coding agent; I am actively reviewing, testing, and studying each module to understand the underlying architecture, HTTP/observability fundamentals, and security trade-offs.

