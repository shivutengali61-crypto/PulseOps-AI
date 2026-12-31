# PulseOps AI — Architecture Overview

```
External Traffic / Simulators / Probes
                │
                ▼
     FastAPI Gateway & Middleware
  (Request ID, Sliding-Window Rate Limit,
   Security Headers, JWT/API-Key RBAC)
                │
   ┌────────────┼────────────┬─────────────────┐
   ▼            ▼            ▼                 ▼
Monitoring   Bot Intel    Threat Engine    DB Security
 Engine      (ML + Rules) (OWASP Rules)    Monitor
 (SSRF-safe)                               (Anomalies)
   │            │            │                 │
   └────────────┴─────┬──────┴─────────────────┘
                      ▼
        Incident Manager (Dedup + MTTD/MTTR)
                      │
                      ▼
         6-Agent AI Orchestrator
   (Threat → Bot → API → DB → RCA → Response)
                      │
                      ▼
       Policy Gate (Human Approval + Rollback)
                      │
        ┌─────────────┴─────────────┐
        ▼                           ▼
   PostgreSQL / SQLite        Redis / Memory
 (ORM + Fernet + Audit Chain) (Cache + Rate Limits)
```

## Key Engineering Decisions
1. **Zero-Infra Dev, Production-Ready Stack:** PostgreSQL 16 and Redis 7 are primary in `docker-compose.yml`; SQLite WAL and in-memory TTL/sliding-window stores provide instant local startup with zero external services.
2. **Evidence-First AI Agents:** Each specialized agent reads persisted telemetry and attaches concrete `evidence_refs`. Root cause synthesis uses Gemini REST API only when `GEMINI_API_KEY` is configured and gracefully degrades to deterministic synthesis otherwise.
3. **Human-in-the-Loop Safety:** Autonomous agents are restricted to creating `MitigationAction` proposals in `pending_approval`. Analysts/admins approve, reject, or roll back actions with every decision recorded in the SHA-256 hash-chained audit ledger.
