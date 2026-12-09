# NetSentry `v1.0.0`

**Open-source Network Security Monitoring, Asset Discovery & Alerting Platform**

NetSentry is a modular-monolith security monitoring platform built with **FastAPI**, **PostgreSQL**, **Redis**, **SQLAlchemy Async**, **Typer CLI**, and a **React + TypeScript** dashboard. It discovers authorized network assets, tracks confirmed port and service transitions, evaluates configurable alert rules, and enforces enterprise-grade authentication, RBAC, and audit logging.

---

## Architecture Overview

```mermaid
flowchart LR
    UI["React + TS Dashboard"] --> API["FastAPI REST API"]
    CLI["Typer CLI (netsentry)"] --> API
    API --> PG["PostgreSQL 17"]
    API --> RD["Redis 7 (Rate Limit / Readiness)"]
    W["Async Scan Worker"] --> PG
    W --> E1["Built-in TCP Connect Engine"]
    W -. optional .-> E2["Nmap Adapter"]
    W -. optional .-> E3["Scapy Adapter"]
```

## Implemented Phases (v1.0.0)
1. **Foundation** — FastAPI, Pydantic Settings, Structlog JSON logging, PostgreSQL & Redis health/readiness checks, Alembic migrations.
2. **Asset Discovery** — Strict CIDR/IP/MAC validation, bounded async TCP Connect scanner, optional `Nmap` & `Scapy` adapters, scan job queue with cancellation.
3. **Monitoring Engine** — Service detection (`ssh`, `http`, `https`, `smb`, `rdp`, etc.), confirmed port state change detection (`new_asset_detected`, `port_opened`, `port_closed`), and `NO_RESPONSE` noise suppression.
4. **Alerting System** — Configurable `AlertRule` engine (event type, severity floor, target port), full alert lifecycle (`open` → `acknowledged` → `resolved`), and `log` / `webhook` notifications.
5. **REST API, Auth & RBAC** — Argon2id passwords, 15m Access JWT, 14d HttpOnly Refresh Token Rotation with Replay Detection, 4 RBAC roles (`admin`, `operator`, `analyst`, `viewer`), user management, Redis login rate limiting, and append-only Audit Trail API.
6. **CLI (`netsentry`)** — Typer CLI with step-by-step `guide` and command groups (`auth`, `networks`, `assets`, `scans`, `alerts`).
7. **Web Dashboard** — React + TypeScript + Vite SOC console with in-memory JWT handling, single-flight refresh, live scan polling, alert management, and RBAC-aware views.
8. **Production Readiness** — Multi-stage Dockerfiles (with `nmap` bundled in backend/worker), `docker-compose.prod.yml`, GitHub Actions CI/CD, performance tests, and `SECURITY.md`.

---

## Quickstart (Local Development)

### 1. Start PostgreSQL & Redis
```powershell
copy .env.example .env
# Edit .env and set DB_PASSWORD and a random JWT_SECRET_KEY
docker compose up -d
```

### 2. Install Backend & Run Migrations
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e "backend/.[dev]"
alembic upgrade head
python -m app.cli.bootstrap_admin
```

### 3. Run API, Worker & Dashboard
```powershell
# Terminal 1 — FastAPI Backend
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000 --app-dir backend

# Terminal 2 — Async Scan Worker
python -m app.workers.scan_worker

# Terminal 3 — React Dashboard
cd frontend
npm install
npm run dev
```
Open **Dashboard**: `http://127.0.0.1:5173` | **Swagger API Docs**: `http://127.0.0.1:8000/docs`

### 4. CLI Usage
```powershell
netsentry --help
netsentry guide
netsentry auth login --email admin@netsentry.local
netsentry scans engines
```

### 5. Run Full Test Suite & Linter
```powershell
ruff check backend
ruff format --check backend
python -m pytest backend/tests -v
```

---

## Full Docker Deployment (Includes Nmap)
```powershell
docker compose -f docker-compose.prod.yml up --build -d
docker compose -f docker-compose.prod.yml exec backend alembic upgrade head
docker compose -f docker-compose.prod.yml exec backend python -m app.cli.bootstrap_admin
```
Access the production dashboard at `http://127.0.0.1:8080`.
