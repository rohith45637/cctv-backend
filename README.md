<div align="center">

![CCTV Security Core Banner](docs/assets/banner.svg)

</div>

# CCTV Security Core (`cctv-backend`)

Authoritative **FastAPI** backend security core for physical & surveillance AI intelligence (Module 2, Steps 13 & 14). Manages camera/zone registries, security policies, real-time detection events, evidence lifecycle verification, security context memory, threat/incident risk reasoning, grounded AI Security Copilot queries, and tamper-evident audit logging.

<div align="center">

![CCTV Security Core Status](docs/assets/status-card.svg)

</div>

---

## Problem Statement

Surveillance analytics pipelines often scatter camera metadata, AI video detections, evidence clips, and investigation state across unauthenticated scripts without role-based access control or auditability. **`cctv-backend`** establishes a centralized, database-backed security core where every event, evidence verification, risk assessment, investigation dossier, and AI copilot query is enforced by JWT authentication, fine-grained RBAC permissions, and an audited persistence layer.

---

## Key Features

- **JWT Authentication & RBAC (`src/auth/`):** HS256 access and refresh tokens with `jti` tracking, bcrypt (12-round) password hashing with 72-byte truncation safety, sliding-window failed-login lockout, and permission-gated routes (`src/auth/rbac/permissions.py`).
- **Camera, Zone & Policy Registry (`src/api/routes/api_v1.py`):** Versioned `/api/v1` endpoints for cameras (`CAM-01..03`), zones (`ZONE-01..03`), security policies (`POL-01`), events, evidence, threats, and incidents.
- **Threat & Risk Reasoning Engine (`src/threats/`):** Risk scoring and Step 14 reasoning across threats and incidents (`src/api/routes/threats_incidents.py`).
- **Evidence & Security Memory (`src/evidence/`, `src/memory/`):** Evidence clip registration and verification lifecycle (`POST /api/evidence/{id}/verify`) plus persistent security context memory.
- **Investigations & Grounded Copilot (`src/investigations/`, `src/copilot/`):** Investigation dossier CRUD, Step 13 AI agent investigation execution/validation, and RBAC-scoped `POST /api/copilot/query` grounded in backend state.
- **Audit Logging & Redaction (`src/audit/`):** Queryable audit trail (`GET /api/audit`, requiring `audit.read`) with `sanitize_audit_details` masking passwords, tokens, JWT secrets, and API keys.
- **Observability & Migrations (`src/database/migrations/`):** `/health`, `/health/live`, and `/health/ready` probes alongside 4 Alembic schema revisions (`001`–`004`) and deterministic demo seeding (`DEMO_MODE=true`).

---

## Tech Stack

| Layer | Technologies | Source |
| :--- | :--- | :--- |
| **API Framework** | FastAPI, Uvicorn, Pydantic v2, `pydantic-settings` | `src/main.py`, `src/config/settings.py` |
| **Database & Migrations** | SQLAlchemy 2.0, Alembic, SQLite (dev) / PostgreSQL (prod) | `src/database/`, `alembic.ini` |
| **Security & Auth** | `python-jose[cryptography]`, `bcrypt` / `passlib`, RBAC permissions | `src/auth/security.py`, `src/auth/dependencies.py` |
| **Integrations & Scheduling** | `httpx`, Redis URL config, APScheduler | `src/integrations/`, `src/realtime/` |
| **Testing** | `pytest`, `pytest-asyncio`, `pytest-cov`, FastAPI `TestClient` | `tests/` (17 files, 164 tests) |

---

## Verified System Architecture

<div align="center">

![CCTV Security Core Verified Architecture](docs/assets/architecture.svg)

</div>

### API Surface (`src/main.py`)

- `GET /` — Service metadata and route index
- `GET /health`, `/health/live`, `/health/ready` — Health, liveness, and readiness probes (`src/api/routes/health.py`)
- `/api/auth/*` — Login, token refresh, logout, and user context (`src/api/routes/auth.py`)
- `/api/events/*` — Surveillance event ingestion and querying (`src/api/routes/events.py`)
- `/api/evidence/*` — Evidence management and verification (`src/api/routes/evidence.py`)
- `/api/memory/*` — Security context memory (`src/api/routes/memory.py`)
- `/api/investigations/*` — Investigation dossiers and AI agent execution (`src/api/routes/investigations.py`)
- `/api/integrations/ai-video/*` — Upstream AI video integration (`src/api/routes/ai_video.py`)
- `/api/threats/*` & `/api/incidents/*` — Threat scoring and incident management (`src/api/routes/threats_incidents.py`)
- `/api/copilot/query` — Grounded Security Copilot endpoint (`src/api/routes/copilot.py`)
- `/api/audit` — Redacted audit log inspection (`src/api/routes/audit.py`)
- `/api/v1/*` — Read APIs for cameras, zones, policies, events, evidence, threats, incidents (`src/api/routes/api_v1.py`)

---

## Development Timeline (`git log`)

| Date | Commit | Author | Milestone |
| :--- | :--- | :--- | :--- |
| `2026-10-09` | `277bd70` | `santhosh kumar` | Complete Module 2 Steps 13 and 14 (`src/` core, 4 Alembic migrations, 17 test suites) |

---

## Installation & Setup

### Prerequisites
- Python 3.11+ (verified locally on Python 3.14.7)
- Optional for production deployments: PostgreSQL and Redis

### Setup Steps

```powershell
# 1. Create and activate a virtual environment
python -m venv .venv
.venv\Scripts\activate        # Windows PowerShell
# source .venv/bin/activate     # Linux / macOS

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure local environment from template
Copy-Item .env.example .env   # Windows PowerShell
# cp .env.example .env        # Linux / macOS
```

---

## Usage

Start the FastAPI development server on port `8000` (configured via `API_PORT` in `.env`):

```bash
python run.py
```

Or launch directly with Uvicorn:

```bash
uvicorn src.main:app --host 0.0.0.0 --port 8000 --reload
```

Interactive API documentation:
- Swagger UI: `http://localhost:8000/docs`
- ReDoc: `http://localhost:8000/redoc`
- Health Probe: `http://localhost:8000/health`

---

## Testing & Verification Results

`tests/conftest.py` automatically configures `APP_ENV=test`, `DATABASE_URL=sqlite:///:memory:`, and `DEMO_MODE=true` using an isolated in-memory SQLite database.

### Run Command

```bash
python -m pytest -p no:cacheprovider -q
```

### Verified Local Execution Output (Python 3.14.7)

```text
164 passed, 16 warnings in 122.84s (0:02:02)
```

- **Total Test Files:** 17 (`test_ai_video.py`, `test_audit_health.py`, `test_auth.py`, `test_config.py`, `test_copilot.py`, `test_database.py`, `test_events.py`, `test_evidence.py`, `test_identifiers.py`, `test_investigations.py`, `test_memory.py`, `test_rbac.py`, `test_schemas.py`, `test_startup.py`, `test_step13_investigation.py`, `test_step14_risk_reasoning.py`, `test_threats_incidents.py`)
- **Result:** All **164 / 164** collected tests passed cleanly. Note that running the full suite takes ~2 minutes due to 12-round `bcrypt` hashing across auth/RBAC integration fixtures.

---

## Troubleshooting

- **Slow test runs or per-file timeout (<15s):** Auth and RBAC test suites perform real `bcrypt` (12-round) password hashing and FastAPI `TestClient` lifespan startup. Allow >2 minutes for the full 164-test run rather than applying a 10-second per-file timeout.
- **Production startup error on `JWT_SECRET`:** When `APP_ENV=production`, `Settings.validate_jwt_secret` raises a `ValueError` if `JWT_SECRET` contains `"dev-insecure"` or is shorter than 32 characters. Generate a fresh key before production deployment.
- **Database schema state:** For local SQLite development, `run_migrations()` applies Alembic head (`004`) or falls back to `Base.metadata.create_all`. Delete local untracked `*.db` files only if resetting dev state.

---

## Security Considerations

- **Secret Rotation Recommended:** Prior commits on `main` tracked a development `.env` file matching `.env.example` (containing only the dev `JWT_SECRET` placeholder and local SQLite defaults). `.env` and `security_core.db` have been untracked on `redesign/obsidian-copper` and added to `.gitignore`, and `JWT_SECRET` **must be rotated** (`openssl rand -hex 32`) before any non-local deployment.
- **Demo Mode:** Set `DEMO_MODE=false` and `DEBUG=false` in staging/production environments so demo accounts are not seeded automatically.
- **Audit Redaction:** Sensitive fields (`password`, `access_token`, `refresh_token`, `jwt_secret_key`, `api_key`, `user_credentials`) are masked as `[REDACTED]` by `sanitize_audit_details()`.
- **Vulnerability Reporting:** See [SECURITY.md](SECURITY.md).

---

## Contributors & Attribution

- **Original Implementation:** `santhosh kumar` (`277bd70` — Complete Module 2 Steps 13 and 14)
- **Repository Maintenance & Documentation:** Rohith S. ([`@rohith45637`](https://github.com/rohith45637))
