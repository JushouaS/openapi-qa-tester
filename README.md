# openapi-qa-tester

A defensive **OpenAPI contract validation** and **access-control regression** QA runner with a self-contained sample FastAPI target service, Markdown/HTML reporting, and a CI quality-gate workflow.

> [!IMPORTANT]
> **Authorized / Local-Only QA Scope Notice**
>
> This tool is strictly designed for **defensive API contract testing and authorization regression QA** against **local or owned test services**.
> - Enforces a default target host allowlist (`localhost`, `127.0.0.1`, `::1`, and single-label internal Docker service names) unless an explicit `--config` allowlist entry is provided.
> - Generates **zero offensive exploit payloads** (no SQLi/XSS/injection strings or bypass attempts). Focuses solely on OpenAPI 3.x schema conformance, boundary/type edge cases (catching unhandled `500`s and spec mismatches), and access-control assertions (`401`/`403`/`404`).

![HTML QA Report](docs/report.png)

---

## Architecture

```mermaid
flowchart LR
    API["sample-api (FastAPI + SQLite + PyJWT)"]
    SPEC["spec_loader.py\n(OpenAPI 3.x JSON/YAML)"]
    ALLOW["allowlist.py\n(Local/Docker Host Guard)"]
    CONTRACT["contract_checks.py\n(Hypothesis + JSON Schema)"]
    AUTH["auth_checks.py\n(YAML Policy Assertions)"]
    REPORTER["reporter.py\n(Markdown & Self-Contained HTML)"]
    REPORTS["reports/\n(qa-report.md & qa-report.html)"]
    CI["GitHub Actions\n(.github/workflows/api-qa-gate.yml)"]

    API -->|"/openapi.json"| SPEC
    ALLOW --> SPEC
    ALLOW --> CONTRACT
    ALLOW --> AUTH
    SPEC --> CONTRACT
    CONTRACT -->|HTTP edge cases| API
    AUTH -->|Unauth / Owner / Role checks| API
    CONTRACT --> REPORTER
    AUTH --> REPORTER
    REPORTER --> REPORTS
    CI -->|Exit 0 PASS / Exit 1 FAIL| REPORTER
```

### Repository Layout

- `sample-api/` — Owned FastAPI + SQLAlchemy 2.0 + SQLite + PyJWT notes/tasks API with a seed script (`alice`, `bob`, `admin`) and two clearly commented `# DEMO BUG` routes for regression-detection demos.
- `qa-runner/` — Python 3.12+ CLI package (`allowlist.py`, `spec_loader.py`, `contract_checks.py`, `auth_checks.py`, `reporter.py`, `cli.py`).
- `reports/` — Generated Markdown & HTML QA reports (gitignored).
- `.github/workflows/api-qa-gate.yml` — CI quality gate that runs unit tests, boots `sample-api`, executes `qa-runner/cli.py`, uploads both reports as artifacts, and fails on any regression.

---

## Quickstart

### 1. Start `sample-api` with Docker Compose

```bash
cp .env.example .env
docker compose up -d --build
```

Verify the service is healthy and serving its OpenAPI spec:

```bash
curl http://localhost:8000/health
curl http://localhost:8000/openapi.json
```

*(Alternatively, run locally without Docker: `cd sample-api && python -m venv .venv && .venv/Scripts/pip install -r requirements.txt && .venv/Scripts/python seed.py && .venv/Scripts/uvicorn app.main:app --port 8000`)*

### 2. Install & Run `qa-runner`

```bash
cd qa-runner
python -m venv .venv
.venv/Scripts/pip install -e ".[dev]"   # Linux/macOS: .venv/bin/pip install -e ".[dev]"
cd ..

python qa-runner/cli.py \
  --spec http://localhost:8000/openapi.json \
  --base-url http://localhost:8000 \
  --policy qa-runner/tests/auth_policy.yaml \
  --max-examples 20 \
  --md-out reports/qa-report.md \
  --html-out reports/qa-report.html
```

- Exits **`1`** if any contract violation or access-control failure is detected (CI quality gate).
- Exits **`0`** when all checks pass.
- Exits **`2`** if the target host is outside the allowlist or a spec/policy cannot be loaded.

---

## Sample QA Report Output

### Before Fix — Catching the 2 Intentional Demo Bugs (Exit Code `1`)

```markdown
# OpenAPI QA Report: Sample Notes & Tasks API

- **Target Base URL:** `http://127.0.0.1:8000`
- **Overall Gate Status:** **FAIL**
- **Pass Rate:** **98.2%** (112/114 passed, 2 failed)

## Contract Checks
- **Endpoints Tested:** 8 | **Requests:** 102 | **Passed:** 102 | **Violations:** 0
All OpenAPI contract checks passed with 0 violations.

## Authorization Checks
- **Policy:** `qa-runner/tests/auth_policy.yaml` | **Checks:** 12 | **Passed:** 10 | **Failed:** 2

| Method | Endpoint | Check Type | Case | Expected | Actual | Status | Recommended Fix |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/items/{id}` | `cross_user_isolation` | `bob_accessing_alice_resource` | `403, 404` | `200` | **FAIL** | Verify `item.owner_id == current_user.id` before returning the record. |
| `DELETE` | `/items/{id}` | `cross_user_isolation` | `bob_accessing_alice_resource` | `403, 404` | `403` | **PASS** | - |
| `GET` | `/admin/stats` | `role_enforcement` | `alice_requires_admin` | `403` | `200` | **FAIL** | Verify `current_user.role == 'admin'` and return 403 Forbidden for non-admin users. |
```

### After Fixing Both Handlers — Clean CI Gate Pass (Exit Code `0`)

```markdown
# OpenAPI QA Report: Sample Notes & Tasks API

- **Overall Gate Status:** **PASS**
- **Pass Rate:** **100.0%** (114/114 passed, 0 failed)

| Method | Endpoint | Check Type | Case | Expected | Actual | Status | Recommended Fix |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/items/{id}` | `cross_user_isolation` | `bob_accessing_alice_resource` | `403, 404` | `403` | **PASS** | - |
| `DELETE` | `/items/{id}` | `cross_user_isolation` | `bob_accessing_alice_resource` | `403, 404` | `403` | **PASS** | - |
| `GET` | `/admin/stats` | `role_enforcement` | `alice_requires_admin` | `403` | `403` | **PASS** | - |
```

---

## Running Unit Tests

```bash
# sample-api tests
cd sample-api && .venv/Scripts/pytest -v

# qa-runner tests (spec loader, allowlist, contract checks, auth checks, reporter & CLI)
cd qa-runner && .venv/Scripts/pytest -v
```
