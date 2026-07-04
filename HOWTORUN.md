# How to Run Aegis

## Prerequisites

- Python 3.11+
- Docker Desktop (for Postgres + Redis)
- API keys: VirusTotal, MalwareBazaar / abuse.ch (free), OpenAI (optional — only needed for agent escalation)

---

## 1. Clone and set up the virtual environment

```powershell
cd C:\Users\kdubey\Documents\Code\Aegis
python -m venv .venv
.\.venv\Scripts\pip install -e ".[dev]" whoisit
```

---

## 2. Configure environment variables

```powershell
copy .env.example .env
```

Open `.env` and fill in:

```env
LOG_DEV=true                          # colored stdout for local dev

DATABASE_URL=postgresql+asyncpg://aegis:aegis@localhost:5432/aegis
REDIS_URL=redis://localhost:6379/0

# Threat intel APIs (free, get from abuse.ch and virustotal.com)
VIRUSTOTAL_API_KEY=your_key_here
MALWAREBAZAAR_API_KEY=your_key_here
ABUSECH_API_KEY=your_key_here         # covers URLhaus + MalwareBazaar

# LLM (optional — only used when metadata score >= 0.8)
OPENAI_API_KEY=your_key_here
DEFAULT_DECISION_MODEL=gpt-4o
DEFAULT_CHEAP_MODEL=gpt-4o-mini
```

---

## 3. Start Postgres and Redis

```powershell
docker-compose up -d
```

Verify they are up:

```powershell
docker-compose ps
```

Both `postgres` and `redis` should show `running`.

---

## 4. Create the database tables

Tables are auto-created on first startup via SQLAlchemy `create_all`. No manual migration needed for a fresh install:

```powershell
.\.venv\Scripts\python -c "
import asyncio
from aegis.store.postgres import init_db
asyncio.run(init_db())
print('Tables created.')
"
```

---

## 5. Run the test suite

Make sure APIs and DB are reachable before running:

```powershell
cd C:\Users\kdubey\Documents\Code\Aegis
.\.venv\Scripts\python scripts\test_aegis.py
```

Expected output: all checks pass (enrichment API checks will skip if keys are missing).

---

## 6. Start the API server

```powershell
cd C:\Users\kdubey\Documents\Code\Aegis
.\.venv\Scripts\uvicorn aegis.api.main:app --reload --host 0.0.0.0 --port 8000
```

On startup, the lifespan context manager:
- Configures structlog
- Runs `init_db()` (idempotent)
- Connects to Redis
- Starts APScheduler:
  - **Incremental scan** every 15 minutes (walks monitored dirs, processes changed files)
  - **Threat feed pull** daily at 02:00 UTC (downloads URLhaus + MalwareBazaar CSVs)

API docs available at: [http://localhost:8000/docs](http://localhost:8000/docs)

---

## 7. API endpoints

### Submit an alert for on-demand triage

```bash
curl -X POST http://localhost:8000/alerts/ \
  -H "Content-Type: application/json" \
  -d '{
    "file_path": "/tmp/suspicious.exe",
    "file_hash": "689f36634c8bdef24108072891de18dc6382bd8954e78ce64b01755d8cea19c8",
    "writer_process": "curl",
    "writer_pid": 1234
  }'
```

Response:
```json
{
  "alert_id": "...",
  "result": "malicious",
  "confidence": 1.0,
  "score": 1.0,
  "reason": "MalwareBazaar: Heodo",
  "factors": ["heuristic(hash matched local threat intelligence feed, conf=0.95)", ...]
}
```

### Get open cases (analyst review queue)

```bash
curl "http://localhost:8000/cases/?reviewed=false&limit=20"
```

### Get a single case with full reasoning

```bash
curl "http://localhost:8000/cases/{case_id}"
```

### Mark a case as reviewed

```bash
curl -X PATCH "http://localhost:8000/cases/{case_id}/review"
```

---

## 8. Trigger a manual threat feed sync

```powershell
.\.venv\Scripts\python -c "
import asyncio
from aegis.store.postgres import engine
from aegis.connectors.threat_feed import sync
from sqlalchemy.ext.asyncio import AsyncSession

async def run():
    async with AsyncSession(engine) as session:
        result = await sync(session)
        print(f'URLhaus: {result.urlhaus_upserted} rows')
        print(f'MalwareBazaar: {result.malwarebazaar_upserted} rows')

asyncio.run(run())
"
```

---

## 9. Run the probe script (verify all APIs work)

```powershell
cd C:\Users\kdubey\Documents\Code\Aegis\scripts
$env:TEST_HASH_MALICIOUS="689f36634c8bdef24108072891de18dc6382bd8954e78ce64b01755d8cea19c8"
.\.venv\Scripts\python probe_threat_apis.py
```

---

## Remaining optional hardening

The system is runnable now. Remaining gateway hardening modules are:

| File | Purpose |
|---|---|
| `gateway/circuit_breaker.py` | Stop calling a provider after N consecutive failures |
| `gateway/router.py` | Cost-aware model/provider routing (including optional local fallback) |

Already implemented and active:

- `redaction/redactor.py`
- `gateway/rate_limiter.py`

---

## Directory layout

```
aegis/
  api/           FastAPI app + routes
  agents/        correlation_agent, decision_agent, orchestrator
  classifier/    metadata_scorer
  config/        settings.py, directories.yaml
  connectors/    file_scan, threat_feed, base
  enrichment/    malwarebazaar, virustotal, urlhaus, whois
  gateway/       rate_limiter (implemented), circuit_breaker/router (pending)
  heuristics/    file_rules
  pipeline/      processor (main triage orchestrator)
  redaction/     redactor (implemented)
  scanner/       hasher, extractor, walker, process
  scheduler/     jobs (APScheduler)
  store/         postgres, redis, models
scripts/
  probe_threat_apis.py   verify API keys work
  test_aegis.py          integration + smoke tests
  baseline_scan.py       one-time baseline snapshot
tests/
  unit/test_heuristics.py
```
