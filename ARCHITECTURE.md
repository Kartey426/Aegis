# Aegis - Architecture (Current)

This document reflects the current implemented architecture in code.

## 1. End-to-end flow

```
                 +-------------------------+
New file signal  | Connector layer         |
---------------> | file_scan / threat_feed |
                 +-----------+-------------+
                             |
                             v
                 +-------------------------+
                 | StandardAlert           |
                 +-----------+-------------+
                             |
                             v
                 +-------------------------+
                 | Redis cache check       |
                 +-----------+-------------+
                             |
                             v
                 +-------------------------+
                 | Heuristics (determin.)  |
                 +-----------+-------------+
                             |
                             v
                 +-------------------------+
                 | Metadata scorer         |
                 +-----------+-------------+
                             |
                             v
                 +-------------------------+
                 | Enrichment (determin.)  |
                 | MB -> VT, URLhaus,      |
                 | WHOIS/RDAP              |
                 +-----------+-------------+
                             |
                             v
                 +-------------------------+
                 | Correlation context     |
                 | (Postgres history)      |
                 +-----------+-------------+
                             |
                             v
                 +-------------------------+
                 | Decision agent (LLM)    |
                 | escalated cases only    |
                 +-----------+-------------+
                             |
                             v
                 +-------------------------+
                 | Persist Alert + Case    |
                 +-------------------------+
```

## 2. Component status

Implemented:

- `aegis/store/*` - Postgres engine/session, Redis cache client, ORM models
- `aegis/scanner/*` - walker, hasher, extractor, process attribution
- `aegis/connectors/file_scan.py`
- `aegis/connectors/threat_feed.py`
- `aegis/heuristics/file_rules.py`
- `aegis/classifier/metadata_scorer.py`
- `aegis/enrichment/*` - malwarebazaar, virustotal, urlhaus, whois
- `aegis/pipeline/processor.py`
- `aegis/scheduler/jobs.py`
- `aegis/api/routes/alerts.py`
- `aegis/api/routes/cases.py`
- `aegis/agents/correlation_agent.py`
- `aegis/agents/decision_agent.py`
- `aegis/agents/orchestrator.py`
- `aegis/redaction/redactor.py`
- `aegis/gateway/rate_limiter.py`

Retired by design:

- `aegis/agents/enrichment_agent.py` (enrichment is deterministic in processor)

Not yet implemented:

- `aegis/gateway/circuit_breaker.py`
- `aegis/gateway/router.py`

## 3. Data stores

Postgres tables in active use:

- `alerts`
- `cases`
- `file_baselines`
- `entities`
- `alert_entities`
- `threat_intel`
- `eval_runs`

Redis key families:

- `hash:{sha256}` (verdict cache)
- `domain:{domain}` (domain reputation cache)
- `whois:{domain}` (whois cache)
- `rl:openai:{window}` (rate limiting)
- `rl:virustotal:{window}` (rate limiting)

## 4. Scheduler

`AsyncIOScheduler` starts in API lifespan and runs:

- Incremental scan job every `incremental_scan_interval_minutes`
- Daily threat feed pull at `feed_pull_cron`

## 5. API surface

- `POST /alerts/` - submit a single alert for triage
- `GET /cases/` - list cases with filters (`severity`, `reviewed`, pagination)
- `GET /cases/{case_id}` - fetch a case (includes reasoning)
- `PATCH /cases/{case_id}/review` - mark reviewed

## 6. LLM call strategy

- Stateless single-call decision agent per escalated alert
- Full context is assembled in code before calling the LLM
- Redaction is applied to sensitive path/host/user patterns before prompt use
- Rate limiter enforces OpenAI call budgets via Redis

## 7. Security and cost controls

- Deterministic heuristics and scoring before LLM usage
- Per-hash and per-domain caching in Redis
- Redaction layer before prompt construction
- OpenAI request rate limiting
- Graceful fallback verdict when agent path fails

## 8. Remaining hardening work

- Circuit breaker for provider failures
- Model router (provider selection, optional local model fallback)
- Additional unit/integration coverage for new agent/gateway modules
