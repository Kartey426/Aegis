# Aegis - Threat Triage Pipeline

Aegis is a vendor-agnostic security signal ingestion and triage system with a
deterministic first pass and a single LLM decision step for high-risk alerts.

## Current status

Implemented and runnable now:

- Store layer: Postgres + Redis + ORM models
- Scanner layer: hashing, entropy, PE/static extraction, process attribution
- Connectors: file_scan + threat_feed
- Heuristics + metadata scorer
- Enrichment: MalwareBazaar, VirusTotal, URLhaus, WHOIS/RDAP
- Pipeline processor with caching + persistence
- Scheduler jobs (incremental scan + daily threat feed sync)
- API routes: /alerts and /cases
- Agent path: deterministic correlation context + decision LLM call
- Security controls: redaction + Redis-backed LLM rate limiter

Still pending:

- gateway/circuit_breaker.py
- gateway/router.py (model provider routing / local fallback)

## Current decision flow

```
StandardAlert
  -> Redis cache
  -> Heuristics
  -> Metadata scoring
  -> Enrichment (MB -> VT, URLhaus, WHOIS)
  -> Correlation context (Postgres history)
  -> Decision agent (single LLM call for escalated cases)
  -> Persist alert + case
```

Only alerts above the escalation threshold call the LLM. Everything else is
resolved with deterministic logic.

## Docs

- Run guide: HOWTORUN.md
- Architecture (current): ARCHITECTURE.md
- Detailed implementation notes: IMPLEMENTATION.md
- Planned work: future_work.md
