# Aegis — Implementation Guide

This document covers the concrete implementation decisions for Aegis: what we
build, how we build it, and — critically — why we made each call. Read
`ARCHITECTURE.md` first for the high-level design. This document is about
the specifics and the reasoning behind them.

## Current Status Snapshot

This guide contains design rationale and phased notes. Current code status is:

- Implemented: scanner, connectors, store, heuristics, metadata scorer,
  enrichment, processor, scheduler, API routes, correlation context builder,
  decision agent, redaction, and Redis-backed rate limiting.
- Retired by design: `agents/enrichment_agent.py` (enrichment is deterministic
  in `pipeline/processor.py`).
- Pending hardening: `gateway/circuit_breaker.py`, `gateway/router.py`.

For an exact runtime status checklist, use `ARCHITECTURE.md`.

---

## 1. What we are actually scanning

The first implementation decision is scope: we do not scan the whole filesystem.
That would be noisy, slow, and mostly useless. Most files on a machine are
either system files that never change or personal files that change constantly
and legitimately. Neither is interesting.

We monitor a small set of **high-value, low-churn directories** — places that
should rarely change and where a change is inherently suspicious:

```
Tier 1 — highest signal, monitor always:
  /usr/bin, /usr/sbin, /usr/lib        # system binaries
  /etc/cron.d, /etc/crontab            # persistence via scheduling
  ~/.bashrc, ~/.zshrc, ~/.profile      # shell config, common persistence target
  ~/.ssh/                              # key theft / authorized_keys modification
  /etc/sudoers, /etc/sudoers.d/        # privilege escalation target

Tier 2 — monitor for new executables appearing:
  ~/Downloads                          # browser-delivered payloads land here
  /tmp, /var/tmp                       # executables here are almost always suspicious

Skip entirely:
  ~/Documents, ~/projects, ~/code      # you change these constantly
  node_modules/, .git/, __pycache__/   # build artifacts, high churn, zero signal
  Browser cache, app caches            # noise
```

**Why this matters for implementation:** the scanner's directory config is not
hardcoded. It is a YAML config file that the user can extend. The default set
above is opinionated and covers the highest-signal targets. The important
insight is that the riskiest targets are the ones that change least — so
monitoring them is cheap.

---

## 2. The file event model: what counts as a signal

A file changing is not a signal. **A file changing in a way that is
inconsistent with what should have touched it** is a signal.

The unit of interest is a `(process, file)` pair, not a file alone.

```
chrome.exe    → ~/Downloads/setup.exe        normal: browser download
setup.exe     → C:/Windows/System32/calc.exe suspicious: installer touching system binary
python        → ~/project/main.py            normal: interpreter or editor
unknown_proc  → ~/.bashrc                    suspicious: unexpected writer
```

Without process attribution we can only see the effect (file changed).
With it we see the cause (something unexpected touched it).

### How we get process attribution

**Linux:** inotify gives us file events without process info. We pair it with
`/proc` — when a write event fires, we check `/proc/*/fd` and `/proc/*/status`
to find which process has that path open. This is racy (process may have
already exited) so it is a best-effort attribution, not guaranteed.

A cleaner approach for production would be `auditd` with rules like:

```
-w /usr/bin -p wa -k binary_modification
-w ~/.ssh -p wa -k ssh_modification
```

Auditd logs the PID, process name, UID, and syscall atomically. For the
initial implementation, inotify + `/proc` polling is sufficient to prove the
concept. Auditd integration is a Phase 2 upgrade.

**Windows:** Sysmon event ID 11 (FileCreate) and event ID 1 (ProcessCreate with
parent info) give equivalent data. Out of scope for the initial implementation
but the connector interface is designed so a Windows connector can be added
without touching any downstream logic.

### Process lineage

Beyond the immediate writer, we want the parent chain:

```
chrome.exe (pid 1234)
  └── setup.exe (pid 5678, spawned by chrome)
        └── cmd.exe (pid 9012, spawned by setup.exe)
              └── cmd.exe modifies ~/.bashrc   ← this is the alert
```

The full chain is more diagnostic than the immediate writer. A word processor
spawning cmd.exe spawning a network connection is a classic macro-malware
pattern. We get the parent chain from `/proc/<pid>/status` (PPid field) and
walk it upward.

---

## 3. The hash and what it tells us (and does not)

The file hash (SHA-256) is the identity token. It tells us that content
changed. It tells us nothing about how or why.

### What hash reputation lookup actually gives us

```
Known malicious (40+/72 engines on VirusTotal)  → high confidence, close here
Known malicious (2-5/72 engines)                → ambiguous, some engines are noisy
Not in any feed                                 → unknown, this is most files
```

The unknown case is the most common and the least useful for signature
matching. This is why the hash is only one input to the decision, not the
decision itself.

### Structural metadata — what we extract without executing the file

For files that have changed and whose hash is unknown, we extract:

```python
{
  "entropy": float,          # Shannon entropy 0-8. Above ~7.2 suggests encryption/packing
  "file_type": str,          # from magic bytes (python-magic), not extension
  "extension": str,          # claimed type
  "type_mismatch": bool,     # file_type != extension
  "size_delta": int,         # bytes added/removed vs baseline
  "is_pe": bool,             # Windows executable
  "pe_imports": list[str],   # if PE: imported functions (injection APIs are a signal)
  "pe_sections": list[dict], # if PE: section names, sizes, entropy per section
  "strings_domains": list,   # domains extracted from binary strings
  "strings_ips": list,       # IPs extracted (less useful, see section 4)
}
```

High entropy in a new section appended to a previously-known PE is a classic
injection signature. A `.jpg` file whose magic bytes say `MZ` (PE executable)
is a type mismatch. These are deterministic heuristics — no LLM needed —
that run before any API call or agent.

### Domain strings extracted from binaries

Domains embedded in a binary are worth checking even when the hash is unknown:

- WHOIS lookup for registration age — domain registered 4 days ago in a new
  binary is a strong signal
- URLhaus lookup — free, no rate limit, catches known malicious URLs/domains

This is distinct from checking IPs (see section 4 for why we do not do that).

---

## 4. Why we dropped IP reputation for file scanning

The original architecture included IP reputation lookups. We removed them for
file-based scanning. Here is the reasoning:

A sophisticated attacker distributing malware is not serving it from a
known-bad IP. They use CDNs, compromised legitimate infrastructure (hacked
WordPress sites, GitHub releases, Discord CDN), and domain fronting. Known-bad
IP checks catch only commodity malware using well-documented C2 infrastructure
— the attackers who have not put effort in.

For file scanning specifically:
- The IP a file came from is delivery infrastructure, which is always clean
- The IP a process phones home to after execution is C2 infrastructure, which
  is sometimes dirty but requires network monitoring we do not have yet

IP reputation remains useful for **email scanning** (sender IP, relay hops)
and for **network monitoring** (outbound connections from suspicious processes).
For the file scanner, it is removed. If we add network event monitoring in a
future phase, outbound connection IPs from suspicious processes become worth
checking — but that is a different signal from file delivery IPs.

---

## 5. Threat intelligence sources

### The two rhythms: bulk feeds vs on-demand lookup

These are different things with different implementations.

**Bulk feeds** — pull once daily, store locally, query locally at scan time.
Works for IP and domain blocklists because the datasets are bounded in size
(thousands to low millions of entries). We never query an external API at scan
time for these — the data is already in our Postgres `threat_intel` table.

```
Sources pulled daily:
  Feodo Tracker   → ~500 botnet C2 IPs         (relevant for network monitoring later)
  URLhaus feed    → ~50k malicious URLs/domains  (check against extracted domain strings)
  AlienVault OTX  → community IOC pulses         (hashes, domains, IPs)
```

**On-demand lookup** — per hash, at scan time, only when Redis cache misses.
Hash corpora are in the billions — we cannot replicate them locally. We hit
the API only for new/unknown hashes, and cache results aggressively.

```
Lookup APIs:
  MalwareBazaar  → hash lookup, free, unlimited, check first
  VirusTotal     → hash lookup, free tier 500/day, check if MalwareBazaar misses
  python-whois   → domain registration age, free, no API key
```

### Why we do not bulk-pull hash feeds

Hash corpora are too large to replicate locally in any meaningful way.
MalwareBazaar alone has millions of samples. VirusTotal's known set is in the
billions. The on-demand lookup with aggressive Redis caching (7-day TTL per
hash) achieves the same effect for our use case: we pay one API call per
hash the first time we see it, then never again.

### Redis cache strategy

```python
# Key schema
"hash:{sha256}"          → verdict, ttl=7d   (hash verdicts are stable)
"domain:{domain}"        → reputation data, ttl=24h
"whois:{domain}"         → registration data, ttl=7d (registration age doesn't change)

# On lookup:
cached = redis.get(f"hash:{sha256}")
if cached:
    return cached  # skip all API calls

verdict = malwarebazaar_lookup(sha256)
if not verdict:
    verdict = virustotal_lookup(sha256)

redis.setex(f"hash:{sha256}", ttl=604800, value=verdict)
return verdict
```

---

## 6. The connector implementation

The connector interface from `ARCHITECTURE.md` is:

```python
class Connector(ABC):
    @abstractmethod
    def fetch(self) -> list[RawSignal]:
        """Pull raw signals from the source."""

    @abstractmethod
    def normalize(self, raw: RawSignal) -> StandardAlert:
        """Convert source-specific format to StandardAlert."""
```

For the file system scanner, there are actually **two connectors** with
different rhythms, both implementing the same interface:

### FeedConnector — bulk pull, runs on a daily schedule

```python
class ThreatFeedConnector(Connector):
    """
    Pulls blocklist feeds (URLhaus, OTX) and upserts into
    local threat_intel table. Never called at scan time.
    """
    def fetch(self) -> list[RawSignal]:
        # Pull URLhaus CSV, OTX pulse API, etc.
        # Returns raw feed entries

    def normalize(self, raw: RawSignal) -> StandardAlert:
        # Converts feed entry to ThreatIntelRecord
        # Upserts into Postgres with ON CONFLICT (value) DO UPDATE
```

### FileScanConnector — per-file, runs on inotify event or scheduled scan

```python
class FileScanConnector(Connector):
    """
    Walks monitored directories, detects changed files via mtime+hash diff,
    produces one StandardAlert per changed file with process attribution.
    """
    def fetch(self) -> list[RawSignal]:
        # Walk monitored dirs
        # For each file: check mtime vs baseline in Postgres
        # If mtime changed: recompute hash
        # If hash changed: produce RawSignal with process attribution
        # If hash unchanged: skip (touch without content change)

    def normalize(self, raw: RawSignal) -> StandardAlert:
        # Attaches structural metadata (entropy, PE imports, magic bytes)
        # Returns StandardAlert with all context attached
```

The downstream pipeline (cache check → heuristics → classifier → agents)
never knows which connector produced the alert. That is the point of the
interface.

### The StandardAlert schema for file signals

```python
@dataclass
class StandardAlert:
    source_type: str           # "file_scan"
    alert_id: str              # uuid
    received_at: datetime

    # File identity
    file_path: str             # redacted before LLM, kept in DB
    file_hash: str             # SHA-256
    hash_changed_from: str     # previous hash, for diffing

    # Process context
    writer_process: str        # process name that wrote the file
    writer_pid: int
    writer_parent: str         # parent process name
    writer_parent_chain: list  # full lineage to PID 1

    # Structural metadata (populated by normalize())
    entropy: float
    file_type_magic: str       # from magic bytes
    file_extension: str
    type_mismatch: bool
    pe_imports: list[str]      # empty if not PE
    pe_new_sections: list      # sections not in baseline PE
    extracted_domains: list    # domains found in binary strings
    size_delta_bytes: int

    # Baseline comparison
    baseline_path: str         # path where we first saw this file
    first_seen: datetime
    modification_count: int    # how many times we've seen this file change
```

---

## 7. The heuristic layer — decisions made in code, not LLM

The heuristic layer runs before any classifier or agent call. It is pure
Python, deterministic, and fast. Cases it closes without escalation:

```python
def run_heuristics(alert: StandardAlert) -> HeuristicVerdict:

    # Case 1: hash is in local threat_intel (from daily feed pull)
    if local_threat_intel_lookup(alert.file_hash):
        return HeuristicVerdict(result="malicious", confidence=0.95,
                                reason="hash in local threat feed")

    # Case 2: type mismatch — file claims to be image but is executable
    if alert.type_mismatch:
        return HeuristicVerdict(result="suspicious", confidence=0.7,
                                reason="magic bytes do not match extension")

    # Case 3: executable appeared in /tmp or /var/tmp
    if alert.file_type_magic in PE_TYPES and "/tmp" in alert.file_path:
        return HeuristicVerdict(result="suspicious", confidence=0.75,
                                reason="executable in temp directory")

    # Case 4: SSH directory modified by non-ssh process
    if ".ssh" in alert.file_path and "ssh" not in alert.writer_process.lower():
        return HeuristicVerdict(result="suspicious", confidence=0.8,
                                reason="ssh directory modified by unexpected process")

    # Case 5: shell config modified at unusual hour (simple heuristic)
    if any(rc in alert.file_path for rc in [".bashrc", ".zshrc", ".profile"]):
        if alert.writer_parent not in KNOWN_SAFE_EDITORS:
            return HeuristicVerdict(result="suspicious", confidence=0.65,
                                    reason="shell config modified by non-editor process")

    # Case 6: very high entropy in new file in monitored directory
    if alert.entropy > 7.5 and alert.modification_count == 0:
        return HeuristicVerdict(result="suspicious", confidence=0.6,
                                reason="high entropy new file — possible packed/encrypted payload")

    return HeuristicVerdict(result="unknown", confidence=0.0, reason="no heuristic matched")
```

A `suspicious` verdict from heuristics does not close the case — it escalates
with a pre-populated context. A `malicious` verdict from a local feed match
closes it immediately without any API call or agent.

---

## 8. The classifier — when and why

The first-pass classifier is trained on text content. For the file scanner,
there is no text content — just metadata. So the classifier's role here is
different from the email or log-alert connectors.

For file scanning, the classifier is replaced by a **metadata scoring
function**: a weighted combination of the heuristic signals that produces a
float confidence score. This is not ML — it is a hand-tuned scoring function
that we can inspect and adjust:

```python
def metadata_score(alert: StandardAlert, heuristic: HeuristicVerdict) -> float:
    score = 0.0

    score += 0.3 if alert.type_mismatch else 0.0
    score += 0.2 if alert.entropy > 7.0 else (0.1 if alert.entropy > 6.5 else 0.0)
    score += 0.2 if any(api in alert.pe_imports for api in INJECTION_APIS) else 0.0
    score += 0.15 if alert.writer_parent not in KNOWN_SAFE_PROCESSES else 0.0
    score += 0.1 if len(alert.pe_new_sections) > 0 else 0.0
    score += 0.1 if alert.modification_count == 0 and "/tmp" in alert.file_path else 0.0

    return min(score, 1.0)
```

Scores above 0.8 are escalated to the agent layer. Scores below 0.2 with no
heuristic flags are logged and closed as benign. The middle band is the only
thing that reaches an LLM.

This replaces the ML classifier for file signals specifically. When we add
the log-alert connector in Phase 2 (text content), the TF-IDF + logistic
regression classifier from `ARCHITECTURE.md` takes over for that signal type.

---

## 9. The agent layer — what the LLM actually reasons about

### Why we collapsed to a single LLM call

The original architecture had three agents (Enrichment, Correlation, Decision).
After implementing the pipeline, the Enrichment Agent's tool-selection logic
is entirely deterministic:

```
Alert has hash    → always call MalwareBazaar, then VirusTotal
Alert has domains → always call URLhaus + WHOIS
Alert has PE      → always extract imports and section entropy
```

There is no ambiguity. An LLM-driven tool-selection agent adds latency and
API cost with no benefit. Enrichment is now done in `pipeline/processor.py`
before the agent is called.

Similarly, Correlation is a set of deterministic Postgres queries (how many
times has this hash been seen? how many alerts from this writer process in the
last 30 days?). The results are passed as structured data to the decision
prompt — no LLM summarization needed at this stage.

**The only LLM call is the Decision Agent**, which receives everything that
was already computed and produces the final verdict.

```
processor.py
  → heuristics              (deterministic, Python)
  → metadata_score          (deterministic, weighted)
  → enrichment              (MalwareBazaar, VT, URLhaus, WHOIS — deterministic)
  → if score >= 0.8:
      orchestrator.run_agent_pipeline()
        → _build_correlation_context()    (Postgres queries, deterministic)
        → decision_agent.decide()         (single LLM call with full context)
```

### Decision Agent — the only place real reasoning happens

The Decision Agent receives everything: heuristic verdict, metadata score,
enrichment results (hash reputation, domain age), and correlation context.
It produces a structured verdict with chain-of-thought reasoning.

**Prompt design:**

```
System:
  You are a security triage analyst. You receive structured metadata about
  a file change event on a monitored system. Your job is to assess severity
  and explain your reasoning. You do not have access to file contents.
  Never guess — if data is missing, say so in your explanation.
  Output only valid JSON matching the schema below.

User:
  FILE EVENT:
  - Path: {redacted_path}
  - Hash: {sha256}
  - Writer process: {process_name} (parent: {parent_name})
  - Process lineage: {lineage_chain}

  STRUCTURAL METADATA:
  - Entropy: {entropy} (threshold: 7.2 suggests packing/encryption)
  - File type (magic): {magic_type}, Extension: {extension}
  - Type mismatch: {bool}
  - PE imports flagged: {injection_apis_found}
  - New PE sections: {new_sections}
  - Extracted domains: {domains} (ages: {whois_ages})

  REPUTATION:
  - MalwareBazaar: {result}
  - VirusTotal: {vt_result} ({malicious}/{total} engines)
  - Domain reputation: {domain_rep}

  HISTORY:
  - Hash seen before: {hash_seen_before} ({hash_prior_count} prior alerts)
  - Writer process recent alerts (30d): {writer_recent_alert_count}

  Reason step by step in a "reasoning" field, then output your verdict.
```

**Model routing:** alerts with score 0.8–0.9 use the cheap model (gpt-4o-mini,
~10x cheaper). Alerts with score >0.9 or confirmed partial matches use the
full model (gpt-4o). This is handled in `gateway/router.py`.

Schema: { reasoning, severity, confidence, explanation, iocs, recommended_action }
```

**Why chain-of-thought before structured output:** LLMs produce better
calibrated confidence scores when they reason first. Asking for JSON directly
causes the model to pattern-match to common outputs rather than actually
weighing the evidence. The `reasoning` field is logged but not surfaced to the
analyst — it is there to improve the quality of `explanation` and `confidence`.

**Why confidence scores need special attention in eval:** LLMs cluster
confidence scores around 0.7-0.8 regardless of actual uncertainty. The eval
harness specifically tests whether confidence is *discriminative* — does a
0.9 confidence verdict have higher precision than a 0.6 confidence verdict?
If not, the prompt needs calibration examples.

---

## 10. Database schema — revised and annotated

```sql
-- Baseline snapshot: what files looked like before anything happened
file_baselines (
  id              UUID PRIMARY KEY,
  file_path       TEXT NOT NULL,
  file_hash       TEXT NOT NULL,
  entropy         FLOAT,
  file_type_magic TEXT,
  pe_imports      TEXT[],            -- null if not PE
  pe_sections     JSONB,             -- section metadata at baseline
  first_seen      TIMESTAMPTZ NOT NULL,
  last_seen       TIMESTAMPTZ NOT NULL,
  seen_count      INT DEFAULT 1,
  status          TEXT DEFAULT 'baseline'  -- baseline | modified | removed
);

-- One row per file change event that enters the pipeline
alerts (
  id                    UUID PRIMARY KEY,
  source_type           TEXT NOT NULL,    -- 'file_scan'
  file_path_hash        TEXT NOT NULL,    -- hashed path for privacy, not raw path
  file_hash             TEXT NOT NULL,
  writer_process        TEXT,
  writer_parent         TEXT,
  writer_lineage        TEXT[],
  normalized_payload    JSONB NOT NULL,   -- full StandardAlert as JSON
  received_at           TIMESTAMPTZ NOT NULL,
  status                TEXT,             -- open | closed | escalated
  heuristic_verdict     TEXT,
  metadata_score        FLOAT,
  classifier_confidence FLOAT
);

-- Entities seen across alerts: hashes, domains, processes
entities (
  id         UUID PRIMARY KEY,
  type       TEXT NOT NULL,   -- hash | domain | process | path
  value      TEXT NOT NULL,
  source     TEXT,            -- 'malwarebazaar' | 'virustotal' | 'otx' | 'local_scan'
  confidence FLOAT,           -- source-dependent: 2/72 VT != confirmed MalwareBazaar
  tags       TEXT[],          -- ['ransomware', 'trojan'] from feed
  first_seen TIMESTAMPTZ,
  last_seen  TIMESTAMPTZ,
  seen_count INT DEFAULT 1,
  UNIQUE (type, value)
);

-- Many-to-many: which alerts involved which entities
alert_entities (
  alert_id   UUID REFERENCES alerts(id),
  entity_id  UUID REFERENCES entities(id),
  PRIMARY KEY (alert_id, entity_id)
);

-- Final triage outcome
cases (
  id                UUID PRIMARY KEY,
  alert_id          UUID REFERENCES alerts(id),
  severity          TEXT,        -- low | medium | high | critical
  severity_score    FLOAT,
  confidence        FLOAT,
  explanation       TEXT,
  reasoning         TEXT,        -- LLM chain-of-thought, not shown to analyst
  structured_iocs   JSONB,
  recommended_action TEXT,
  decided_by        TEXT,        -- 'heuristic' | 'metadata_score' | 'agent'
  reviewed_by_human BOOLEAN DEFAULT FALSE,
  created_at        TIMESTAMPTZ NOT NULL
);

-- Local threat intelligence from feed pulls
threat_intel (
  id          UUID PRIMARY KEY,
  type        TEXT NOT NULL,   -- hash | domain | ip | url
  value       TEXT NOT NULL,
  source      TEXT NOT NULL,   -- 'urlhaus' | 'otx' | 'malwarebazaar'
  confidence  FLOAT,
  tags        TEXT[],
  first_seen  TIMESTAMPTZ,
  last_seen   TIMESTAMPTZ,
  UNIQUE (type, value)         -- upsert target
);

-- Eval runs
eval_runs (
  id                 UUID PRIMARY KEY,
  model_name         TEXT,
  prompt_version     TEXT,
  precision          FLOAT,
  recall             FLOAT,
  false_positive_rate FLOAT,
  false_negative_rate FLOAT,   -- more important than FP for security tools
  confidence_auc     FLOAT,    -- is confidence score actually discriminative?
  run_at             TIMESTAMPTZ,
  notes              TEXT
);
```

### Index strategy

```sql
-- Hash lookups (most frequent query)
CREATE INDEX idx_threat_intel_hash ON threat_intel(value) WHERE type = 'hash';
CREATE INDEX idx_entities_value ON entities(value);
CREATE INDEX idx_entities_type_value ON entities(type, value);

-- Alert queue processing
CREATE INDEX idx_alerts_status ON alerts(status) WHERE status = 'open';
CREATE INDEX idx_alerts_received ON alerts(received_at DESC);

-- Correlation queries (has this entity been seen before, recently?)
CREATE INDEX idx_alert_entities_entity ON alert_entities(entity_id);
CREATE INDEX idx_alert_entities_alert ON alert_entities(alert_id);

-- Case review queue
CREATE INDEX idx_cases_severity ON cases(severity_score DESC);
CREATE INDEX idx_cases_unreviewed ON cases(created_at DESC) WHERE reviewed_by_human = FALSE;
```

The `confidence` column on `entities` and `threat_intel` is deliberately kept.
A hash confirmed by MalwareBazaar with ransomware tags is not the same signal
as a hash seen by 2/72 VirusTotal engines. The Decision Agent needs this
distinction to reason correctly — conflating them produces miscalibrated verdicts.

---

## 11. The scheduler — two jobs, different rhythms

```python
# scheduler/jobs.py

scheduler = AsyncIOScheduler(jobstores={"default": SQLAlchemyJobStore(url=POSTGRES_URL)})

# Job 1: daily feed pull — bulk updates threat_intel table
scheduler.add_job(
    pull_threat_feeds,
    trigger=CronTrigger(hour=2, minute=0),   # 2am, low traffic
    id="daily_feed_pull",
    replace_existing=True,
    misfire_grace_time=3600                  # if it missed, run within 1hr
)

# Job 2: incremental file scan — runs every hour
scheduler.add_job(
    run_incremental_scan,
    trigger=IntervalTrigger(minutes=60),
    id="file_scan",
    replace_existing=True
)

async def run_incremental_scan():
    """
    Only processes files whose mtime has changed since last scan.
    Hash check catches the case where mtime was touched but content didn't change.
    """
    changed = get_mtime_changed_files(monitored_dirs, last_scan_time)
    for f in changed:
        new_hash = sha256(f)
        baseline = get_baseline(f.path)
        if baseline and baseline.file_hash == new_hash:
            continue  # mtime changed, content didn't — skip
        alert = file_scan_connector.normalize(
            file_scan_connector.fetch_single(f, new_hash, baseline)
        )
        await pipeline.process(alert)
    update_last_scan_time()
```

The Postgres-backed job store means the scheduler survives process restarts
without losing job history or misfires. This is the same pattern used in the
Commvault implementation — on-demand + scheduled, with the cache/baseline
check ensuring we never re-process what we already know.

---

## 12. Redaction before any LLM call

File paths can contain usernames, internal hostnames, and project names —
none of which should leave the local environment.

```python
def redact_for_llm(alert: StandardAlert) -> dict:
    """
    Strips PII from alert fields before any LLM API call.
    Raw data stays in Postgres; only redacted version goes to model.
    """
    return {
        "file_path": redact_path(alert.file_path),
        # /home/kartavya/projects/secret-proj/build.sh
        # → /home/[USER]/projects/[DIR]/[FILENAME].sh
        "writer_process": alert.writer_process,  # process names are not PII
        "writer_parent": alert.writer_parent,
        "writer_lineage": alert.writer_parent_chain,  # process names only
        "file_hash": alert.file_hash,
        "entropy": alert.entropy,
        # ... other structural fields pass through unchanged
    }
```

Redacted fields are logged separately so you can audit what was stripped.
The raw path is kept in Postgres for the analyst's case view — it is only
the LLM API call that never sees it.

---

## 13. What the LLM is doing that code cannot

It is worth being explicit about this, because the temptation in security
tooling is to add an LLM to things that are better done in code.

**Code handles:**
- Hash → reputation lookup (deterministic, binary)
- Entropy calculation (math)
- Magic bytes check (lookup table)
- PE import extraction (binary parsing)
- Heuristic rules (explicit logic)
- Entity history queries (SQL)

**LLM handles:**
- Synthesizing a combination of weak signals that no single rule covers
- "Unknown hash, but: high entropy, unexpected parent process, PE imports
  include VirtualAllocEx and CreateRemoteThread, appeared in /tmp,
  process also touched ~/.ssh 30 seconds prior — these individually are
  not conclusive but together suggest a staged payload"
- Producing an explanation that an analyst can actually act on and verify
- Handling novel combinations it has not been explicitly programmed to recognize

The LLM is not classifying the hash. It is doing contextual reasoning over a
structured evidence packet. That is the only role where it earns its place in
this pipeline.

---

## 14. What we explicitly chose not to build (and why)

**IP reputation for file scanning** — dropped. Delivery infrastructure is
always clean (CDNs, compromised legitimate sites). Checking source IPs adds
noise without signal for file events. Relevant for email scanning, not files.

**Full filesystem scan** — dropped. High churn directories (code repos, browser
cache, build artifacts) produce noise that drowns real signals. Targeted
monitoring of low-churn high-value paths is more useful and cheaper to run.

**File content analysis** — deliberately excluded. No file contents ever leave
the local environment. Hash + structural metadata (without content) is
sufficient for the signal we are after and preserves privacy for sensitive
documents.

**Real-time blocking** — not in scope. This is a triage and explanation system,
not an endpoint protection platform. Decisions go to a case queue for review.
Automated blocking requires a level of confidence calibration and testing
that is beyond a personal project scope, and the consequences of a false
positive (blocking a legitimate system binary) are severe.
