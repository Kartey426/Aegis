# Future Work

## Phase 2

### Windows process attribution
Current state: `process.py` returns `None` on non-Linux systems — scanner works but writer process is unknown.

Three options (in order of signal quality):

1. **Sysmon connector** — deploy Sysinternals Sysmon with Event ID 11 (FileCreate) and Event ID 1 (ProcessCreate). Captures at kernel driver level, no race condition. Add a `WindowsEventLogConnector` implementing the existing `Connector` interface. Zero changes to downstream logic.

2. **`psutil` cross-platform attribution** — `psutil.process_iter` + `proc.open_files()` works on both Linux and Windows. Same racy best-effort as `/proc` scanning but removes the platform fork. Could replace the current Linux `/proc` implementation entirely.

3. **`ReadDirectoryChangesW`** — Windows API, more reliable than psutil scanning, but Windows-only and complex to implement.

### Auditd integration (Linux)
Replace inotify + `/proc` polling with `auditd` rules:
```
-w /usr/bin -p wa -k binary_modification
-w ~/.ssh -p wa -k ssh_modification
```
Captures PID, process name, UID, and syscall atomically — no race condition. Current inotify + `/proc` approach is sufficient for Phase 1 proof-of-concept.

### Alert retention policy
Add a scheduled cleanup job to delete closed/benign alerts older than a configurable threshold.
- Add `alert_retention_days: int = 90` to `settings.py`
- Add APScheduler job in `scheduler/jobs.py` that runs weekly
- Closed cases older than threshold have no operational value

### Postgres table partitioning
As alert volume grows, partition the `alerts` table by month on `received_at`.
- Add `postgresql_partition_by="RANGE (received_at)"` to `Alert.__table_args__`
- Monthly partitions make dropping old data instant (`ALTER TABLE DROP PARTITION`) — no vacuum, no index bloat
- Relevant at ~50M+ rows; not needed for initial deployment

### JSONB payload pruning
`normalized_payload` JSONB on `alerts` duplicates data already in structured columns (~3–5 KB per row). Null it out after a case is decided — the structured columns are what analysts need. Reduces storage by ~80% per closed alert.

---

## Phase 3

### Email connector
Third structurally different signal type — proves vendor-agnostic claim. Brings back phishing-specific heuristics: SPF/DKIM/DMARC checks, lookalike domain detection.

### Network event monitoring
Outbound connection IPs from suspicious processes become worth checking once network monitoring is added. IP reputation lookup was intentionally dropped from file scanning (attackers use CDNs, not raw IPs) but is useful here. Feodo Tracker bulk feed (botnet C2 IPs) becomes relevant at this point.

### MalwareBazaar Hunting API
Proactive hunting for malware variants by YARA rule, imphash, tlsh (fuzzy hash), file type, or tag. Not needed for exact hash lookups in Phase 1. Useful for finding variants of a known malware family once the core pipeline is stable.

### DistilBERT classifier upgrade
Replace TF-IDF + logistic regression baseline classifier with DistilBERT for the log-alert and email connectors. Measure precision/recall delta in the eval harness before switching.
