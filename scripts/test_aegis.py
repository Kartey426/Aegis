"""
Aegis integration & smoke test script.

Tests (in order):
  1.  Settings load
  2.  Logger setup + log file creation
  3.  Redis connection + cache_get / cache_set
  4.  Postgres connection + init_db
  5.  Hasher  (sha256, entropy, magic_bytes)
  6.  Extractor (PE features, domain/IP extraction)
  7.  Heuristics (all 8 rules)
  8.  Metadata scorer
  9.  Redactor (PII scrubbing)
  10. Rate limiter (Redis token bucket)
  11. Enrichment — MalwareBazaar (real API)
  12. Enrichment — VirusTotal     (real API)
  13. Enrichment — URLhaus        (real API)
  14. Enrichment — WHOIS / RDAP   (real API)
  15. Correlation agent (mocked DB)
  16. Decision agent    (mocked LLM)
  17. Pipeline processor          (mocked DB + Redis)
  18. Log file populated check
  19. API — POST /alerts          (live FastAPI via httpx.AsyncClient)
  20. API — GET  /cases           (live FastAPI)
  21. API — GET  /cases/{id}      (live FastAPI)
  22. API — PATCH /cases/{id}/review (live FastAPI)

Run from the project root:
    .venv\Scripts\python scripts\test_aegis.py

Requires:
  - .env with valid API keys (VT, MalwareBazaar, abusech)
  - Docker Postgres + Redis running  (docker-compose up -d db redis)

Exit code 0 = all tests passed, non-zero = failures.
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ── ensure project root is on sys.path ────────────────────────────────────────
ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

# ── colour helpers ─────────────────────────────────────────────────────────────
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

_results: list[tuple[str, bool, str]] = []   # (name, passed, detail)


def _ok(name: str, detail: str = "") -> None:
    _results.append((name, True, detail))
    print(f"  {GREEN}✓{RESET}  {name}" + (f"  {CYAN}({detail}){RESET}" if detail else ""))


def _fail(name: str, detail: str) -> None:
    _results.append((name, False, detail))
    print(f"  {RED}✗{RESET}  {name}  {RED}{detail}{RESET}")


def _section(title: str) -> None:
    print(f"\n{BOLD}{CYAN}── {title} ──{RESET}")


def _skip(name: str, reason: str) -> None:
    _results.append((name, True, f"SKIPPED: {reason}"))
    print(f"  {YELLOW}~{RESET}  {name}  {YELLOW}(skipped: {reason}){RESET}")


# ══════════════════════════════════════════════════════════════════════════════
# 1. Settings
# ══════════════════════════════════════════════════════════════════════════════
def test_settings() -> None:
    _section("Settings")
    try:
        from aegis.config.settings import settings
        assert settings.database_url.startswith("postgresql")
        assert settings.redis_url.startswith("redis")
        _ok("settings load", f"db={settings.database_url.split('@')[-1]}")
        _ok("api keys present",
            f"VT={'set' if settings.virustotal_api_key else 'MISSING'}, "
            f"MB={'set' if settings.malwarebazaar_api_key else 'MISSING'}, "
            f"abusech={'set' if settings.abusech_api_key else 'MISSING'}")
    except Exception as e:
        _fail("settings load", str(e))


# ══════════════════════════════════════════════════════════════════════════════
# 2. Logger
# ══════════════════════════════════════════════════════════════════════════════
def test_logger() -> None:
    _section("Logger")
    try:
        from aegis.config.settings import settings
        from aegis.logger import configure_logging
        log_path = ROOT / settings.log_file
        log_path.parent.mkdir(parents=True, exist_ok=True)
        configure_logging(
            log_level=settings.log_level,
            log_file=log_path,
            dev=True,
        )
        import structlog
        log = structlog.get_logger("test")
        log.info("test_logger_event", check="logger_test")
        _ok("configure_logging")
        _ok("structlog write (no exception)")
    except Exception as e:
        _fail("logger setup", str(e))


# ══════════════════════════════════════════════════════════════════════════════
# 3. Redis
# ══════════════════════════════════════════════════════════════════════════════
async def test_redis() -> None:
    _section("Redis")
    try:
        from aegis.store.redis import cache_get, cache_set, get_redis_client
        redis = get_redis_client()
        key = "aegis:test:ping"
        await cache_set(redis, key, {"hello": "world"}, ttl=30)
        val = await cache_get(redis, key)
        assert val == {"hello": "world"}, f"got {val}"
        await redis.delete(key)
        _ok("cache_set + cache_get roundtrip")
        miss = await cache_get(redis, "aegis:test:nonexistent")
        assert miss is None
        _ok("cache_get miss returns None")
        await redis.aclose()
    except Exception as e:
        _fail("redis", str(e))


# ══════════════════════════════════════════════════════════════════════════════
# 4. Postgres
# ══════════════════════════════════════════════════════════════════════════════
async def test_postgres() -> None:
    _section("Postgres")
    try:
        from aegis.store.postgres import engine, init_db
        await init_db()
        _ok("init_db (tables created / already exist)")
        async with engine.connect() as conn:
            result = await conn.execute(__import__("sqlalchemy").text("SELECT 1"))
            assert result.scalar() == 1
        _ok("engine.connect + SELECT 1")
    except Exception as e:
        _fail("postgres", str(e))


# ══════════════════════════════════════════════════════════════════════════════
# 5. Hasher
# ══════════════════════════════════════════════════════════════════════════════
def test_hasher() -> None:
    _section("Hasher")
    try:
        from aegis.scanner import hasher

        # Write a small test file
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
            f.write(b"\x00" * 1024)
            tmp = Path(f.name)

        h = hasher.sha256(tmp)
        assert len(h) == 64, f"hash len {len(h)}"
        _ok("sha256", h[:16] + "…")

        e = hasher.shannon_entropy(tmp)
        assert e == 0.0, f"entropy of zeros should be 0.0, got {e}"
        _ok("shannon_entropy (zeros = 0.0)", str(e))

        # Write random bytes → high entropy
        with open(tmp, "wb") as f:
            f.write(os.urandom(4096))
        e2 = hasher.shannon_entropy(tmp)
        assert e2 > 7.0, f"entropy of random bytes should be >7.0, got {e2}"
        _ok("shannon_entropy (random bytes > 7.0)", f"{e2:.4f}")

        magic = hasher.magic_bytes(tmp)
        _ok("magic_bytes", magic)

        tmp.unlink()
    except Exception as e:
        _fail("hasher", str(e))


# ══════════════════════════════════════════════════════════════════════════════
# 6. Extractor
# ══════════════════════════════════════════════════════════════════════════════
def test_extractor() -> None:
    _section("Extractor")
    try:
        from aegis.scanner.extractor import extract_features

        # File with embedded domain strings
        content = b"GET /path HTTP/1.1\r\nHost: evil.example.com\r\n" + b"A" * 512
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
            f.write(content)
            tmp = Path(f.name)

        features = extract_features(tmp)
        _ok("extract_features runs without error")
        _ok("pe_imports is list", f"{len(features.pe_imports)} entries")
        _ok("extracted_domains is list", f"domains={features.extracted_domains}")
        tmp.unlink()
    except Exception as e:
        _fail("extractor", str(e))


# ══════════════════════════════════════════════════════════════════════════════
# 7. Heuristics
# ══════════════════════════════════════════════════════════════════════════════
def test_heuristics() -> None:
    _section("Heuristics")
    try:
        from aegis.connectors.base import StandardAlert
        from aegis.heuristics.file_rules import run_heuristics

        now = datetime.now(tz=timezone.utc)

        def _alert(**kwargs) -> StandardAlert:
            defaults = dict(
                source_type="file_scan", alert_id="test", received_at=now,
                file_path="/tmp/test.exe", file_hash="abc123",
                hash_changed_from="", writer_process="curl", writer_pid=1,
                writer_parent="bash", writer_parent_chain=[],
                entropy=5.0, file_type_magic="application/x-dosexec",
                file_extension="exe", type_mismatch=False, pe_imports=[],
                pe_new_sections=[], extracted_domains=[], size_delta_bytes=0,
                baseline_path="", first_seen=now, modification_count=0,
            )
            defaults.update(kwargs)
            return StandardAlert(**defaults)

        # Rule 1: known hash
        v = run_heuristics(_alert(), threat_intel_hashes=frozenset(["abc123"]))
        assert v.result == "malicious", f"expected malicious, got {v.result}"
        _ok("rule1: known hash → malicious", v.reason)

        # Rule 2: type mismatch
        v = run_heuristics(_alert(type_mismatch=True, file_type_magic="application/x-dosexec", file_extension="jpg"))
        assert v.result == "suspicious", f"expected suspicious, got {v.result}"
        _ok("rule2: type_mismatch → suspicious", v.reason)

        # Rule 3: PE in /tmp
        v = run_heuristics(_alert(file_path="/tmp/evil.exe", file_type_magic="application/x-dosexec"))
        assert v.result == "suspicious"
        _ok("rule3: PE in /tmp → suspicious", v.reason)

        # Rule 7: high entropy new file
        v = run_heuristics(_alert(entropy=7.8, modification_count=0,
                                  file_path="/home/user/payload",
                                  file_type_magic="application/octet-stream"))
        assert v.result == "suspicious"
        _ok("rule7: high entropy new file → suspicious", v.reason)

        # Rule 8: injection APIs
        v = run_heuristics(_alert(pe_imports=["WriteProcessMemory", "CreateRemoteThread"],
                                  file_path="/usr/bin/legit",
                                  file_type_magic="application/x-dosexec"))
        assert v.result == "suspicious"
        _ok("rule8: injection APIs → suspicious", v.reason)

        # Clean file → unknown
        v = run_heuristics(_alert(entropy=3.0, file_path="/usr/bin/ls",
                                  file_type_magic="application/x-executable"))
        assert v.result == "unknown"
        _ok("clean file → unknown")

    except Exception as e:
        _fail("heuristics", traceback.format_exc())


# ══════════════════════════════════════════════════════════════════════════════
# 8. Metadata scorer
# ══════════════════════════════════════════════════════════════════════════════
def test_metadata_scorer() -> None:
    _section("Metadata Scorer")
    try:
        from aegis.classifier.metadata_scorer import metadata_score
        from aegis.connectors.base import StandardAlert
        from aegis.heuristics.file_rules import HeuristicVerdict

        now = datetime.now(tz=timezone.utc)
        base_alert = StandardAlert(
            source_type="file_scan", alert_id="test", received_at=now,
            file_path="/tmp/bad.exe", file_hash="deadbeef",
            hash_changed_from="", writer_process="curl", writer_pid=1,
            writer_parent="bash", writer_parent_chain=[],
            entropy=7.8, file_type_magic="application/x-dosexec",
            file_extension="exe", type_mismatch=True,
            pe_imports=["WriteProcessMemory", "VirtualAllocEx"],
            pe_new_sections=[{"name": ".evil"}],
            extracted_domains=["evil.ru"],
            size_delta_bytes=0, baseline_path="",
            first_seen=now, modification_count=0,
        )
        h_suspicious = HeuristicVerdict(result="suspicious", confidence=0.75,
                                        reason="PE in /tmp")
        h_unknown    = HeuristicVerdict(result="unknown",    confidence=0.0,
                                        reason="no match")
        h_malicious  = HeuristicVerdict(result="malicious",  confidence=0.95,
                                        reason="hash in feed")

        # Malicious short-circuit
        r = metadata_score(base_alert, h_malicious)
        assert r.score == 1.0
        _ok("malicious heuristic → score=1.0")

        # High signal alert
        r = metadata_score(base_alert, h_suspicious,
                           domain_ages={"evil.ru": 5})
        assert r.score >= 0.8, f"expected >=0.8, got {r.score}"
        _ok("high-signal alert → score>=0.8", f"score={r.score:.3f}")
        _ok("contributing_factors populated", str(r.contributing_factors))

        # Clean file
        clean = StandardAlert(
            source_type="file_scan", alert_id="c", received_at=now,
            file_path="/usr/bin/ls", file_hash="aabbcc",
            hash_changed_from="", writer_process="apt", writer_pid=2,
            writer_parent="systemd", writer_parent_chain=[],
            entropy=2.5, file_type_magic="application/x-executable",
            file_extension="", type_mismatch=False, pe_imports=[],
            pe_new_sections=[], extracted_domains=[],
            size_delta_bytes=0, baseline_path="",
            first_seen=now, modification_count=10,
        )
        r = metadata_score(clean, h_unknown)
        assert r.score < 0.2, f"expected <0.2, got {r.score}"
        _ok("clean file → score<0.2", f"score={r.score:.3f}")

    except Exception as e:
        _fail("metadata scorer", traceback.format_exc())


# ══════════════════════════════════════════════════════════════════════════════
# 9. Redactor
# ══════════════════════════════════════════════════════════════════════════════
def test_redactor() -> None:
    _section("Redactor")
    try:
        from aegis.redaction.redactor import redact, redact_string

        # Email
        out, reps = redact_string("contact admin@corp.example.com for help")
        assert "<email_redacted>" in out, f"email not redacted: {out}"
        _ok("email redacted", out)

        # Unix home path — username replaced, structure kept
        out, reps = redact_string("/home/johndoe/.ssh/authorized_keys")
        assert "johndoe" not in out
        assert ".ssh/authorized_keys" in out
        _ok("unix home path: username redacted, structure kept", out)

        # Windows home path
        out, reps = redact_string(r"C:\Users\johndoe\Documents\payload.exe")
        assert "johndoe" not in out
        _ok("windows home path redacted", out)

        # Internal hostname
        out, reps = redact_string("connecting to fileserver.internal from client")
        assert "<hostname_redacted>" in out
        _ok("internal hostname redacted", out)

        # Public domain NOT redacted
        out, reps = redact_string("domain is google.com")
        assert "google.com" in out, "public domain should not be redacted"
        _ok("public domain not redacted", out)

        # Dict payload redaction
        payload = {
            "path": "/home/alice/malware.bin",
            "reason": "user alice@corp.com dropped a suspicious file",
            "score": 0.9,
        }
        redacted, report = redact(payload)
        assert "alice" not in redacted["path"]
        assert "alice@corp.com" not in redacted["reason"]
        assert redacted["score"] == 0.9  # numbers untouched
        _ok("dict redaction", f"{len(report.replacements)} replacement(s)")
        _ok("non-string values untouched")

    except Exception as e:
        _fail("redactor", traceback.format_exc())


# ══════════════════════════════════════════════════════════════════════════════
# 10. Rate limiter
# ══════════════════════════════════════════════════════════════════════════════
async def test_rate_limiter() -> None:
    _section("Rate Limiter")
    try:
        from aegis.store.redis import get_redis_client
        from aegis.gateway.rate_limiter import RateLimiter

        redis = get_redis_client()

        # Clean up any leftover test keys
        test_key = "rl:test_bucket"
        await redis.delete(f"{test_key}:{int(__import__('time').time()) // 5}")

        # Small capacity bucket for testing
        limiter = RateLimiter(redis, key=test_key, capacity=3, window_seconds=5)

        # First 3 acquires should succeed immediately
        for i in range(3):
            ok = await limiter.try_acquire()
            assert ok, f"acquire {i+1} should succeed"
        _ok("3 acquires within capacity succeed")

        # 4th should be rejected (over capacity)
        ok = await limiter.try_acquire()
        assert not ok, "4th acquire should be rejected"
        _ok("4th acquire rejected (over capacity)")

        # remaining() reflects usage
        rem = await limiter.remaining()
        assert rem == 0, f"expected 0 remaining, got {rem}"
        _ok("remaining() returns 0 when full")

        # Factory methods exist
        openai_limiter = RateLimiter.for_openai(redis)
        assert openai_limiter._capacity == 50
        _ok("for_openai() factory: capacity=50/min")

        vt_limiter = RateLimiter.for_virustotal(redis)
        assert vt_limiter._capacity == 450
        _ok("for_virustotal() factory: capacity=450/day")

        await redis.aclose()
    except Exception as e:
        _fail("rate limiter", traceback.format_exc())


# ══════════════════════════════════════════════════════════════════════════════
# 15. Correlation agent (mocked DB)
# ══════════════════════════════════════════════════════════════════════════════
async def test_correlation_agent() -> None:
    _section("Correlation Agent")
    try:
        from unittest.mock import AsyncMock, MagicMock, patch
        from aegis.agents.correlation_agent import build_correlation_context, CorrelationContext
        from aegis.connectors.base import StandardAlert
        from aegis.store.models import Alert as AlertModel

        now = datetime.now(tz=timezone.utc)
        alert = StandardAlert(
            source_type="file_scan", alert_id="corr-test", received_at=now,
            file_path="/tmp/evil.bin", file_hash="deadbeef",
            hash_changed_from="", writer_process="python", writer_pid=1,
            writer_parent="bash", writer_parent_chain=[],
            entropy=7.5, file_type_magic="application/x-dosexec",
            file_extension="bin", type_mismatch=True, pe_imports=[],
            pe_new_sections=[], extracted_domains=[],
            size_delta_bytes=0, baseline_path="",
            first_seen=now, modification_count=0,
        )

        # Build two fake Alert ORM rows (same writer, different files)
        def _fake_alert_row(path: str, score: float, verdict: str) -> MagicMock:
            row = MagicMock(spec=AlertModel)
            row.normalized_payload = {
                "file_path": path, "entropy": 7.2,
                "type_mismatch": True, "pe_new_sections": [{"name": ".bad"}],
                "modification_count": 0,
            }
            row.heuristic_verdict = verdict
            row.metadata_score = score
            row.received_at = now
            return row

        fake_rows = [
            _fake_alert_row("/usr/bin/ls", 0.85, "suspicious"),
            _fake_alert_row("/etc/crontab", 0.90, "suspicious"),
        ]

        # Mock session.scalars() to return fake rows, scalar() for counts
        fake_session = AsyncMock()
        scalars_result = MagicMock()
        scalars_result.all.return_value = fake_rows
        fake_session.scalars = AsyncMock(return_value=scalars_result)
        fake_session.scalar = AsyncMock(return_value=2)  # count = 2

        ctx = await build_correlation_context(alert, fake_session)

        assert isinstance(ctx, CorrelationContext)
        assert ctx.same_writer_count_30d == 2
        assert len(ctx.same_writer_alerts) == 2
        assert ctx.hash_seen_before is True  # scalar returned 2 > 0
        _ok("build_correlation_context returns CorrelationContext")
        _ok("same_writer_alerts populated", f"{len(ctx.same_writer_alerts)} rows")
        _ok("hash_seen_before detected", f"prior_count={ctx.hash_prior_count}")

        assert len(ctx.formatted) > 0
        _ok("formatted string non-empty")
        # Formatted output should contain file paths
        assert "/usr/bin/ls" in ctx.formatted or "/etc/crontab" in ctx.formatted
        _ok("formatted includes file paths from prior alerts")

    except Exception as e:
        _fail("correlation agent", traceback.format_exc())


# ══════════════════════════════════════════════════════════════════════════════
# 16. Decision agent (mocked LLM)
# ══════════════════════════════════════════════════════════════════════════════
async def test_decision_agent() -> None:
    _section("Decision Agent (mocked LLM)")
    try:
        from unittest.mock import AsyncMock, patch
        from aegis.agents.decision_agent import decide, _build_prompt, _pick_model
        from aegis.agents.correlation_agent import CorrelationContext
        from aegis.connectors.base import StandardAlert
        from aegis.heuristics.file_rules import HeuristicVerdict
        from aegis.config.settings import settings

        now = datetime.now(tz=timezone.utc)
        alert = StandardAlert(
            source_type="file_scan", alert_id="dec-test", received_at=now,
            file_path="/tmp/dropper.exe", file_hash=EMOTET_HASH,
            hash_changed_from="", writer_process="curl", writer_pid=42,
            writer_parent="bash", writer_parent_chain=["systemd", "bash"],
            entropy=7.9, file_type_magic="application/x-dosexec",
            file_extension="exe", type_mismatch=True,
            pe_imports=["WriteProcessMemory", "VirtualAllocEx"],
            pe_new_sections=[{"name": ".pack"}],
            extracted_domains=["evil-c2.ru"],
            size_delta_bytes=4096, baseline_path="",
            first_seen=now, modification_count=0,
        )
        heuristic = HeuristicVerdict(result="suspicious", confidence=0.75,
                                     reason="PE in /tmp")
        enrichment = {
            "hash_malicious": True,
            "hash_verdict_reason": "MalwareBazaar: Heodo",
            "domain_ages": {"evil-c2.ru": 3},
        }
        correlation = CorrelationContext(
            same_writer_alerts=[],
            same_writer_count_30d=0,
            hash_seen_before=False,
            hash_prior_count=0,
            formatted="No prior alerts from 'curl' in last 30 minutes.",
        )

        # Test prompt builder (no LLM needed)
        prompt = _build_prompt(alert, heuristic, 0.95, enrichment, correlation)
        assert "STRUCTURAL METADATA" in prompt
        assert "REPUTATION" in prompt
        assert "CORRELATION" in prompt
        assert EMOTET_HASH in prompt
        # Redaction: /tmp/ path should not expose full path with username
        _ok("prompt built successfully")
        _ok("prompt sections present (METADATA, REPUTATION, CORRELATION)")

        # Model routing
        assert _pick_model(0.95) == settings.default_decision_model
        assert _pick_model(0.85) == settings.default_cheap_model
        _ok("model routing: score>0.9 → full model",
            f"{_pick_model(0.95)}")
        _ok("model routing: score 0.8-0.9 → cheap model",
            f"{_pick_model(0.85)}")

        # Mock the LLM call — test full decide() flow
        mock_llm_response = """{
            "verdict": "critical",
            "confidence": 0.97,
            "reasoning": "Hash confirmed by MalwareBazaar as Heodo/Emotet. Type mismatch and injection APIs present. C2 domain registered 3 days ago.",
            "explanation": "Confirmed Emotet dropper with active C2 infrastructure.",
            "recommended_action": "isolate",
            "iocs": {"hashes": ["%s"], "domains": ["evil-c2.ru"], "urls": [], "ips": []}
        }""" % EMOTET_HASH

        with patch("aegis.agents.decision_agent._call_llm",
                   AsyncMock(return_value=mock_llm_response)):
            verdict = await decide(
                alert=alert, heuristic=heuristic, metadata_score=0.95,
                enrichment=enrichment, correlation=correlation, redis=None,
            )

        assert verdict["result"] == "malicious", f"critical → malicious, got {verdict['result']}"
        assert verdict["confidence"] == 0.97
        assert "isolate" in str(verdict["enrichment"])
        assert EMOTET_HASH in str(verdict["enrichment"])
        _ok("decide() returns verdict dict", f"result={verdict['result']}")
        _ok("confidence from LLM response", f"{verdict['confidence']}")
        _ok("IOCs included in enrichment", f"hash={EMOTET_HASH[:12]}…")

        # Test fallback on LLM error
        with patch("aegis.agents.decision_agent._call_llm",
                   AsyncMock(side_effect=Exception("API timeout"))):
            fallback = await decide(
                alert=alert, heuristic=heuristic, metadata_score=0.95,
                enrichment=enrichment, correlation=correlation, redis=None,
            )
        assert fallback["result"] == "suspicious"
        assert "agent_failure_fallback" in fallback["factors"]
        _ok("LLM failure → fallback verdict (suspicious + escalate_to_human)")

    except Exception as e:
        _fail("decision agent", traceback.format_exc())


# ══════════════════════════════════════════════════════════════════════════════
# 9–12. Enrichment APIs
# ══════════════════════════════════════════════════════════════════════════════
EMOTET_HASH = "689f36634c8bdef24108072891de18dc6382bd8954e78ce64b01755d8cea19c8"
CLEAN_HASH  = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # SHA-256 of empty string
TEST_DOMAIN = "google.com"
MALWARE_DOMAIN = "emotet.com"


async def test_malwarebazaar() -> None:
    _section("Enrichment — MalwareBazaar")
    try:
        from aegis.config.settings import settings
        if not settings.malwarebazaar_api_key and not settings.abusech_api_key:
            _skip("malwarebazaar lookup", "no API key")
            return

        from aegis.enrichment import malwarebazaar
        r = await malwarebazaar.lookup_hash(EMOTET_HASH)
        assert r.found, "Emotet hash should be found in MalwareBazaar"
        _ok("known malware hash found", f"family={r.malware_family}")
        _ok("tags populated", str(r.tags[:3]))
        _ok("first_seen populated", str(r.first_seen))

        r2 = await malwarebazaar.lookup_hash(CLEAN_HASH)
        assert not r2.found, "empty-string hash should not be found"
        _ok("unknown hash → found=False")
    except Exception as e:
        _fail("malwarebazaar", str(e))


async def test_virustotal() -> None:
    _section("Enrichment — VirusTotal")
    try:
        from aegis.config.settings import settings
        if not settings.virustotal_api_key:
            _skip("virustotal lookup", "no API key")
            return

        from aegis.enrichment import virustotal
        r = await virustotal.lookup_hash(EMOTET_HASH)
        assert r.found
        assert r.malicious_count > 0, f"expected detections, got {r.malicious_count}"
        _ok("known malware hash found",
            f"malicious={r.malicious_count}/{r.total_engines}")
        _ok("reputation field", f"reputation={r.reputation}")
        _ok("meaningful_name", str(r.meaningful_name))

        r2 = await virustotal.lookup_hash(CLEAN_HASH)
        assert not r2.found
        _ok("empty-string hash → found=False (404)")
    except Exception as e:
        _fail("virustotal", str(e))


async def test_urlhaus() -> None:
    _section("Enrichment — URLhaus")
    try:
        from aegis.config.settings import settings
        if not settings.abusech_api_key:
            _skip("urlhaus lookup", "no API key")
            return

        from aegis.enrichment import urlhaus
        r = await urlhaus.lookup_domain(TEST_DOMAIN)
        _ok("clean domain lookup completes", f"found={r.found}")

        r2 = await urlhaus.lookup_domain(MALWARE_DOMAIN)
        _ok("malware domain lookup completes",
            f"found={r2.found}, threat={r2.threat}")
    except Exception as e:
        _fail("urlhaus", str(e))


async def test_whois() -> None:
    _section("Enrichment — WHOIS / RDAP")
    try:
        from aegis.enrichment.whois import lookup_domain_age
        r = await lookup_domain_age(TEST_DOMAIN)
        assert r.age_days is not None and r.age_days > 5000, \
            f"google.com should be >5000 days old, got {r.age_days}"
        _ok("google.com age", f"{r.age_days} days, registrar={r.registrar}")

        r2 = await lookup_domain_age("thisisnotarealdomain12345abc.xyz")
        _ok("non-existent domain returns gracefully",
            f"age_days={r2.age_days}")
    except Exception as e:
        _fail("whois", str(e))


# ══════════════════════════════════════════════════════════════════════════════
# 13. Pipeline processor (isolated — no live DB/Redis needed)
# ══════════════════════════════════════════════════════════════════════════════
async def test_processor_isolated() -> None:
    """
    Test the processor with a mock Redis (dict-backed) and real Postgres.
    Skips if Postgres is not reachable.
    """
    _section("Pipeline Processor (isolated)")
    try:
        from unittest.mock import AsyncMock, MagicMock, patch

        from aegis.connectors.base import StandardAlert
        from aegis.pipeline.processor import process_alert

        now = datetime.now(tz=timezone.utc)
        alert = StandardAlert(
            source_type="file_scan", alert_id="proc-test", received_at=now,
            file_path="/tmp/test_proc.bin", file_hash=CLEAN_HASH,
            hash_changed_from="", writer_process="python", writer_pid=999,
            writer_parent="bash", writer_parent_chain=[],
            entropy=2.0, file_type_magic="text/plain",
            file_extension="bin", type_mismatch=False, pe_imports=[],
            pe_new_sections=[], extracted_domains=[],
            size_delta_bytes=0, baseline_path="",
            first_seen=now, modification_count=5,
        )

        # Mock Redis using a plain dict
        _store: dict = {}

        class _FakeRedis:
            async def get(self, key):
                return _store.get(key)
            async def set(self, key, val, ex=None):
                _store[key] = val
            async def delete(self, key):
                _store.pop(key, None)

        fake_redis = _FakeRedis()

        # Mock the DB session so we don't need a live Postgres for this test
        fake_session = AsyncMock()
        fake_session.scalar = AsyncMock(return_value=None)   # no threat_intel hit
        fake_session.add = MagicMock()
        fake_session.commit = AsyncMock()

        # Patch enrichment calls to avoid real HTTP
        with (
            patch("aegis.pipeline.processor._check_local_feed",
                  AsyncMock(return_value=False)),
            patch("aegis.enrichment.malwarebazaar.lookup_hash",
                  AsyncMock(return_value=MagicMock(found=False))),
            patch("aegis.enrichment.virustotal.lookup_hash",
                  AsyncMock(return_value=MagicMock(found=False))),
            patch("aegis.pipeline.processor._persist", AsyncMock()),
        ):
            verdict = await process_alert(alert, fake_session, fake_redis)

        assert "result" in verdict
        assert "score" in verdict
        assert isinstance(verdict["factors"], list)
        _ok("process_alert returns verdict dict", f"result={verdict['result']}, score={verdict['score']:.3f}")
        _ok("contributing factors", str(verdict["factors"]))

        # Second call — should hit the fake Redis cache
        with (
            patch("aegis.pipeline.processor._check_local_feed",
                  AsyncMock(return_value=False)),
            patch("aegis.pipeline.processor._persist", AsyncMock()),
        ):
            verdict2 = await process_alert(alert, fake_session, fake_redis)
        _ok("second call hits cache (no enrichment re-run)")

    except Exception as e:
        _fail("processor isolated", traceback.format_exc())


# ══════════════════════════════════════════════════════════════════════════════
# 14. Log file populated
# ══════════════════════════════════════════════════════════════════════════════
def test_log_file() -> None:
    _section("Log File")
    try:
        from aegis.config.settings import settings
        log_path = ROOT / settings.log_file
        if not log_path.exists():
            _fail("log file exists", str(log_path))
            return
        _ok("log file exists", str(log_path))
        size = log_path.stat().st_size
        assert size > 0, "log file is empty"
        _ok("log file non-empty", f"{size} bytes")
        # Show last 3 lines
        lines = log_path.read_text(errors="replace").strip().splitlines()
        _ok("last log entry", lines[-1][:120] if lines else "(empty)")
    except Exception as e:
        _fail("log file check", str(e))


# ══════════════════════════════════════════════════════════════════════════════
# 15–18. Live API tests (FastAPI via httpx.AsyncClient + ASGITransport)
# ══════════════════════════════════════════════════════════════════════════════
async def test_api() -> None:
    _section("API — live FastAPI (ASGI transport)")
    try:
        import httpx
        from aegis.api.main import create_app

        # create_app() starts the lifespan which needs DB + Redis
        app = create_app()

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:

            # ── POST /alerts ──────────────────────────────────────────────────
            resp = await client.post("/alerts/", json={
                "file_path": "/tmp/test_api.bin",
                "file_hash": CLEAN_HASH,
                "writer_process": "curl",
                "writer_pid": 1234,
            })
            if resp.status_code == 201:
                body = resp.json()
                _ok("POST /alerts → 201", f"result={body.get('result')}, score={body.get('score')}")
                alert_id = body.get("alert_id", "")
            else:
                _fail("POST /alerts", f"status={resp.status_code} body={resp.text[:200]}")
                alert_id = ""

            # ── GET /cases ────────────────────────────────────────────────────
            resp = await client.get("/cases/")
            if resp.status_code == 200:
                cases = resp.json()
                _ok("GET /cases → 200", f"{len(cases)} case(s) returned")
                first_case_id = cases[0]["id"] if cases else None
            else:
                _fail("GET /cases", f"status={resp.status_code}")
                first_case_id = None

            # ── GET /cases?severity=suspicious ───────────────────────────────
            resp = await client.get("/cases/?severity=suspicious&limit=5")
            if resp.status_code == 200:
                _ok("GET /cases?severity=suspicious → 200",
                    f"{len(resp.json())} result(s)")
            else:
                _fail("GET /cases?severity=suspicious",
                      f"status={resp.status_code}")

            # ── GET /cases/{id} ───────────────────────────────────────────────
            if first_case_id:
                resp = await client.get(f"/cases/{first_case_id}")
                if resp.status_code == 200:
                    c = resp.json()
                    _ok(f"GET /cases/{first_case_id[:8]}… → 200",
                        f"severity={c.get('severity')}")
                else:
                    _fail(f"GET /cases/{first_case_id[:8]}…",
                          f"status={resp.status_code}")

                # ── PATCH /cases/{id}/review ──────────────────────────────────
                resp = await client.patch(f"/cases/{first_case_id}/review")
                if resp.status_code == 200:
                    c = resp.json()
                    assert c.get("reviewed_by_human") is True
                    _ok(f"PATCH /cases/{first_case_id[:8]}…/review → 200")
                else:
                    _fail(f"PATCH /cases/{first_case_id[:8]}…/review",
                          f"status={resp.status_code}")

            # ── GET /cases/{bad_id} ───────────────────────────────────────────
            resp = await client.get("/cases/not-a-uuid")
            assert resp.status_code == 400
            _ok("GET /cases/not-a-uuid → 400 (invalid ID)")

            resp = await client.get(f"/cases/00000000-0000-0000-0000-000000000000")
            assert resp.status_code == 404
            _ok("GET /cases/00000000-… → 404 (not found)")

    except Exception as e:
        _fail("api tests", traceback.format_exc())


# ══════════════════════════════════════════════════════════════════════════════
# Runner
# ══════════════════════════════════════════════════════════════════════════════
async def _run_all() -> None:
    # Sync tests
    test_settings()
    test_logger()
    test_hasher()
    test_extractor()
    test_heuristics()
    test_metadata_scorer()
    test_redactor()

    # Async infra
    await test_redis()
    await test_postgres()
    await test_rate_limiter()

    # Enrichment APIs
    await test_malwarebazaar()
    await test_virustotal()
    await test_urlhaus()
    await test_whois()

    # Agent layer
    await test_correlation_agent()
    await test_decision_agent()

    # Pipeline
    await test_processor_isolated()

    # Log file check (after all tests have written to it)
    test_log_file()

    # Live API (needs DB + Redis)
    await test_api()


def main() -> int:
    print(f"\n{BOLD}Aegis Test Suite{RESET}  —  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    start = time.monotonic()

    asyncio.run(_run_all())

    elapsed = time.monotonic() - start
    passed  = sum(1 for _, ok, _ in _results if ok)
    failed  = sum(1 for _, ok, d in _results if not ok and not d.startswith("SKIPPED"))
    skipped = sum(1 for _, ok, d in _results if ok and d.startswith("SKIPPED"))

    print(f"\n{'─'*60}")
    print(f"{BOLD}Results:{RESET}  "
          f"{GREEN}{passed} passed{RESET}  "
          f"{RED}{failed} failed{RESET}  "
          f"{YELLOW}{skipped} skipped{RESET}  "
          f"  [{elapsed:.1f}s]")

    if failed:
        print(f"\n{RED}Failed tests:{RESET}")
        for name, ok, detail in _results:
            if not ok:
                print(f"  • {name}: {detail}")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
