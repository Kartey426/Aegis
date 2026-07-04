"""
Standalone API probe script — run directly to test all threat intel sources.

Usage:
    python scripts/probe_threat_apis.py

Tests each API with a known-malicious sample and a known-clean sample,
prints the raw response so you can see exactly what fields come back.

Known malicious hash used: Emotet sample (widely documented, safe to query)
    SHA256: 9b4a4b4e6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f (placeholder)

Replace TEST_HASH_MALICIOUS with a real known-bad hash from MalwareBazaar's
recent uploads: https://bazaar.abuse.ch/browse/
"""

from __future__ import annotations

import json
import os
import sys
import time

import httpx

# ── Test samples ────────────────────────────────────────────────────────────
# Grab a fresh known-bad hash from https://bazaar.abuse.ch/browse/
TEST_HASH_MALICIOUS = os.getenv(
    "TEST_HASH_MALICIOUS",
    "000000000000000000000000000000000000000000000000000000000000dead",  # replace me
)
TEST_HASH_CLEAN = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # SHA256 of empty file
TEST_DOMAIN_MALICIOUS = "emotet-c2.example.com"  # URLhaus will return not-found; use a real one
TEST_DOMAIN_CLEAN = "google.com"
TEST_URL_MALICIOUS = os.getenv("TEST_URL_MALICIOUS", "http://example-malware.com/payload.exe")

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
OTX_API_KEY = os.getenv("OTX_API_KEY", "")
# Free key from https://abuse.ch/ — one account covers MalwareBazaar, URLhaus, ThreatFox
ABUSECH_API_KEY = os.getenv("ABUSECH_API_KEY", "")

# ── Helpers ──────────────────────────────────────────────────────────────────

def _print_result(source: str, label: str, response: httpx.Response | Exception) -> None:
    print(f"\n{'='*60}")
    print(f"  {source} — {label}")
    print(f"{'='*60}")
    if isinstance(response, Exception):
        print(f"  ERROR: {response}")
        return
    print(f"  Status: {response.status_code}")
    try:
        data = response.json()
        # For VT responses, extract just the useful fields to avoid cert noise
        if "data" in data and "attributes" in data.get("data", {}):
            attrs = data["data"]["attributes"]
            useful = {k: attrs[k] for k in (
                "last_analysis_stats", "reputation", "tags",
                "last_analysis_date", "meaningful_name", "type_description",
            ) if k in attrs}
            print(json.dumps({"id": data["data"].get("id"), "attributes": useful}, indent=2))
        else:
            print(json.dumps(data, indent=2)[:2000])
    except Exception:
        print(response.text[:500])


def _get(client: httpx.Client, url: str, **kwargs) -> httpx.Response | Exception:
    try:
        return client.get(url, timeout=10, **kwargs)
    except Exception as e:
        return e


def _post(client: httpx.Client, url: str, **kwargs) -> httpx.Response | Exception:
    try:
        return client.post(url, timeout=10, **kwargs)
    except Exception as e:
        return e


# ── MalwareBazaar ────────────────────────────────────────────────────────────
# Docs: https://bazaar.abuse.ch/api/
# No key, no rate limit. POST with JSON body.

def probe_malwarebazaar(client: httpx.Client) -> None:
    print("\n\n>>> MALWAREBAZAAR")

    if not ABUSECH_API_KEY:
        print("  SKIP — set ABUSECH_API_KEY env var (free at https://abuse.ch/)")
        return

    # MalwareBazaar uses Auth-Key header (same as other abuse.ch APIs)
    headers = {"Auth-Key": ABUSECH_API_KEY}

    r = _post(client, "https://mb-api.abuse.ch/api/v1/",
              data={"query": "get_info", "hash": TEST_HASH_MALICIOUS},
              headers=headers)
    _print_result("MalwareBazaar", f"hash lookup (malicious): {TEST_HASH_MALICIOUS[:16]}...", r)

    r = _post(client, "https://mb-api.abuse.ch/api/v1/",
              data={"query": "get_info", "hash": TEST_HASH_CLEAN},
              headers=headers)
    _print_result("MalwareBazaar", "hash lookup (clean/empty file)", r)


# ── URLhaus ──────────────────────────────────────────────────────────────────
# Docs: https://urlhaus-api.abuse.ch/
# No key, no rate limit. POST with form data.

def probe_urlhaus(client: httpx.Client) -> None:
    print("\n\n>>> URLHAUS")

    if not ABUSECH_API_KEY:
        print("  NOTE: no ABUSECH_API_KEY — bulk feed only (JSON API requires key)")
    else:
        # URLhaus uses Auth-Key header
        headers = {"Auth-Key": ABUSECH_API_KEY}
        r = _post(client, "https://urlhaus-api.abuse.ch/v1/url/",
                  data={"url": TEST_URL_MALICIOUS}, headers=headers)
        _print_result("URLhaus", f"url lookup: {TEST_URL_MALICIOUS}", r)

        r = _post(client, "https://urlhaus-api.abuse.ch/v1/host/",
                  data={"host": TEST_DOMAIN_CLEAN}, headers=headers)
        _print_result("URLhaus", f"host lookup (clean): {TEST_DOMAIN_CLEAN}", r)

    # Bulk feed — just check the CSV is reachable, don't download all of it
    r = _get(client, "https://urlhaus.abuse.ch/downloads/csv_recent/")
    print(f"\n  URLhaus CSV feed — status: {r.status_code if not isinstance(r, Exception) else r}")
    if not isinstance(r, Exception) and r.status_code == 200:
        lines = r.text.splitlines()
        print(f"  First 5 lines of CSV:")
        for line in lines[:5]:
            print(f"    {line}")


# ── ThreatFox ────────────────────────────────────────────────────────────────
# Docs: https://threatfox.abuse.ch/api/
# No key, no rate limit. POST with JSON body.

def probe_threatfox(client: httpx.Client) -> None:
    print("\n\n>>> THREATFOX")

    if not ABUSECH_API_KEY:
        print("  SKIP — set ABUSECH_API_KEY env var (free at https://abuse.ch/)")
        return

    headers = {"Auth-Key": ABUSECH_API_KEY}

    payload = {"query": "search_hash", "hash": TEST_HASH_MALICIOUS}
    r = _post(client, "https://threatfox-api.abuse.ch/api/v1/",
              json=payload, headers=headers)
    _print_result("ThreatFox", f"hash lookup: {TEST_HASH_MALICIOUS[:16]}...", r)

    payload = {"query": "taginfo", "tag": "emotet", "limit": 3}
    r = _post(client, "https://threatfox-api.abuse.ch/api/v1/",
              json=payload, headers=headers)
    _print_result("ThreatFox", "tag search: emotet (limit 3)", r)


# ── Feodo Tracker ────────────────────────────────────────────────────────────
# Docs: https://feodotracker.abuse.ch/blocklist/
# No key, no rate limit. Bulk JSON feed.

def probe_feodo(client: httpx.Client) -> None:
    print("\n\n>>> FEODO TRACKER")

    r = _get(client, "https://feodotracker.abuse.ch/downloads/ipblocklist.json")
    print(f"\n  Feodo JSON feed — status: {r.status_code if not isinstance(r, Exception) else r}")
    if not isinstance(r, Exception) and r.status_code == 200:
        try:
            data = r.json()
            print(f"  Total entries: {len(data)}")
            print(f"  First entry: {json.dumps(data[0], indent=2)}")
            # Also check the recommended full blocklist
        except Exception as e:
            print(f"  Parse error: {e}")
            print(r.text[:300])

    # Full recommended blocklist (active C2s only)
    r2 = _get(client, "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json")
    print(f"\n  Feodo recommended blocklist — status: {r2.status_code if not isinstance(r2, Exception) else r2}")
    if not isinstance(r2, Exception) and r2.status_code == 200:
        try:
            data2 = r2.json()
            print(f"  Total entries: {len(data2)}")
        except Exception:
            print(r2.text[:200])


# ── AlienVault OTX ───────────────────────────────────────────────────────────
# Docs: https://otx.alienvault.com/api
# Free API key required. Sign up at https://otx.alienvault.com/

def probe_otx(client: httpx.Client) -> None:
    print("\n\n>>> ALIENVAULT OTX")

    if not OTX_API_KEY:
        print("  SKIP — set OTX_API_KEY env var to test")
        return

    headers = {"X-OTX-API-KEY": OTX_API_KEY}

    # Hash indicator
    r = _get(client,
             f"https://otx.alienvault.com/api/v1/indicators/file/{TEST_HASH_MALICIOUS}/general",
             headers=headers)
    _print_result("OTX", f"hash lookup: {TEST_HASH_MALICIOUS[:16]}...", r)

    # Domain indicator
    r = _get(client,
             f"https://otx.alienvault.com/api/v1/indicators/domain/{TEST_DOMAIN_CLEAN}/general",
             headers=headers)
    _print_result("OTX", f"domain lookup: {TEST_DOMAIN_CLEAN}", r)


# ── VirusTotal ────────────────────────────────────────────────────────────────
# Docs: https://developers.virustotal.com/reference/overview
# Free tier: 500 lookups/day, 4/min. API key required.

def probe_virustotal(client: httpx.Client) -> None:
    print("\n\n>>> VIRUSTOTAL")

    if not VIRUSTOTAL_API_KEY:
        print("  SKIP — set VIRUSTOTAL_API_KEY env var to test")
        return

    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    # Hash lookup
    r = _get(client,
             f"https://www.virustotal.com/api/v3/files/{TEST_HASH_MALICIOUS}",
             headers=headers)
    _print_result("VirusTotal", f"hash lookup: {TEST_HASH_MALICIOUS[:16]}...", r)

    time.sleep(15)  # free tier: 4 requests/min

    # Domain lookup
    r = _get(client,
             f"https://www.virustotal.com/api/v3/domains/{TEST_DOMAIN_CLEAN}",
             headers=headers)
    _print_result("VirusTotal", f"domain lookup: {TEST_DOMAIN_CLEAN}", r)


# ── Main ─────────────────────────────────────────────────────────────────────

def main() -> None:
    print("Aegis — Threat API Probe")
    print(f"  TEST_HASH_MALICIOUS : {TEST_HASH_MALICIOUS}")
    print(f"  TEST_HASH_CLEAN     : {TEST_HASH_CLEAN}")
    print(f"  VT key present      : {'yes' if VIRUSTOTAL_API_KEY else 'no'}")
    print(f"  OTX key present     : {'yes' if OTX_API_KEY else 'no'}")
    print(f"  abuse.ch key present: {'yes' if ABUSECH_API_KEY else 'no — register free at https://abuse.ch/'}")

    # verify=False only for local probing — never use in production code
    with httpx.Client(follow_redirects=True, verify=True) as client:
        probe_malwarebazaar(client)
        probe_urlhaus(client)
        probe_threatfox(client)
        probe_otx(client)
        probe_virustotal(client)

    print("\n\nDone.")


if __name__ == "__main__":
    main()
