"""
Retired: enrichment_agent.py

Enrichment (MalwareBazaar, VirusTotal, URLhaus, WHOIS) is performed
deterministically in pipeline/processor.py before any LLM call.
There is no ambiguity about which tools to call for a file signal, so
an LLM-driven tool-selection agent adds latency and cost with no benefit.

See: aegis/pipeline/processor.py → _enrich()
"""

