"""
Application settings loaded from environment variables and .env file.
Uses pydantic-settings for validation and type coercion.
"""

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Logging
    log_level: str = "INFO"
    log_file: str = "logs/aegis.log"
    log_dev: bool = False  # set True locally to get colored stdout output

    # PostgreSQL
    database_url: str = "postgresql+asyncpg://aegis:aegis@localhost:5432/aegis"

    # Redis
    redis_url: str = "redis://localhost:6379/0"

    # LLM gateway
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    default_decision_model: str = "gpt-4o"
    default_cheap_model: str = "gpt-4o-mini"

    # Enrichment APIs
    virustotal_api_key: str = ""
    malwarebazaar_api_key: str = ""
    abusech_api_key: str = ""   # covers MalwareBazaar, URLhaus, ThreatFox
    otx_api_key: str = ""

    # Rate limits
    virustotal_requests_per_day: int = 500

    # Cache TTLs (seconds)
    hash_verdict_ttl: int = 604_800   # 7 days
    domain_reputation_ttl: int = 86_400  # 24 hours
    whois_ttl: int = 604_800          # 7 days

    # Scoring thresholds
    escalate_to_agent_threshold: float = 0.8
    close_as_benign_threshold: float = 0.2

    # Scheduler
    feed_pull_cron: str = "0 2 * * *"   # 02:00 UTC daily
    incremental_scan_interval_minutes: int = 15

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


settings = Settings()
