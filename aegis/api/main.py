"""
FastAPI application factory.

Startup: initialises structlog, DB, Redis, and the APScheduler.
Shutdown: flushes the scheduler and closes DB/Redis connections.
"""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from aegis.api.routes import alerts, cases
from aegis.config.settings import settings
from aegis.logger import configure_logging
from aegis.scheduler.jobs import build_scheduler
from aegis.store.postgres import engine, init_db
from aegis.store.redis import get_redis_client


@asynccontextmanager
async def lifespan(app: FastAPI):
    # --- startup ---
    configure_logging(
        log_level=settings.log_level,
        log_file=__import__("pathlib").Path(settings.log_file),
        dev=settings.log_dev,
    )
    await init_db()
    app.state.redis = get_redis_client()
    app.state.scheduler = build_scheduler()
    app.state.scheduler.start()
    yield
    # --- shutdown ---
    app.state.scheduler.shutdown(wait=True)
    await engine.dispose()
    await app.state.redis.aclose()


def create_app() -> FastAPI:
    app = FastAPI(title="Aegis", version="0.1.0", lifespan=lifespan)
    app.include_router(alerts.router)
    app.include_router(cases.router)
    return app


app = create_app()
