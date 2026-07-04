"""
SQLAlchemy async engine, session factory, and base model.

Call init_db() once at application startup to create tables if they do not
exist (dev only; production uses Alembic migrations).
"""

from __future__ import annotations
from collections.abc import AsyncGenerator
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase
from aegis.config.settings import settings

engine = create_async_engine(
    settings.database_url,
    echo=False,
    pool_size=10,        # base connections kept open
    max_overflow=20,     # extra connections allowed under burst load
    pool_pre_ping=True,  # discard stale connections before use
)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency that yields an AsyncSession and commits on exit."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def init_db() -> None:
    """Create all tables. Use only in development; prefer Alembic in production."""
    from aegis.store import models  # noqa: F401 — ensure models are registered on Base
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
