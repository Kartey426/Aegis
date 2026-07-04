"""
SQLAlchemy ORM models matching the Postgres schema from ARCHITECTURE.md.

Tables:
  file_baselines    — baseline snapshot of monitored files
  alerts            — one row per file change event entering the pipeline
  entities          — hashes, domains, processes seen across alerts
  alert_entities    — many-to-many join between alerts and entities
  cases             — final triage outcome per alert
  threat_intel      — local copy of bulk threat feed data
  eval_runs         — eval harness run results
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean, Column, Float, ForeignKey, Index, Integer,
    Text, TIMESTAMP, ARRAY, UniqueConstraint, text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import relationship

from aegis.store.postgres import Base


class FileBaseline(Base):
    __tablename__ = "file_baselines"
    __table_args__ = (
        # one baseline row per file path; upsert target
        UniqueConstraint("file_path", name="uq_file_baselines_path"),
        # frequent lookup: "give me the baseline for this path"
        Index("idx_file_baselines_path", "file_path"),
        # hash lookups during diff
        Index("idx_file_baselines_hash", "file_hash"),
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    file_path = Column(Text, nullable=False)
    file_hash = Column(Text, nullable=False)
    entropy = Column(Float)
    file_type_magic = Column(Text)
    pe_imports = Column(ARRAY(Text))
    pe_sections = Column(JSONB)
    first_seen = Column(TIMESTAMP(timezone=True), nullable=False)
    last_seen = Column(TIMESTAMP(timezone=True), nullable=False)
    seen_count = Column(Integer, default=1)
    status = Column(Text, default="baseline")


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        # open-alert queue: WHERE status = 'open'
        Index("idx_alerts_status_open", "status", postgresql_where=text("status = 'open'")),
        # correlation queries: recent alerts by file hash
        Index("idx_alerts_file_hash", "file_hash"),
        # time-ordered scans
        Index("idx_alerts_received_at", "received_at"),
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    source_type = Column(Text, nullable=False)
    file_path_hash = Column(Text, nullable=False)
    file_hash = Column(Text, nullable=False)
    writer_process = Column(Text)
    writer_parent = Column(Text)
    writer_lineage = Column(ARRAY(Text))
    normalized_payload = Column(JSONB, nullable=False)
    received_at = Column(TIMESTAMP(timezone=True), nullable=False)
    status = Column(Text)
    heuristic_verdict = Column(Text)
    metadata_score = Column(Float)
    classifier_confidence = Column(Float)

    case = relationship("Case", back_populates="alert", uselist=False)
    entities = relationship("Entity", secondary="alert_entities", back_populates="alerts")


class Entity(Base):
    __tablename__ = "entities"
    __table_args__ = (
        # upsert target: ON CONFLICT (type, value) DO UPDATE
        UniqueConstraint("type", "value", name="uq_entities_type_value"),
        # correlation lookup: has this value been seen before?
        Index("idx_entities_value", "value"),
        Index("idx_entities_type_value", "type", "value"),
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    type = Column(Text, nullable=False)
    value = Column(Text, nullable=False)
    source = Column(Text)
    # source-dependent: 2/72 VT engines != confirmed MalwareBazaar hit
    confidence = Column(Float)
    tags = Column(ARRAY(Text))
    first_seen = Column(TIMESTAMP(timezone=True))
    last_seen = Column(TIMESTAMP(timezone=True))
    seen_count = Column(Integer, default=1)

    alerts = relationship("Alert", secondary="alert_entities", back_populates="entities")


class AlertEntity(Base):
    __tablename__ = "alert_entities"
    __table_args__ = (
        # join traversal both directions
        Index("idx_alert_entities_entity", "entity_id"),
        Index("idx_alert_entities_alert", "alert_id"),
    )

    alert_id = Column(UUID(as_uuid=True), ForeignKey("alerts.id"), primary_key=True)
    entity_id = Column(UUID(as_uuid=True), ForeignKey("entities.id"), primary_key=True)


class Case(Base):
    __tablename__ = "cases"
    __table_args__ = (
        # review queue: unreviewed cases ordered by severity
        Index("idx_cases_severity_score", "severity_score"),
        Index(
            "idx_cases_unreviewed",
            "created_at",
            postgresql_where=text("reviewed_by_human = FALSE"),
        ),
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    alert_id = Column(UUID(as_uuid=True), ForeignKey("alerts.id"))
    severity = Column(Text)
    severity_score = Column(Float)
    confidence = Column(Float)
    explanation = Column(Text)
    reasoning = Column(Text)  # LLM chain-of-thought; not surfaced to analysts
    structured_iocs = Column(JSONB)
    recommended_action = Column(Text)
    decided_by = Column(Text)  # 'heuristic' | 'metadata_score' | 'agent'
    reviewed_by_human = Column(Boolean, default=False)
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=datetime.utcnow)

    alert = relationship("Alert", back_populates="case")


class ThreatIntel(Base):
    __tablename__ = "threat_intel"
    __table_args__ = (
        # upsert target for daily feed pulls
        UniqueConstraint("type", "value", name="uq_threat_intel_type_value"),
        # partial index for hash lookups (most frequent — checked before every VT call)
        Index(
            "idx_threat_intel_hash",
            "value",
            postgresql_where=text("type = 'hash'"),
        ),
        # domain/url lookups for URLhaus checks
        Index(
            "idx_threat_intel_domain",
            "value",
            postgresql_where=text("type IN ('domain', 'url')"),
        ),
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    type = Column(Text, nullable=False)   # hash | domain | ip | url
    value = Column(Text, nullable=False)
    source = Column(Text, nullable=False)  # 'urlhaus' | 'otx' | 'malwarebazaar'
    confidence = Column(Float)
    tags = Column(ARRAY(Text))
    first_seen = Column(TIMESTAMP(timezone=True))
    last_seen = Column(TIMESTAMP(timezone=True))
    seen_count = Column(Integer, default=1)


class EvalRun(Base):
    __tablename__ = "eval_runs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    model_name = Column(Text)
    prompt_version = Column(Text)
    precision = Column(Float)
    recall = Column(Float)
    false_positive_rate = Column(Float)
    # false negatives matter more than FPs for a security tool
    false_negative_rate = Column(Float)
    # is the confidence score actually discriminative across the range?
    confidence_auc = Column(Float)
    run_at = Column(TIMESTAMP(timezone=True), nullable=False, default=datetime.utcnow)
    notes = Column(Text)
