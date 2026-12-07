"""Persistence models. Scan execution is intentionally not implemented on Day 1."""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.database import Base


class ScanRecord(Base):
    __tablename__ = "scan_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)


class TargetRegistration(Base):
    __tablename__ = "target_registrations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    canonical_origin: Mapped[str] = mapped_column(String(2048), nullable=False, unique=True)
    registration_status: Mapped[str] = mapped_column(String(32), default="registered", nullable=False)
    acknowledgement_status: Mapped[str] = mapped_column(String(32), default="acknowledged", nullable=False)
    acknowledged_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)
    audits: Mapped[list["TargetRegistrationAudit"]] = relationship(back_populates="registration")


class TargetRegistrationAudit(Base):
    __tablename__ = "target_registration_audit"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    registration_id: Mapped[int | None] = mapped_column(ForeignKey("target_registrations.id", ondelete="RESTRICT"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    reason_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)
    registration: Mapped[TargetRegistration | None] = relationship(back_populates="audits")
