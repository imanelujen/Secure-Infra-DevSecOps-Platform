"""ORM models for the target application."""

from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


class SecurityAsset(Base):
    """Represents a monitored asset/workload registered in the platform."""

    __tablename__ = "security_assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False, unique=True)
    environment: Mapped[str] = mapped_column(String(32), nullable=False, default="staging")
    owner: Mapped[str] = mapped_column(String(80), nullable=False, default="platform-team")
    compliance_status: Mapped[str] = mapped_column(String(32), nullable=False, default="verified")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
