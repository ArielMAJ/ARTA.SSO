import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from src.database.models.model_base import ModelBase


class Visit(ModelBase):
    """Someone who takes care of the platform opened an app as one of its users."""

    __tablename__ = "visits"

    app_id: Mapped[int] = mapped_column(
        ForeignKey("apps.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    """As who"""
    visitor_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    """The ARTA account of who opened it. Empty when it was deleted"""
    reason: Mapped[str] = mapped_column(String(200), nullable=False)
    can_change: Mapped[bool] = mapped_column(Boolean, nullable=False)
    opened_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    """Empty when the code wasn't used"""
    ended_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    """Empty when nobody pressed the button, and the time ended it"""
