from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from src.database.models.model_base import ModelBase


class ConnectionClient(ModelBase):
    """
    A program that asks to act for the people of a project, such as an assistant. It says
    by itself who it is, so its name proves nothing: only where it sends the person does.
    """

    __tablename__ = "connection_clients"

    public_id: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, index=True
    )
    project: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    redirect_uris: Mapped[list[str]] = mapped_column(JSON, nullable=False)


class Connection(ModelBase):
    """
    A program that acts for a person in one project, until they end it. It isn't a login:
    it doesn't end the one of the person, and is in the count of nobody. Only hashes are
    here, so who reads the database can't use them.
    """

    __tablename__ = "connections"

    project: Mapped[str] = mapped_column(String(40), nullable=False)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    client_id: Mapped[int] = mapped_column(
        ForeignKey("connection_clients.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    goes_to: Mapped[str] = mapped_column(String(255), nullable=False)
    """Where the person was sent back to, which is what identifies the program"""
    can_change: Mapped[bool] = mapped_column(Boolean, nullable=False)
    """Without it, it only looks"""
    session_version: Mapped[int] = mapped_column(nullable=False)
    """Of the account when it agreed. Another password ends it, as it ends the logins"""
    access_hash: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, index=True
    )
    access_ends_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    refresh_hash: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, index=True
    )
    refresh_ends_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    old_refresh_hash: Mapped[str | None] = mapped_column(
        String(64), nullable=True, index=True
    )
    """The one before. If it comes back later, someone copied it"""
    renewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
