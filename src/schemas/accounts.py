"""What the backoffice asks and hears about the accounts of the apps."""

from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, Field, field_validator

from src.schemas.projects import AccountOut, ByIn, _Given


class SearchIn(_Given):
    """In every app, or only in one"""

    search: Annotated[str, Field(max_length=100, pattern=r"^[^\x00]*$")] = ""
    """A part of the name or of the email, or the id"""
    app: Annotated[str, Field(max_length=40)] = ""
    offset: Annotated[int, Field(ge=0, le=1_000_000)] = 0


class FoundAccount(AccountOut):
    app: str
    app_name: str
    is_blocked: bool


class VisitOut(BaseModel):
    by: str
    """Name of who opened it, or empty when that account was deleted"""
    reason: str
    can_change: bool
    opened_at: datetime
    ended_at: datetime | None
    """Empty while it goes on"""


class WholeAccount(FoundAccount):
    is_email_confirmed: bool
    language: str | None
    created_at: datetime
    has_password: bool
    providers: list[str]
    is_online: bool
    allows_visits: bool
    """Of its app"""
    visits: list[VisitOut]


class AccountChange(ByIn):
    name: Annotated[str, Field(max_length=300)]
    email: Annotated[str, Field(max_length=300)]
    is_email_confirmed: bool


class BlockedIn(ByIn):
    is_blocked: bool


class AllowsVisitsIn(ByIn):
    allows_visits: bool


class VisitIn(ByIn):
    reason: Annotated[str, Field(max_length=200, pattern=r"^[^\x00]*$")]
    can_change: bool = False

    @field_validator("reason")
    @classmethod
    def is_said(cls, reason: str) -> str:
        if len(reason.strip()) < 3:
            raise ValueError("Say why")
        return reason.strip()


class VisitCode(BaseModel):
    code: str
    """Works once, for a minute"""
    url: str
    """Of the app"""


class CodeIn(BaseModel):
    code: Annotated[str, Field(min_length=20, max_length=100)]
