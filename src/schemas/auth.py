from typing import Literal

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from src.configs.projects import LoginMethod
from src.schemas.user import PasswordRules


class Token(BaseModel):
    access_token: str
    token_type: str
    expires_at: datetime


class OpenLoginOut(BaseModel):
    """Where an account is open. The address isn't kept, only the place it seems to be"""

    id: str
    device: str | None
    location: str | None
    started_at: int | None
    """In seconds. Missing in the logins from before this was kept"""
    used_at: int
    is_this: bool


class LoginsToEnd(BaseModel):
    this_too: bool = False
    """Or every one except the one that is asking"""


class VerifyTokenResponse(BaseModel):
    valid: bool
    reason: str | None = None


class EmailIn(BaseModel):
    email: EmailStr = Field(..., max_length=255)

    @field_validator("email", mode="before")
    def email_parser(cls, email: str) -> str:
        return email.strip().lower() if isinstance(email, str) else email


class LinkToken(BaseModel):
    """What comes after `#token=` in the link of an email."""

    # An error would repeat it
    model_config = ConfigDict(hide_input_in_errors=True)

    token: str = Field(..., min_length=20, max_length=100)


class NewPassword(PasswordRules, LinkToken):
    pass


class PlaceToLogIn(BaseModel):
    """Where the app sends the person, and who it says that it is."""

    authorize_url: str
    client_id: str


class LoginMethodsOut(BaseModel):
    methods: list[LoginMethod]
    arta: PlaceToLogIn | None = None
    google: PlaceToLogIn | None = None
    apple: PlaceToLogIn | None = None
    github: PlaceToLogIn | None = None
    registration: Literal["list", "nobody", "full"] | None = None
    """What stops new accounts. Missing when everyone can have one"""
