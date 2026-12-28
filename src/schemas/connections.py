"""What the server of an app asks and hears about the programs that act for its people."""

import re
from datetime import datetime
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

from src.schemas.user import UserOut

LOOPBACK = ("localhost", "127.0.0.1", "::1")
PROGRAMS = ("cursor", "vscode", "vscode-insiders", "windsurf", "claude")
"""Schemes that open a program in the computer. Others need a dot, as in com.example.app"""

Secret = Annotated[str, Field(min_length=20, max_length=100)]
Address = Annotated[str, Field(min_length=1, max_length=500)]


def place_of(address: str) -> str:
    """What the person can recognize: the site, or the program."""
    parts = urlsplit(address)
    return parts.netloc[:255] or f"{parts.scheme}:"


def is_safe(address: str) -> bool:
    """HTTPS, or a program in the computer or phone of the person."""
    if re.search(r"[\s\\\x00-\x1f\x7f]", address) or "#" in address:
        return False
    try:
        parts = urlsplit(address)
        host, _ = parts.hostname, parts.port
    except ValueError:
        return False
    if parts.username is not None or parts.password is not None:
        return False
    if parts.scheme == "https":
        return bool(host)
    if parts.scheme == "http":
        return host in LOOPBACK
    return parts.scheme in PROGRAMS or "." in parts.scheme


class _Given(BaseModel):
    # The text of an error, in the log, would repeat the secrets
    model_config = ConfigDict(hide_input_in_errors=True, extra="forbid")


class ClientIn(_Given):
    name: Annotated[str, Field(max_length=200)] = ""
    redirect_uris: Annotated[list[Address], Field(min_length=1, max_length=5)]

    @field_validator("name")
    @classmethod
    def as_shown(cls, name: str) -> str:
        """In one line, and without marks that change the direction of the text."""
        shown = "".join(mark if mark.isprintable() else " " for mark in name)
        return " ".join(shown.split())[:80] or "App"

    @field_validator("redirect_uris")
    @classmethod
    def are_safe(cls, addresses: list[str]) -> list[str]:
        if not all(map(is_safe, addresses)):
            raise ValueError("It can't go back to this address")
        return addresses


class ClientOut(BaseModel):
    client_id: str
    name: str
    redirect_uris: list[str]


class AskIn(_Given):
    client_id: Annotated[str, Field(max_length=64)]
    redirect_uri: Address
    code_challenge: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{43}$")]
    can_change: bool = False
    state: Annotated[str | None, Field(max_length=2000)] = None


class AskOut(BaseModel):
    request: str
    """For the page of the app where the person decides, for 15 minutes"""


class RequestIn(_Given):
    request: Secret


class RequestOut(BaseModel):
    name: str
    goes_to: str
    can_change: bool


class AnswerIn(RequestIn):
    agrees: bool
    can_change: bool = False


class AnswerOut(BaseModel):
    redirect_uri: str
    code: str | None
    """Nothing when the person said no"""
    state: str | None


class CodeIn(_Given):
    client_id: Annotated[str, Field(max_length=64)]
    code: Secret
    code_verifier: Annotated[str, Field(pattern=r"^[A-Za-z0-9._~-]{43,128}$")]
    redirect_uri: Address


class RefreshIn(_Given):
    client_id: Annotated[str, Field(max_length=64)]
    refresh_token: Secret


class TokenIn(_Given):
    token: Secret


class TokensOut(BaseModel):
    access_token: str
    refresh_token: str
    expires_in: int
    can_change: bool


class ActingFor(BaseModel):
    """Who a program acts for, now, and what it can do."""

    user: UserOut
    connection_id: int
    name: str
    can_change: bool


class ConnectionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    goes_to: str
    can_change: bool
    created_at: datetime
    used_at: datetime | None
