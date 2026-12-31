from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from src.schemas.user import PasswordRules

Bytes = Annotated[str, Field(max_length=2_000, pattern=r"^[A-Za-z0-9_-]*$")]
"""In base64url, as browsers send them"""


class _FromBrowser(BaseModel):
    # An error would repeat what was sent
    model_config = ConfigDict(hide_input_in_errors=True)


class MadeAnswer(_FromBrowser):
    clientDataJSON: Bytes
    attestationObject: Annotated[str, Field(max_length=20_000)]
    transports: list[Annotated[str, Field(max_length=20)]] = Field([], max_length=10)


class UsedAnswer(_FromBrowser):
    clientDataJSON: Bytes
    authenticatorData: Bytes
    signature: Bytes
    userHandle: Bytes | None = None


class _Credential(_FromBrowser):
    id: Bytes
    rawId: Bytes
    type: Literal["public-key"]
    authenticatorAttachment: Literal["platform", "cross-platform"] | None = None

    def as_dict(self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)


class NewPasskey(_Credential):
    """What `navigator.credentials.create()` gave"""

    response: MadeAnswer


class UsedPasskey(_Credential):
    """What `navigator.credentials.get()` gave"""

    response: UsedAnswer


class PasskeyOut(BaseModel):
    id: int
    device: str | None = Field(
        None, description="Null when it isn't in the device where it was made"
    )
    is_synced: bool
    created_at: datetime
    used_at: datetime | None


Way = Literal["passkey", "password", "email"]


class ConfirmationOut(BaseModel):
    is_confirmed: bool = Field(
        ..., description="By a login or a confirmation of the last 10 minutes"
    )
    ways: list[Way]


class ConfirmationIn(_FromBrowser):
    """One way to show that who is there is the person, and not only their session."""

    passkey: UsedPasskey | None = None
    password: str | None = Field(None, max_length=128)
    email_code: str | None = Field(None, max_length=20)

    def is_one(self) -> bool:
        """Not a validator, as its error would repeat the password"""
        given = (self.passkey, self.password, self.email_code)
        return sum(proof is not None for proof in given) == 1


class ChangedPassword(PasswordRules):
    model_config = ConfigDict(hide_input_in_errors=True)
