"""
A face, a finger or the code of a device, instead of a password. The page of the app talks
with the browser, and its server passes here what it said.
"""

from typing import Any

from fastapi import APIRouter, HTTPException

from src.database.models.passkeys import Passkey
from src.database.models.users import User
from src.entrypoints.auth import OwnLogin
from src.schemas.auth import Token
from src.schemas.passkeys import (
    ChangedPassword,
    ConfirmationIn,
    ConfirmationOut,
    NewPasskey,
    PasskeyOut,
    UsedPasskey,
)
from src.services.auth import AuthService
from src.services.confirmation_service import ConfirmationService
from src.services.passkey_service import PasskeyService
from src.services.user_service import UserService
from src.utils.languages import CurrentLanguage
from src.utils.projects import CurrentProject, OwnLoginProject
from src.utils.visitors import CurrentVisitor

router = APIRouter()


def _show(passkey: Passkey) -> PasskeyOut:
    return PasskeyOut.model_validate(passkey, from_attributes=True)


@router.post("/passkeys/login/options")
async def begin_login(project: CurrentProject) -> dict[str, Any]:
    """For `navigator.credentials.get()`. It works once, for 5 minutes."""
    return await PasskeyService(project).begin_login()


@router.post("/passkeys/login")
async def log_in(
    project: CurrentProject, given: UsedPasskey, visitor: CurrentVisitor
) -> Token:
    user = await PasskeyService(project).log_in(given)
    token, expires_at = await AuthService.start_session(project, user, visitor)
    return Token(access_token=token, token_type="bearer", expires_at=expires_at)


@router.get("/passkeys")
async def get_passkeys(project: CurrentProject, login: OwnLogin) -> list[PasskeyOut]:
    return [_show(one) for one in await PasskeyService(project).all_of(login.user)]


@router.post("/passkeys/options")
async def begin_adding(project: CurrentProject, login: OwnLogin) -> dict[str, Any]:
    """For `navigator.credentials.create()`. The person has to be there."""
    await ConfirmationService(project, login).require()
    return await PasskeyService(project).begin_adding(login.user, login.id)


@router.post("/passkeys", status_code=201)
async def add_passkey(
    project: CurrentProject,
    login: OwnLogin,
    given: NewPasskey,
    visitor: CurrentVisitor,
) -> PasskeyOut:
    """What `/passkeys/options` asked for, so whoever is here was already confirmed."""
    service = PasskeyService(project)
    return _show(await service.add(login.user, login.id, given, visitor))


@router.delete("/passkeys/{passkey_id}", status_code=204)
async def remove_passkey(
    project: CurrentProject, login: OwnLogin, passkey_id: int
) -> None:
    """It is never the only way in, so this never closes the account to its owner."""
    if not 0 < passkey_id < 2**31:
        return
    await PasskeyService(project).remove(login.user, passkey_id)


@router.get("/confirmation")
async def get_confirmation(project: CurrentProject, login: OwnLogin) -> ConfirmationOut:
    """If the person was there a moment ago, or how they can show it."""
    service = ConfirmationService(project, login)
    return ConfirmationOut(
        is_confirmed=await service.is_confirmed(), ways=await service.ways()
    )


@router.post("/confirmation/options")
async def begin_confirming(project: CurrentProject, login: OwnLogin) -> dict[str, Any]:
    return await PasskeyService(project).begin_confirming(login.user, login.id)


@router.post("/confirmation/code", status_code=204)
async def send_code(project: CurrentProject, login: OwnLogin) -> None:
    await ConfirmationService(project, login).send_code()


@router.post("/confirmation", status_code=204)
async def confirm(
    project: CurrentProject, login: OwnLogin, given: ConfirmationIn
) -> None:
    if not given.is_one():
        raise HTTPException(422, [{"msg": "Send one proof."}])
    await ConfirmationService(project, login).confirm(given)


@router.post("/password")
async def change_password(
    project: OwnLoginProject,
    login: OwnLogin,
    new: ChangedPassword,
    language: CurrentLanguage,
    visitor: CurrentVisitor,
) -> Token:
    """Ends every login, and gives a new one to who changed it."""
    await ConfirmationService(project, login).require()
    user_id = login.user.id
    await UserService(project).change_password(login.user, new.password, language)
    user = await User.get_by_id(user_id)
    token, expires_at = await AuthService.start_session(project, user, visitor)
    return Token(access_token=token, token_type="bearer", expires_at=expires_at)
