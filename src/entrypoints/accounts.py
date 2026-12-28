"""The accounts of every app, for the backoffice."""

from typing import Annotated

from fastapi import APIRouter, Depends, Path

from src.database.models.users import User
from src.entrypoints.projects import Known, admin_dependency, refused
from src.exceptions.http_exceptions import NotFoundException
from src.schemas.accounts import (
    AccountChange,
    AllowsVisitsIn,
    BlockedIn,
    FoundAccount,
    SearchIn,
    VisitCode,
    VisitIn,
    WholeAccount,
)
from src.schemas.projects import ByIn
from src.services.account_service import AccountService
from src.services.app_service import WrongApp
from src.services.project_service import ProjectService
from src.utils.rate_limits import VISITS

router = APIRouter(dependencies=[Depends(admin_dependency)])


@router.post("/accounts/search")
async def search(given: SearchIn) -> list[FoundAccount]:
    """In every app. It is a POST so that no name or email goes in an address."""
    return await AccountService.search(given)


async def _account(
    app: Known, user_id: Annotated[int, Path(ge=1, le=2**31 - 1)]
) -> User:
    user = await User.get(User.id == user_id, User.app_id == app.id)
    if not user:
        raise NotFoundException(User)
    return user


Account = Annotated[User, Depends(_account)]


@router.get("/{project}/accounts/{user_id}")
async def show(app: Known, user: Account) -> WholeAccount:
    return await AccountService.whole(app, user)


@router.put("/{project}/accounts/{user_id}", status_code=204)
async def change(app: Known, user: Account, new: AccountChange) -> None:
    try:
        await AccountService.change(app, user, new)
    except WrongApp as wrong:
        raise refused(wrong) from None


@router.put("/{project}/accounts/{user_id}/blocked", status_code=204)
async def block(app: Known, user: Account, new: BlockedIn) -> None:
    await AccountService.block(app, user, new.is_blocked, new.by)


@router.post("/{project}/accounts/{user_id}/end", status_code=204)
async def end_logins(app: Known, user: Account, given: ByIn) -> None:
    await AccountService.end_logins(app, user, given.by)


@router.post("/{project}/accounts/{user_id}/password-link", status_code=204)
async def send_password_link(app: Known, user: Account, given: ByIn) -> None:
    try:
        await AccountService.send_password_link(app, user, given.by)
    except WrongApp as wrong:
        raise refused(wrong) from None


@router.post("/{project}/accounts/{user_id}/visits", status_code=201)
async def visit(app: Known, user: Account, given: VisitIn) -> VisitCode:
    """To open the app as this user. The answer is only a code, and not a login."""
    await VISITS.consume(given.by)
    try:
        code = await AccountService.visit(
            app, user, given.by, given.reason, given.can_change
        )
    except WrongApp as wrong:
        raise refused(wrong) from None
    return VisitCode(code=code, url=app.app_url)


@router.put("/{project}/visits", status_code=204)
async def allow_visits(app: Known, new: AllowsVisitsIn) -> None:
    """Turning it off also ends the ones that are open."""
    await ProjectService.allow_visits(app, new.allows_visits, new.by)
