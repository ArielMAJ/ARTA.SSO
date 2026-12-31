from typing import Annotated, List, Union

from fastapi import APIRouter, Depends, Path, Query
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm

from src.configs.envs import Config
from src.configs.projects import LoginMethod, WhoEnters, WhoRegisters
from src.database.models.users import User
from src.exceptions.http_exceptions import CredentialsException
from src.schemas.accounts import CodeIn
from src.schemas.auth import (
    EmailIn,
    LinkToken,
    LoginMethodsOut,
    LoginsToEnd,
    NewPassword,
    OpenLoginOut,
    PlaceToLogIn,
    Token,
    VerifyTokenResponse,
)
from src.services.access_service import AccessService
from src.services.auth import AuthService, Login
from src.services.email_link_service import EmailLinkService
from src.services.session_service import SessionService
from src.services.visit_service import VisitService
from src.utils.enums import UserPermissionsEnum
from src.utils.languages import CurrentLanguage
from src.utils.projects import CurrentProject, OwnLoginProject
from src.utils.rate_limits import CONFIRMATION, LOGIN, RESET, ask_email
from src.utils.visitors import CurrentVisitor

router = APIRouter()

MAX_EMAIL_LENGTH = 255

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token")
OwnLogin = Annotated[Login, Depends(AuthService.get_current_login)]
"""Of the person, and never of who opened the app as them"""


@router.post("/token", response_model=Token)
async def login_for_access_token(
    project: OwnLoginProject,
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    visitor: CurrentVisitor,
) -> Token:
    username = form_data.username.strip().lower()
    if len(username) > MAX_EMAIL_LENGTH or "\0" in username:
        raise CredentialsException()
    await LOGIN.consume(f"{project.id} {username}")
    user: Union[User, None] = await AuthService.authenticate_user(
        project, username, form_data.password
    )
    if not user:
        raise CredentialsException()
    access_token, expires_at = await AuthService.start_session(project, user, visitor)
    return Token(access_token=access_token, token_type="bearer", expires_at=expires_at)


@router.get(
    "/methods", response_model=LoginMethodsOut, response_model_exclude_none=True
)
async def get_login_methods(project: CurrentProject) -> LoginMethodsOut:
    """The types of login that the app shows, as an admin can change them."""
    registration = None
    if project.who_registers is not WhoRegisters.EVERYONE:
        registration = project.who_registers.value
    elif project.who_enters is WhoEnters.LIST:
        # Who can't log in can't create an account either
        registration = "list"
    if registration != "nobody" and await AccessService.is_full(project):
        registration = "full"
    site, places = Config.ARTA_SITE_URL, {}
    if site and project.app_id:
        places = {
            LoginMethod.ARTA: "/oauth/authorize",
            LoginMethod.GOOGLE: "/external/google",
            LoginMethod.APPLE: "/external/apple",
            LoginMethod.GITHUB: "/external/github",
        }
    return LoginMethodsOut(
        methods=project.login_methods,
        registration=registration,
        **{
            method.value: PlaceToLogIn(authorize_url=site + path, client_id=project.id)
            for method, path in places.items()
            if method in project.login_methods
        },
    )


@router.post("/visit", response_model=Token)
async def open_visit(project: CurrentProject, given: CodeIn) -> Token:
    """Who takes care of the platform opens the app as one of its users."""
    access_token, expires_at = await VisitService.open(project, given.code)
    return Token(access_token=access_token, token_type="bearer", expires_at=expires_at)


@router.post("/logout", status_code=204)
async def log_out(
    project: CurrentProject,
    login: Annotated[Login, Depends(AuthService.get_any_login)],
) -> None:
    """The token stops working, wherever there is a copy of it."""
    if login.visit:
        return await VisitService.end(project, login.id, login.visit)
    await SessionService.end(project, login.user.id, login.id)


@router.get("/logins")
async def get_logins(project: CurrentProject, login: OwnLogin) -> list[OpenLoginOut]:
    """Where the account is open in this app, for the person to recognize each one."""
    user = login.user
    return [
        OpenLoginOut(
            id=one.id,
            device=one.where.device,
            location=one.where.location,
            started_at=one.started_at,
            used_at=one.used_at,
            is_this=one.id == login.id,
        )
        for one in await SessionService.all_of(project, user.id, user.session_version)
    ]


@router.delete("/logins/{login_id}", status_code=204)
async def end_login(
    project: CurrentProject,
    login: OwnLogin,
    login_id: Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")],
) -> None:
    """One of the same account. Of any other, or already ended, nothing happens."""
    await SessionService.end(project, login.user.id, login_id)


@router.post("/logins/end", status_code=204)
async def end_logins(
    project: CurrentProject, login: OwnLogin, which: LoginsToEnd
) -> None:
    user = login.user
    but = None if which.this_too else login.id
    await SessionService.end_all(project, user.id, user.session_version, but)


@router.get("/verify-token", response_model=VerifyTokenResponse)
async def verify_token(
    action_list: Annotated[List[UserPermissionsEnum], Query(alias="action")],
    user: Annotated[User, Depends(AuthService.get_current_active_user)],
):
    if not all(getattr(user, permission, False) for permission in action_list):
        missing = [
            permission
            for permission in action_list
            if not getattr(user, permission, False)
        ]
        return VerifyTokenResponse(
            valid=False,
            reason=f"Missing permission(s): {', '.join(missing)}",
        )
    return VerifyTokenResponse(valid=True)


@router.post("/email-confirmation", status_code=204)
async def send_email_confirmation(
    project: CurrentProject,
    user: Annotated[User, Depends(AuthService.get_current_active_user)],
    language: CurrentLanguage,
) -> None:
    """Sends another link to confirm the email. The previous one stops working."""
    await ask_email(CONFIRMATION, str(user.id))
    await EmailLinkService.send_confirmation(project, user, language)


@router.post("/email-confirmation/confirm", status_code=204)
async def confirm_email(project: CurrentProject, link: LinkToken) -> None:
    await EmailLinkService.confirm(project, link.token)


@router.post("/password-reset", status_code=204)
async def request_password_reset(
    project: OwnLoginProject, request: EmailIn, language: CurrentLanguage
) -> None:
    """
    Sends a link to choose a new password. The answer is the same whether or not there
    is an account with this email.
    """
    await ask_email(RESET, f"{project.id} {request.email}")
    await EmailLinkService.request_reset(project, request.email, language)


@router.post("/password-reset/confirm", status_code=204)
async def reset_password(
    project: OwnLoginProject, new: NewPassword, language: CurrentLanguage
) -> None:
    """Changes the password and ends every session."""
    await EmailLinkService.reset(project, new.token, new.password, language)
