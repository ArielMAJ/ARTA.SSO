from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Annotated, Union

import jwt
from fastapi import Depends
from fastapi.concurrency import run_in_threadpool
from fastapi.security import OAuth2PasswordBearer
from loguru import logger

from src.configs.envs import Config
from src.configs.projects import Project
from src.database.models.users import User
from src.database.models.visits import Visit
from src.exceptions.http_exceptions import (
    CredentialsException,
    InvalidPermissionLevelException,
    LoggedInElsewhereException,
    VisitException,
)
from src.services.access_service import AccessService
from src.services.session_service import SessionService, SessionState, Where
from src.services.visit_service import VisitService
from src.utils.auth_util import (
    get_password_hash,
    needs_new_hash,
    verify_password_of,
)
from src.utils.enums import UserTypeEnum
from src.utils.projects import CurrentProject
from src.utils.visitors import Visitor

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token")


@dataclass(frozen=True)
class Login:
    user: User
    id: str
    started_at: int
    """In seconds, for the apps that ask for a recent login"""
    visit: Visit | None = None
    """When it is who takes care of the platform, looking as this user"""
    ends_at: int = 0


class AuthService:
    @staticmethod
    async def authenticate_user(project: Project, username: str, password: str):
        user: Union[User, None] = await User.get_by_email(username, project.app_id)
        right = await verify_password_of(password, user.password if user else None)
        if not right or not user.can_enter:
            logger.warning(f"Login refused: user={user.id if user else None}")
            return False
        if needs_new_hash(user.password):
            await user.update(
                password=await run_in_threadpool(get_password_hash, password)
            )
        logger.info(f"Logged in: {user.id=}")
        return user

    @staticmethod
    async def start_session(
        project: Project, user: User, visitor: Visitor | None = None
    ) -> tuple[str, datetime]:
        """Returns the token and when it ends. Every way to log in ends here."""
        AccessService.require_enter(project, user.email)
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(minutes=project.max_minutes)
        where = Where(visitor.device, visitor.location) if visitor else None
        to_encode = {
            # What it opens. The other projects refuse it
            "aud": project.id,
            "sub": user.email,
            # Also the number, since another person can have the same email later
            "uid": user.id,
            "ver": user.session_version,
            "jti": await SessionService.start(
                project, user.id, user.session_version, where
            ),
            "iat": now,
            "exp": expires_at,
        }
        encoded_jwt = jwt.encode(
            to_encode, Config.AUTH.SECRET_KEY, algorithm=Config.AUTH.ALGORITHM
        )
        return encoded_jwt, expires_at

    @staticmethod
    async def get_current_login(
        project: CurrentProject,
        token: Annotated[str, Depends(oauth2_scheme)],
    ) -> Login:
        """Of the user, and not of who opened the app as them."""
        login = await AuthService.login_of(project, token)
        if login.visit:
            raise VisitException()
        return login

    @staticmethod
    async def get_any_login(
        project: CurrentProject,
        token: Annotated[str, Depends(oauth2_scheme)],
    ) -> Login:
        """Also of a visit. Only for what doesn't change the account."""
        return await AuthService.login_of(project, token)

    @staticmethod
    async def login_of(project: Project, token: str) -> Login:
        """Whose it is, or an error when it doesn't work anymore in this project."""
        try:
            payload = jwt.decode(
                token,
                Config.AUTH.SECRET_KEY,
                algorithms=[Config.AUTH.ALGORITHM],
                audience=project.id,
                options={
                    "require": ["aud", "exp", "sub", "uid", "ver", "jti"],
                    # The clock of another instance can be a little ahead
                    "verify_iat": False,
                },
            )
        except jwt.InvalidTokenError:
            raise CredentialsException() from None
        user: Union[User, None] = await User.get_by_id(payload["uid"])
        if (
            user is None
            or user.app_id != project.app_id
            or user.email != payload["sub"]
            or user.session_version != payload["ver"]
        ):
            raise CredentialsException()
        if not user.can_enter:
            raise CredentialsException()
        # Whoever leaves the list also leaves the app
        if not AccessService.can_enter(project, user.email):
            raise CredentialsException()
        if "visit" in payload:
            visit = await Visit.get_by_id(payload["visit"])
            if not visit or not await VisitService.works(
                project, user.id, payload["jti"], visit
            ):
                raise CredentialsException()
            return Login(user, payload["jti"], 0, visit, int(payload["exp"]))
        # Last, so that only who could get in keeps the login going
        state = await SessionService.use(project, user.id, payload["jti"])
        if state is SessionState.REPLACED:
            raise LoggedInElsewhereException()
        if state is not SessionState.ACTIVE:
            raise CredentialsException()
        # The ones from before `iat` began with the time that the app had
        started_at = int(payload.get("iat", payload["exp"] - project.max_minutes * 60))
        return Login(user, payload["jti"], started_at)

    @staticmethod
    async def get_current_active_user(
        login: Annotated[Login, Depends(get_current_login)],
    ) -> User:
        return login.user

    @staticmethod
    async def is_admin(
        current_user: Annotated[User, Depends(get_current_active_user)],
    ):
        if current_user.user_type_title != UserTypeEnum.ADMIN:
            raise InvalidPermissionLevelException()
        return current_user
