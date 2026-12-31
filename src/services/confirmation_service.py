"""
Asking who is there before what would take the account from its owner. With logins that
last for months, a phone that was left open isn't enough. It counts for a few minutes, only
in the login that confirmed it.
"""

import secrets
from hashlib import sha256
from time import time

from typing import Any

from src.configs.projects import LoginMethod, Project
from src.exceptions.http_exceptions import (
    CodeOverException,
    ConfirmFirstException,
    CredentialsException,
    EmailNotSentException,
    EmailsNotAvailableException,
    WrongPasswordException,
)
from src.schemas.passkeys import ConfirmationIn, Way
from src.services.auth import Login
from src.services.external_service import CODE_TRIES, TICKET_SECONDS, TRY_CODE
from src.services.notification_service import NotificationService
from src.services.openid_service import ask, place
from src.services.passkey_service import PasskeyService
from src.utils.auth_util import verify_password_of
from src.utils.rate_limits import LINK_CODE, PASSWORD, ask_email, end_wait

RECENT_SECONDS = 10 * 60


class ConfirmationService:
    def __init__(self, project: Project, login: Login):
        self.project, self.login, self.user = project, login, login.user
        self._who = f"{project.id} {login.id}"

    async def is_confirmed(self) -> bool:
        if time() - self.login.started_at < RECENT_SECONDS:
            return True
        return bool(await ask(lambda redis: redis.exists(self._place("confirmed"))))

    async def require(self) -> None:
        if not await self.is_confirmed():
            raise ConfirmFirstException()

    async def ways(self) -> list[Way]:
        ways: list[Way] = []
        if await PasskeyService(self.project).all_of(self.user):
            ways.append("passkey")
        if self._has_password:
            ways.append("password")
        if NotificationService.settings_of(self.project):
            ways.append("email")
        return ways

    async def confirm(self, given: ConfirmationIn) -> None:
        if given.passkey:
            passkeys = PasskeyService(self.project)
            await passkeys.confirm(self.user, self.login.id, given.passkey)
        elif given.email_code is not None:
            await self._try_code(given.email_code)
        else:
            await PASSWORD.consume(str(self.user.id))
            password = (given.password or "").strip()
            right = await verify_password_of(password, self.user.password)
            if not right or not self._has_password:
                raise WrongPasswordException()
        key = self._place("confirmed")
        await ask(lambda redis: redis.set(key, 1, RECENT_SECONDS))

    async def send_code(self) -> None:
        if not NotificationService.settings_of(self.project):
            raise EmailsNotAvailableException()
        user = self.user
        # The same count of the codes that connect a login, as both fill the same inbox
        who = f"{self.project.id} {user.email}"
        await ask_email(LINK_CODE, who)
        code = f"{secrets.randbelow(10**6):06}"
        key, text = self._place("confirm-code"), self._hash(code)

        def keep(redis: Any) -> None:
            with redis.pipeline(transaction=True) as pipe:
                pipe.delete(key)
                pipe.hset(key, "code", text)
                pipe.expire(key, TICKET_SECONDS)
                pipe.execute()

        await ask(keep)
        try:
            await NotificationService.send(
                self.project,
                "login-code",
                user.email,
                user.name,
                None,
                TICKET_SECONDS // 60,
                user.language,
                code=code,
            )
        except EmailNotSentException:
            await end_wait(LINK_CODE, who)
            raise

    async def _try_code(self, written: str) -> None:
        key, text = self._place("confirm-code"), self._hash("".join(written.split()))
        right = await ask(lambda redis: redis.eval(TRY_CODE, 1, key, text, CODE_TRIES))
        if right < 0:
            raise CodeOverException()
        if not right:
            raise CredentialsException()

    @property
    def _has_password(self) -> bool:
        on = LoginMethod.PASSWORD in self.project.login_methods
        return on and self.user.has_password

    def _place(self, kind: str) -> str:
        return place(kind, self._who)

    def _hash(self, code: str) -> str:
        """With the login, or a list of every code would tell it."""
        return sha256(f"{self._who} {code}".encode()).hexdigest()
