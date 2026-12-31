"""
Logging in with a face, a finger or the code of a device (WebAuthn). The device keeps a key
for each site and only signs with it there, so there is nothing to guess, to steal from
here, or to type in a false page. What is signed is random and works once.
"""

import json
from datetime import datetime, timezone
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi_async_sqlalchemy import db
from loguru import logger
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, parse_client_data_json
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from src.configs.projects import Project
from src.database.models.passkeys import Passkey
from src.database.models.users import User
from src.exceptions.http_exceptions import (
    AlreadyConnectedException,
    EmailNotSentException,
    EmailsNotAvailableException,
    InvalidPasskeyException,
    MethodNotAllowedException,
    TooManyPasskeysException,
)
from src.schemas.passkeys import NewPasskey, UsedPasskey
from src.services.notification_service import NotificationService
from src.services.openid_service import ask, place
from src.utils.rate_limits import LOGIN
from src.utils.visitors import Visitor

SECONDS = 5 * 60
"""To look at the phone, find it, or read the code with it"""
MOST = 20
"""Of one account in one app"""
KNOWN_TRANSPORTS = {one.value for one in AuthenticatorTransport}

What = Literal["login", "add", "confirm"]


class PasskeyService:
    def __init__(self, project: Project):
        site = urlsplit(project.app_url)
        # The accounts of ARTA are of many sites, and a passkey is only of one
        if project.app_id is None or not site.hostname:
            raise MethodNotAllowedException()
        self.project = project
        self.site = site.hostname
        self.origin = f"{site.scheme}://{site.netloc}"

    async def all_of(self, user: User) -> list[Passkey]:
        """The newest first."""
        found = await db.session.execute(
            select(Passkey)
            .where(Passkey.user_id == user.id)
            .order_by(Passkey.id.desc())
        )
        return list(found.scalars())

    # Adding

    async def begin_adding(self, user: User, login_id: str) -> dict[str, Any]:
        mine = await self.all_of(user)
        if len(mine) >= MOST:
            raise TooManyPasskeysException()
        options = generate_registration_options(
            rp_id=self.site,
            rp_name=self.project.name or self.site,
            # Says nothing about the person to who finds the device
            user_id=user.public_id.bytes,
            user_name=user.email,
            user_display_name=user.name,
            timeout=SECONDS * 1000,
            authenticator_selection=AuthenticatorSelectionCriteria(
                # Nobody types an email, so the device has to know the account
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            # One for each place is enough
            exclude_credentials=[_describe(one) for one in mine],
        )
        await self._remember(options.challenge, "add", user, login_id)
        return json.loads(options_to_json(options))

    async def add(
        self, user: User, login_id: str, given: NewPasskey, visitor: Visitor
    ) -> Passkey:
        challenge = await self._take(given, "add", user, login_id)
        try:
            made = verify_registration_response(
                credential=given.as_dict(),
                expected_challenge=challenge,
                expected_rp_id=self.site,
                expected_origin=self.origin,
                require_user_verification=True,
            )
        except Exception as error:  # Anything wrong in what a browser sent
            raise _refused(error) from None
        # One at a time, or many at once would go over the limit
        await db.session.execute(
            select(User.id).where(User.id == user.id).with_for_update()
        )
        count = select(func.count()).where(Passkey.user_id == user.id)
        if (await db.session.execute(count)).scalar_one() >= MOST:
            raise TooManyPasskeysException()
        is_here = given.authenticatorAttachment != "cross-platform"
        ways = KNOWN_TRANSPORTS & set(given.response.transports)
        try:
            passkey = await Passkey.new(
                user_id=user.id,
                app_id=self.project.app_id,
                credential_id=made.credential_id,
                public_key=made.credential_public_key,
                uses=made.sign_count,
                transports=",".join(sorted(ways)),
                device=visitor.device if is_here else None,
                is_synced=made.credential_backed_up,
            )
        except IntegrityError:
            await db.session.rollback()
            raise AlreadyConnectedException() from None
        logger.info(f"Passkey added: {user.id=}")
        db.session.expunge(passkey)
        await self._tell(user, passkey.device)
        return passkey

    async def _tell(self, user: User, device: str | None) -> None:
        """The owner finds out if it was someone else."""
        email, name, language = user.email, user.name, user.language
        await db.session.commit()
        try:
            await NotificationService.send(
                self.project,
                "login-connected",
                email,
                name,
                "",
                None,
                language,
                item={"name": f"Passkey ({device})" if device else "Passkey"},
            )
        except (EmailNotSentException, EmailsNotAvailableException):
            pass  # It was added anyway, and the reason is already in the log

    async def remove(self, user: User, passkey_id: int) -> None:
        """Of any other account, nothing happens."""
        await db.session.execute(
            delete(Passkey).where(Passkey.id == passkey_id, Passkey.user_id == user.id)
        )

    # Using

    async def begin_login(self) -> dict[str, Any]:
        """The device says whose it is, so this doesn't say who has an account."""
        return await self._begin("login", [])

    async def begin_confirming(self, user: User, login_id: str) -> dict[str, Any]:
        mine = await self.all_of(user)
        if not mine:
            raise InvalidPasskeyException()
        return await self._begin("confirm", mine, user, login_id)

    async def _begin(
        self,
        what: What,
        only: list[Passkey],
        user: User | None = None,
        login_id: str = "",
    ) -> dict[str, Any]:
        options = generate_authentication_options(
            rp_id=self.site,
            timeout=SECONDS * 1000,
            allow_credentials=[_describe(one) for one in only],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        await self._remember(options.challenge, what, user, login_id)
        return json.loads(options_to_json(options))

    async def log_in(self, given: UsedPasskey) -> User:
        challenge = await self._take(given, "login")
        passkey = await self._verify(given, challenge)
        user = await User.get_by_id(passkey.user_id)
        if not user or not user.can_enter:
            raise InvalidPasskeyException()
        logger.info(f"Logged in with a passkey: {user.id=}")
        return user

    async def confirm(self, user: User, login_id: str, given: UsedPasskey) -> None:
        challenge = await self._take(given, "confirm", user, login_id)
        await self._verify(given, challenge, user)

    async def _verify(
        self, given: UsedPasskey, challenge: bytes, only: User | None = None
    ) -> Passkey:
        passkey = await Passkey.get(
            Passkey.app_id == self.project.app_id,
            Passkey.credential_id == _bytes(given.id),
        )
        if not passkey or (only and passkey.user_id != only.id):
            raise _refused("unknown")
        await LOGIN.consume(f"{self.project.id} passkey {passkey.id}")
        owner = await User.get_by_id(passkey.user_id)
        handle = given.response.userHandle
        if handle is not None and _bytes(handle) != owner.public_id.bytes:
            raise _refused("of another account")
        try:
            used = verify_authentication_response(
                credential=given.as_dict(),
                expected_challenge=challenge,
                expected_rp_id=self.site,
                expected_origin=self.origin,
                credential_public_key=passkey.public_key,
                credential_current_sign_count=passkey.uses,
                require_user_verification=True,
            )
        except Exception as error:  # Anything wrong in what a browser sent
            raise _refused(error) from None
        await passkey.update(
            uses=used.new_sign_count,
            is_synced=used.credential_backed_up,
            used_at=datetime.now(timezone.utc),
        )
        return passkey

    # What is signed

    async def _remember(
        self, challenge: bytes, what: What, user: User | None, login_id: str
    ) -> None:
        kept = json.dumps(self._purpose(what, user, login_id))
        key = place("passkey", challenge.hex())
        await ask(lambda redis: redis.set(key, kept, SECONDS))

    def _purpose(self, what: What, user: User | None, login_id: str) -> list:
        return [self.project.app_id, what, user.id if user else None, login_id]

    async def _take(
        self,
        given: NewPasskey | UsedPasskey,
        what: What,
        user: User | None = None,
        login_id: str = "",
    ) -> bytes:
        """What was signed, if it was asked here, for this, and not used yet."""
        try:
            said = parse_client_data_json(_bytes(given.response.clientDataJSON))
        except InvalidPasskeyException:
            raise
        except Exception as error:
            raise _refused(error) from None
        # Inside the page of another site, the person doesn't see where they are
        if said.cross_origin:
            raise _refused("inside another site")
        key = place("passkey", said.challenge.hex())
        kept = await ask(lambda redis: redis.getdel(key))
        if not kept or json.loads(kept) != self._purpose(what, user, login_id):
            raise _refused("not asked, or too old")
        return said.challenge


def _describe(passkey: Passkey) -> PublicKeyCredentialDescriptor:
    return PublicKeyCredentialDescriptor(
        id=passkey.credential_id,
        transports=[
            AuthenticatorTransport(one) for one in passkey.transports.split(",") if one
        ]
        or None,
    )


def _bytes(text: str) -> bytes:
    try:
        return base64url_to_bytes(text)
    except ValueError as error:
        raise _refused(error) from None


def _refused(why: object) -> InvalidPasskeyException:
    logger.warning(f"Passkey refused: {why}")
    return InvalidPasskeyException()
