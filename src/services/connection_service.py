"""
Programs that act for a person in an app, such as an assistant that uses MCP. The app
shows the pages and speaks OAuth 2.1 with the program. Here is what has to be right: who
agreed, codes that work once, and tokens that end with the account.
"""

import hmac
import json
import secrets
from base64 import urlsafe_b64encode
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import Any
from urllib.parse import urlsplit

from fastapi_async_sqlalchemy import db
from sqlalchemy import delete, func, select, update

from src.configs.projects import Project
from src.database.models.connections import Connection, ConnectionClient
from src.database.models.users import User
from src.exceptions.http_exceptions import (
    ConnectionRefusedException,
    CredentialsException,
    SessionsUnavailableException,
)
from src.schemas.connections import (
    LOOPBACK,
    AnswerIn,
    AnswerOut,
    AskIn,
    ClientIn,
    CodeIn,
    RefreshIn,
    RequestOut,
    TokensOut,
    place_of,
)
from src.services.access_service import AccessService
from src.utils import redis_client

REQUEST_SECONDS = 15 * 60
CODE_SECONDS = 60
ACCESS_SECONDS = 60 * 60
TWICE_SECONDS = 60
REFRESH_DAYS = 60
"""Without use. Each renewal begins it again"""
MAX_CONNECTIONS = 20
"""Of one person in one project. The oldest leaves"""
UNUSED_CLIENT_DAYS = 7


async def _ask(action) -> Any:
    try:
        return await redis_client.ask(action)
    except redis_client.RedisUnavailable:
        raise SessionsUnavailableException() from None


def _hash(secret: str) -> str:
    return sha256(secret.encode()).hexdigest()


def _place(kind: str, secret: str) -> str:
    return f"login:connection-{kind}:{_hash(secret)}"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _is_same(registered: str, given: str) -> bool:
    """The same address. A program in the computer opens another port each time."""
    if registered == given:
        return True
    one, other = urlsplit(registered), urlsplit(given)
    try:
        both_here = one.hostname in LOOPBACK and one.hostname == other.hostname
        _ = other.port
    except ValueError:
        return False
    return (
        both_here
        and one.scheme == other.scheme == "http"
        and other.username is None
        and (one.path, one.query) == (other.path, other.query)
        and not other.fragment
    )


class ConnectionService:
    def __init__(self, project: Project):
        self.project = project

    async def register(self, given: ClientIn) -> ConnectionClient:
        """Anyone can, so the ones that nobody agreed with leave."""
        used = select(Connection.client_id)
        old = _now() - timedelta(days=UNUSED_CLIENT_DAYS)
        await db.session.execute(
            delete(ConnectionClient).where(
                ConnectionClient.project == self.project.id,
                ConnectionClient.created_at < old,
                ConnectionClient.id.not_in(used),
            )
        )
        return await ConnectionClient.new(
            public_id=secrets.token_urlsafe(24),
            project=self.project.id,
            name=given.name,
            redirect_uris=given.redirect_uris,
        )

    async def client_of(self, client_id: str) -> ConnectionClient:
        found = await ConnectionClient.get(
            ConnectionClient.public_id == client_id,
            ConnectionClient.project == self.project.id,
        )
        if not found:
            raise ConnectionRefusedException("invalid_client")
        return found

    async def ask(self, given: AskIn) -> str:
        """What the person will decide."""
        client = await self.client_of(given.client_id)
        if not any(_is_same(one, given.redirect_uri) for one in client.redirect_uris):
            raise ConnectionRefusedException("invalid_redirect_uri")
        secret = secrets.token_urlsafe(32)
        kept = json.dumps(
            {
                "project": self.project.id,
                "client": client.id,
                "name": client.name,
                **given.model_dump(exclude={"client_id"}),
            }
        )
        place = _place("request", secret)
        await _ask(lambda redis: redis.set(place, kept, ex=REQUEST_SECONDS))
        return secret

    async def waiting(self, secret: str) -> RequestOut:
        place = _place("request", secret)
        asked = self._read(await _ask(lambda redis: redis.get(place)))
        return RequestOut(
            name=asked["name"],
            goes_to=place_of(asked["redirect_uri"]),
            can_change=asked["can_change"],
        )

    async def answer(self, user: User, given: AnswerIn) -> AnswerOut:
        """Works once, whatever the answer is."""
        place = _place("request", given.request)
        asked = self._read(await _ask(lambda redis: redis.getdel(place)))
        code = None
        if given.agrees:
            code = secrets.token_urlsafe(32)
            agreed = {
                **asked,
                "user": user.id,
                "version": user.session_version,
                # The person can give less than what was asked, and never more
                "can_change": asked["can_change"] and given.can_change,
            }
            there = _place("code", code)
            await _ask(
                lambda redis: redis.set(there, json.dumps(agreed), ex=CODE_SECONDS)
            )
        return AnswerOut(
            redirect_uri=asked["redirect_uri"], code=code, state=asked["state"]
        )

    async def redeem(self, given: CodeIn) -> TokensOut:
        place = _place("code", given.code)
        text = await _ask(lambda redis: redis.getdel(place))
        if not text:
            await self._end_what_opened(given.code)
            raise ConnectionRefusedException("invalid_grant")
        agreed = json.loads(text)
        client = await self.client_of(given.client_id)
        challenge = urlsafe_b64encode(sha256(given.code_verifier.encode()).digest())
        if (
            agreed["project"] != self.project.id
            or agreed["client"] != client.id
            or agreed["redirect_uri"] != given.redirect_uri
            or not hmac.compare_digest(
                challenge.rstrip(b"="), agreed["code_challenge"].encode()
            )
        ):
            raise ConnectionRefusedException("invalid_grant")
        user = await self._person(agreed["user"], agreed["version"])
        if not user:
            raise ConnectionRefusedException("invalid_grant")
        await self._make_room(user)
        access, refresh, tokens = self._new_tokens()
        connection = await Connection.new(
            project=self.project.id,
            user_id=user.id,
            client_id=client.id,
            name=client.name,
            goes_to=place_of(given.redirect_uri),
            can_change=agreed["can_change"],
            session_version=user.session_version,
            **tokens,
        )
        opened, connection_id = _place("opened", given.code), connection.id
        await _ask(lambda redis: redis.set(opened, connection_id, ex=ACCESS_SECONDS))
        return self._tokens_out(access, refresh, connection)

    async def refresh(self, given: RefreshIn) -> TokensOut:
        """The old ones stop working. Of two at the same time, only one is answered."""
        client = await self.client_of(given.client_id)
        connection = await db.session.scalar(
            select(Connection)
            .where(
                Connection.refresh_hash == _hash(given.refresh_token),
                Connection.project == self.project.id,
                Connection.client_id == client.id,
                Connection.refresh_ends_at > func.now(),
            )
            .with_for_update()
        )
        if not connection:
            await self._end_if_copied(client, given.refresh_token)
        if not connection or not await self._person(
            connection.user_id, connection.session_version
        ):
            raise ConnectionRefusedException("invalid_grant")
        access, refresh, tokens = self._new_tokens()
        await connection.update(
            old_refresh_hash=connection.refresh_hash, renewed_at=_now(), **tokens
        )
        return self._tokens_out(access, refresh, connection)

    async def acting_for(self, token: str) -> tuple[User, Connection]:
        """Asked in every request, as the account can be blocked at any moment."""
        connection = await Connection.get(
            Connection.access_hash == _hash(token),
            Connection.project == self.project.id,
            Connection.access_ends_at > func.now(),
        )
        user = connection and await self._person(
            connection.user_id, connection.session_version
        )
        if not user:
            raise CredentialsException()
        # At most once a minute, to not write in every request
        now = _now()
        if not connection.used_at or now - connection.used_at > timedelta(minutes=1):
            await db.session.execute(
                update(Connection)
                .where(Connection.id == connection.id)
                .values(used_at=now)
            )
        return user, connection

    async def of(self, user: User) -> list[Connection]:
        found = await db.session.scalars(
            select(Connection)
            .where(
                Connection.user_id == user.id,
                Connection.project == self.project.id,
                # What an old password opened doesn't work anymore
                Connection.session_version == user.session_version,
                Connection.refresh_ends_at > func.now(),
            )
            .order_by(Connection.id.desc())
        )
        return list(found)

    async def end(self, user: User, connection_id: int) -> bool:
        ended = await db.session.execute(
            delete(Connection).where(
                Connection.id == connection_id,
                Connection.user_id == user.id,
                Connection.project == self.project.id,
            )
        )
        return bool(ended.rowcount)

    async def revoke(self, token: str) -> None:
        """From the program itself, with any of its two tokens."""
        given = _hash(token)
        await db.session.execute(
            delete(Connection).where(
                Connection.project == self.project.id,
                (Connection.access_hash == given) | (Connection.refresh_hash == given),
            )
        )

    def _read(self, text: str | None) -> dict[str, Any]:
        asked = json.loads(text) if text else None
        if not asked or asked["project"] != self.project.id:
            raise ConnectionRefusedException("request_over")
        return asked

    async def _person(self, user_id: int, version: int) -> User | None:
        """If the account can still get in, with the password that it had."""
        user = await User.get_by_id(user_id)
        works = (
            user
            and user.app_id == self.project.app_id
            and user.can_enter
            and user.session_version == version
            and AccessService.can_enter(self.project, user.email)
        )
        return user if works else None

    async def _make_room(self, user: User) -> None:
        kept = (
            select(Connection.id)
            .where(
                Connection.user_id == user.id,
                Connection.project == self.project.id,
                Connection.session_version == user.session_version,
                Connection.refresh_ends_at > func.now(),
            )
            .order_by(Connection.id.desc())
            .limit(MAX_CONNECTIONS - 1)
        )
        await db.session.execute(
            delete(Connection).where(
                Connection.user_id == user.id,
                Connection.project == self.project.id,
                Connection.id.not_in(kept),
            )
        )

    async def _end_what_opened(self, code: str) -> None:
        """A code used twice means that someone else has it."""
        place = _place("opened", code)
        opened = await _ask(lambda redis: redis.getdel(place))
        if opened:
            await db.session.execute(
                delete(Connection).where(
                    Connection.id == int(opened),
                    Connection.project == self.project.id,
                )
            )
            # The error that comes next would undo it
            await db.session.commit()

    async def _end_if_copied(self, client: ConnectionClient, token: str) -> None:
        """
        Two programs have a token that was already changed, and nobody knows which one is
        the right one. A program that asks twice at the same time isn't that.
        """
        await db.session.execute(
            delete(Connection).where(
                Connection.old_refresh_hash == _hash(token),
                Connection.client_id == client.id,
                Connection.project == self.project.id,
                Connection.renewed_at < _now() - timedelta(seconds=TWICE_SECONDS),
            )
        )
        # The error that comes next would undo it
        await db.session.commit()

    @staticmethod
    def _new_tokens() -> tuple[str, str, dict[str, Any]]:
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        now = _now()
        return (
            access,
            refresh,
            {
                "access_hash": _hash(access),
                "access_ends_at": now + timedelta(seconds=ACCESS_SECONDS),
                "refresh_hash": _hash(refresh),
                "refresh_ends_at": now + timedelta(days=REFRESH_DAYS),
            },
        )

    @staticmethod
    def _tokens_out(access: str, refresh: str, connection: Connection) -> TokensOut:
        return TokensOut(
            access_token=access,
            refresh_token=refresh,
            expires_in=ACCESS_SECONDS,
            can_change=connection.can_change,
        )
