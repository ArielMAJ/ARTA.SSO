"""
Opening an app as one of its users, to help them. The login is another one: it has a mark,
ends by itself in half an hour, and the login of the user goes on. The backoffice gets a
code that works once, and only the server of the app can change it for the login.
"""

import json
import secrets
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import Any

import jwt
from fastapi_async_sqlalchemy import db
from loguru import logger
from sqlalchemy import ColumnElement, select, update

from src.configs.envs import Config
from src.configs.projects import Project
from src.database.models.users import User
from src.database.models.visits import Visit
from src.exceptions.http_exceptions import (
    InvalidLinkException,
    SessionsUnavailableException,
)
from src.schemas.accounts import VisitOut
from src.services.access_service import AccessService
from src.utils import redis_client

CODE_SECONDS = 60
VISIT_MINUTES = 30
NEWEST = 20


async def _ask(action) -> Any:
    try:
        return await redis_client.ask(action)
    except redis_client.RedisUnavailable:
        raise SessionsUnavailableException() from None


def _code_place(code: str) -> str:
    return f"login:visit-code:{sha256(code.encode()).hexdigest()}"


def _place(project: Project, login_id: str) -> str:
    return f"login:visit:{project.id}:{login_id}"


class VisitService:
    @staticmethod
    async def begin(
        project: Project, user: User, visitor: User, reason: str, can_change: bool
    ) -> str:
        """The code. It is written before anything opens."""
        visit = await Visit.new(
            app_id=project.app_id,
            user_id=user.id,
            visitor_id=visitor.id,
            reason=reason,
            can_change=can_change,
        )
        visit_id = visit.id
        await db.session.commit()
        code = secrets.token_urlsafe(32)
        kept = json.dumps({"visit": visit_id, "project": project.id})
        await _ask(lambda redis: redis.set(_code_place(code), kept, ex=CODE_SECONDS))
        logger.info(f"Visit {visit_id} to user {user.id} can begin")
        return code

    @staticmethod
    async def open(project: Project, code: str) -> tuple[str, datetime]:
        """The login, for the server of the app."""
        kept = json.loads(
            await _ask(lambda redis: redis.getdel(_code_place(code))) or "{}"
        )
        # Of another app, or used, or late
        if kept.get("project") != project.id or not project.allows_visits:
            raise InvalidLinkException()
        visit = await Visit.get_by_id(kept["visit"])
        user = await User.get_by_id(visit.user_id) if visit else None
        if (
            not user
            or not await VisitService.goes_on(visit)
            or not user.can_enter
            or not AccessService.can_enter(project, user.email)
        ):
            raise InvalidLinkException()
        now = datetime.now(timezone.utc)
        expires_at, login_id = (
            now + timedelta(minutes=VISIT_MINUTES),
            secrets.token_hex(),
        )
        await visit.update(opened_at=now)
        await _ask(
            lambda redis: redis.set(
                _place(project, login_id), user.id, ex=VISIT_MINUTES * 60
            )
        )
        token = jwt.encode(
            {
                "aud": project.id,
                "sub": user.email,
                "uid": user.id,
                "ver": user.session_version,
                "jti": login_id,
                "exp": expires_at,
                "visit": visit.id,
            },
            Config.AUTH.SECRET_KEY,
            algorithm=Config.AUTH.ALGORITHM,
        )
        return token, expires_at

    @staticmethod
    async def goes_on(visit: Visit) -> bool:
        """Nothing ended it, and who opened it can still log in."""
        if visit.ended_at or not visit.visitor_id:
            return False
        visitor = await User.get_by_id(visit.visitor_id)
        return bool(visitor and visitor.can_enter)

    @staticmethod
    async def works(
        project: Project, user_id: int, login_id: str, visit: Visit
    ) -> bool:
        """It isn't renewed: it ends on time even when it is in use."""
        if not project.allows_visits or not await VisitService.goes_on(visit):
            return False
        kept = await _ask(lambda redis: redis.get(_place(project, login_id)))
        return kept == str(user_id)

    @staticmethod
    async def end(project: Project, login_id: str, visit: Visit) -> None:
        await _ask(lambda redis: redis.delete(_place(project, login_id)))
        await visit.update(ended_at=datetime.now(timezone.utc))

    @staticmethod
    async def end_all(which: ColumnElement[bool]) -> None:
        """For good, so that turning something on again doesn't bring them back. The ones
        that were not opened yet too. What the time already ended stays as it is."""
        now = datetime.now(timezone.utc)
        recent = Visit.created_at > now - timedelta(minutes=VISIT_MINUTES + 5)
        await db.session.execute(
            update(Visit)
            .where(which, Visit.ended_at.is_(None), recent)
            .values(ended_at=now)
        )

    @staticmethod
    async def of(user: User) -> list[VisitOut]:
        """The newest ones that were opened."""
        found = await db.session.execute(
            select(Visit)
            .where(Visit.user_id == user.id, Visit.opened_at.is_not(None))
            .order_by(Visit.id.desc())
            .limit(NEWEST)
        )
        visits = list(found.scalars())
        names = await names_of({visit.visitor_id for visit in visits})
        now = datetime.now(timezone.utc)
        out = []
        for visit in visits:
            last = visit.opened_at + timedelta(minutes=VISIT_MINUTES)
            out.append(
                VisitOut(
                    by=names.get(visit.visitor_id, ""),
                    reason=visit.reason,
                    can_change=visit.can_change,
                    opened_at=visit.opened_at,
                    ended_at=visit.ended_at or (last if last <= now else None),
                )
            )
        return out


async def names_of(ids: set[int | None]) -> dict[int, str]:
    known = {one for one in ids if one}
    return {user.id: user.name for user in await User.get_all(User.id.in_(known))}
