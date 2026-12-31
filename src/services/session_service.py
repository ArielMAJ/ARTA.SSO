"""
Which logins work. The token says who it is and when it ends for good, and Redis says if
it still counts: it ends by itself without use, and when the person logs out. Each project
has its own, so logging in to one doesn't end the login of another.
"""

import json
from collections.abc import Callable
from dataclasses import asdict, dataclass
from enum import IntEnum
from itertools import batched
from time import time
from typing import Any
from uuid import uuid4

from src.configs.projects import Project
from src.exceptions.http_exceptions import (
    NotLetInException,
    SessionsUnavailableException,
)
from src.services.limit_service import Limit, LimitService
from src.utils import redis_client


MOST_LOGINS = 20
"""Of one account in one app. One more ends the one that is unused for longer"""


@dataclass(frozen=True)
class Where:
    """What is known about who logged in, for the person to recognize it later"""

    device: str | None = None
    location: str | None = None


@dataclass(frozen=True)
class OpenLogin:
    id: str
    where: Where
    started_at: int | None
    """None for the ones from before this was kept"""
    used_at: int


class SessionState(IntEnum):
    ENDED = 0
    ACTIVE = 1
    REPLACED = 2


# Who is in: each account, with the time when its login ends without use. It is changed
# together with the login, so that the two never disagree
_REMEMBER = """
redis.call('ZADD', KEYS[2], ARGV[3] + ARGV[2], ARGV[4])
if redis.call('TTL', KEYS[2]) < tonumber(ARGV[2]) then
  redis.call('EXPIRE', KEYS[2], ARGV[2])
end
"""
# When each login of the account was used. It stays while any of them can still work
_USED = """
redis.call('ZADD', KEYS[3], ARGV[3], ARGV[1])
for _, key in ipairs({KEYS[3], KEYS[4]}) do
  if redis.call('TTL', key) < tonumber(ARGV[2]) then
    redis.call('EXPIRE', key, ARGV[2])
  end
end
"""
# Counts and enters in one operation, or two people could take the last place
START = f"""
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', ARGV[3])
local most = tonumber(ARGV[5])
if most > 0 and not redis.call('ZSCORE', KEYS[2], ARGV[4])
  and redis.call('ZCARD', KEYS[2]) >= most then return 0 end
local before = redis.call('ZCARD', KEYS[2])
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
if ARGV[7] == '1' then redis.call('DEL', KEYS[3], KEYS[4]) end
redis.call('HSET', KEYS[4], ARGV[1], ARGV[6])
{_REMEMBER}
{_USED}
local after = redis.call('ZCARD', KEYS[2])
if most > 0 and after > before and after >= most then return 2 end
return 1
"""
"""0 when there is no room, and 2 when it was the last place"""
# Checks and renews in one operation, so that what ended doesn't come back
USE = f"""
local current = redis.call('GET', KEYS[1])
if not current then return 0 end
if current ~= ARGV[1] then return 2 end
redis.call('EXPIRE', KEYS[1], ARGV[2])
{_REMEMBER}
{_USED}
return 1
"""
# With many logins for each account, one of the others can still be there
END = """
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
redis.call('DEL', KEYS[1])
redis.call('ZREM', KEYS[3], ARGV[1])
redis.call('HDEL', KEYS[4], ARGV[1])
if ARGV[3] == '1' or redis.call('ZCARD', KEYS[3]) == 0 then
  redis.call('ZREM', KEYS[2], ARGV[2])
end
return 1
"""


async def _ask(action: Callable[[Any], Any]) -> Any:
    try:
        return await redis_client.ask(action)
    except redis_client.RedisUnavailable:
        raise SessionsUnavailableException() from None


def _key(project: Project, user_id: int, login_id: str) -> str:
    """With one login for each account, they all have the same key, and the last wins."""
    key = f"login:session:{project.id}:{user_id}"
    return key if project.one_login else f"{key}:{login_id}"


def _online(project: Project) -> str:
    return f"login:online:{project.id}"


def _keys(project: Project, user_id: int, login_id: str) -> tuple[str, str, str, str]:
    account = f"{project.id}:{user_id}"
    return (
        _key(project, user_id, login_id),
        _online(project),
        f"login:last-use:{account}",
        f"login:where:{account}",
    )


class SessionService:
    @staticmethod
    async def start(
        project: Project, user_id: int, version: int, where: Where | None = None
    ) -> str:
        """Returns the id of the new login."""
        login_id = uuid4().hex
        keys = _keys(project, user_id, login_id)
        idle, now, most = project.idle_minutes * 60, int(time()), project.max_online
        kept = {**asdict(where or Where()), "at": now, "version": version}
        only = int(project.one_login)
        entered = await _ask(
            lambda redis: redis.eval(
                START,
                4,
                *keys,
                login_id,
                idle,
                now,
                user_id,
                most or 0,
                json.dumps(kept),
                only,
            )
        )
        if entered != 1:
            await LimitService.reached(project, Limit.ONLINE)
        if not entered:
            raise NotLetInException("too_many_people")
        used = keys[2]
        extra = await _ask(lambda redis: redis.zrange(used, 0, -MOST_LOGINS - 1))
        for old in extra:
            await SessionService.end(project, user_id, old)
        return login_id

    @staticmethod
    async def use(project: Project, user_id: int, login_id: str) -> SessionState:
        keys = _keys(project, user_id, login_id)
        idle, now = project.idle_minutes * 60, int(time())
        return SessionState(
            await _ask(
                lambda redis: redis.eval(USE, 4, *keys, login_id, idle, now, user_id)
            )
        )

    @staticmethod
    async def end(project: Project, user_id: int, login_id: str) -> None:
        """Only this one, so that an old token can't end a new login."""
        keys = _keys(project, user_id, login_id)
        only = int(project.one_login)
        await _ask(lambda redis: redis.eval(END, 4, *keys, login_id, user_id, only))

    @staticmethod
    async def all_of(project: Project, user_id: int, version: int) -> list[OpenLogin]:
        """The logins of an account that still work, and the last used one first."""
        _, _, used, where = _keys(project, user_id, "")

        def read(redis: Any) -> tuple[list[tuple[str, float]], dict[str, str], list]:
            times = redis.zrevrange(used, 0, -1, withscores=True)
            keys = [_key(project, user_id, one) for one, _ in times]
            return times, redis.hgetall(where), redis.mget(keys) if keys else []

        times, details, current = await _ask(read)
        found = []
        for (login_id, at), working in zip(times, current, strict=True):
            kept = json.loads(details.get(login_id, "{}"))
            # It ended by itself, or with a new password
            if working != login_id or kept.get("version", version) != version:
                await SessionService._forget(used, where, login_id)
                continue
            place = Where(kept.get("device"), kept.get("location"))
            found.append(OpenLogin(login_id, place, kept.get("at"), int(at)))
        return found

    @staticmethod
    async def _forget(used: str, where: str, login_id: str) -> None:
        await _ask(lambda redis: redis.zrem(used, login_id))
        await _ask(lambda redis: redis.hdel(where, login_id))

    @staticmethod
    async def end_all(
        project: Project, user_id: int, version: int, but: str | None = None
    ) -> None:
        """Every login of an account in this app, or every one except the one in use."""
        for login in await SessionService.all_of(project, user_id, version):
            if login.id != but:
                await SessionService.end(project, user_id, login.id)

    @staticmethod
    async def end_everyone(project: Project) -> None:
        """
        For when an app changes between one login and many. They are kept with other
        names, so the ones of before would stop now and come back in the next change.
        """

        def erase(redis: Any) -> None:
            for kind in ("session", "last-use", "where"):
                found = redis.scan_iter(f"login:{kind}:{project.id}:*", count=500)
                for some in batched(found, 500):
                    redis.delete(*some)
            redis.delete(_online(project))

        await _ask(erase)

    @staticmethod
    async def online(project: Project) -> int:
        """How many people have a login that works now."""
        now = int(time())
        return await _ask(
            lambda redis: redis.zcount(_online(project), f"({now}", "+inf")
        )

    @staticmethod
    async def is_online(project: Project, user_id: int) -> bool:
        place = _online(project)
        ends_at = await _ask(lambda redis: redis.zscore(place, user_id))
        return bool(ends_at and ends_at > time())

    @staticmethod
    async def who_is_online(project: Project) -> list[int]:
        found = await _ask(lambda redis: redis.zrange(_online(project), 0, -1))
        return [int(user_id) for user_id in found]

    @staticmethod
    async def give_places_back(project: Project, user_ids: list[int]) -> None:
        """Of people whose login doesn't open the app anymore."""
        if user_ids:
            await _ask(lambda redis: redis.zrem(_online(project), *user_ids))

    @staticmethod
    async def is_available() -> bool:
        try:
            return bool(await _ask(lambda redis: redis.ping()))
        except SessionsUnavailableException:
            return False
