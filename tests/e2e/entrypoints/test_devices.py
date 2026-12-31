"""Where an account is open, ending those logins, and how long they work."""

from time import time

import jwt
import pytest

from src.configs.envs import Config
from src.services import session_service
from src.utils import redis_client
from tests.e2e.entrypoints.test_apps import PASSWORD, Caller, apps, database, email
from tests.e2e.entrypoints.test_projects import WHAT, found, office, shop

__all__ = ["apps", "database", "email", "office", "pytestmark", "shop"]
pytestmark = pytest.mark.anyio

IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_2) Version/26.2 Mobile Safari/604.1"
WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/150.0 Safari/537.36"
MANY = {"idle_minutes": 43200, "max_minutes": 129600, "one_login": False}


async def last(office: Caller, **duration) -> object:
    body = {**WHAT, "duration": {**MANY, **duration}}
    return await office.ask("PUT", "/projects/shop", json=body)


@pytest.fixture
async def many(office, shop, email) -> Caller:
    """An app where an account can be open in many places"""
    assert (await last(office)).status_code == 204
    assert (await shop.register(email)).status_code == 200
    return shop


async def enter(shop: Caller, email: str, agent: str = IPHONE, place="Recife, PE"):
    answer = await shop.client.post(
        "/auth/token",
        data={"username": email, "password": PASSWORD},
        headers={
            **shop.key,
            "X-Person-Device": agent,
            "X-Person-Location": place,
            "X-Person-IP": "203.0.113.7",
        },
    )
    assert answer.status_code == 200
    return answer.json()["access_token"]


async def works(shop: Caller, *tokens: str) -> list[bool]:
    answers = [await shop.ask("GET", "/user/me", token) for token in tokens]
    return [answer.status_code == 200 for answer in answers]


async def logins(shop: Caller, token: str) -> list[dict]:
    answer = await shop.ask("GET", "/auth/logins", token)
    assert answer.status_code == 200
    return answer.json()


async def test_each_login_says_where_it_is(many, email):
    phone = await enter(many, email)
    computer = await enter(many, email, WINDOWS, "Olinda, PE")
    listed = await logins(many, phone)
    assert {(x["device"], x["location"], x["is_this"]) for x in listed} == {
        ("Safari, iPhone", "Recife, PE", True),
        ("Chrome, Windows", "Olinda, PE", False),
    }
    assert all(abs(x["used_at"] - time()) < 5 for x in listed)
    assert all(abs(x["started_at"] - time()) < 5 for x in listed)
    assert await works(many, phone, computer) == [True, True]
    # The address of the connection isn't kept anywhere
    kept = await redis_client.ask(
        lambda redis: [redis.hgetall(k) for k in redis.keys("login:where:shop:*")]
    )
    assert kept and "203.0.113.7" not in str(kept)


async def test_ending_one_the_others_and_all(many, email):
    one, two, three = [await enter(many, email) for _ in range(3)]
    second = next(x["id"] for x in await logins(many, two) if x["is_this"])
    path = f"/auth/logins/{second}"
    assert (await many.ask("DELETE", path, one)).status_code == 204
    assert await works(many, one, two, three) == [True, False, True]
    assert len(await logins(many, one)) == 2
    # Again, or one that never existed
    for gone in (path, f"/auth/logins/{'0' * 32}"):
        assert (await many.ask("DELETE", gone, one)).status_code == 204
    assert (await many.ask("DELETE", "/auth/logins/*", one)).status_code == 422

    answer = await many.ask("POST", "/auth/logins/end", one, json={})
    assert answer.status_code == 204
    assert await works(many, one, three) == [True, False]
    four = await enter(many, email)
    both = {"this_too": True}
    answer = await many.ask("POST", "/auth/logins/end", one, json=both)
    assert answer.status_code == 204
    assert await works(many, one, four) == [False, False]


async def test_nobody_ends_the_login_of_someone_else(many, email):
    other = "other" + email
    assert (await many.register(other)).status_code == 200
    mine, theirs = await enter(many, email), await enter(many, other)
    [login] = await logins(many, theirs)
    path = f"/auth/logins/{login['id']}"
    assert (await many.ask("DELETE", path, mine)).status_code == 204
    await many.ask("POST", "/auth/logins/end", mine, json={"this_too": True})
    assert await works(many, mine, theirs) == [False, True]
    for method, place in (("GET", "/auth/logins"), ("DELETE", path)):
        assert (await many.ask(method, place)).status_code == 401
        assert (await many.ask(method, place, mine)).status_code == 401


async def test_what_ended_leaves_the_list(many, email):
    here, gone = await enter(many, email), await enter(many, email)
    assert (await many.ask("POST", "/auth/logout", gone)).status_code == 204
    assert len(await logins(many, here)) == 1
    gone = await enter(many, email)
    id = next(x["id"] for x in await logins(many, gone) if x["is_this"])
    # Without use for too long
    await redis_client.ask(
        lambda redis: [redis.delete(k) for k in redis.keys(f"login:session:*:{id}")]
    )
    assert [x["is_this"] for x in await logins(many, here)] == [True]


async def test_the_one_unused_for_longer_gives_its_place(many, email, monkeypatch):
    monkeypatch.setattr(session_service, "MOST_LOGINS", 2)
    clock = iter(range(int(time()), int(time()) + 100))
    monkeypatch.setattr(session_service, "time", lambda: next(clock))
    one, two = await enter(many, email), await enter(many, email)
    assert await works(many, one) == [True]
    three = await enter(many, email)
    assert await works(many, one, two, three) == [True, False, True]


async def test_an_app_with_one_login_shows_only_it(shop, email):
    assert (await shop.register(email)).status_code == 200
    old, new = await enter(shop, email), await enter(shop, email, WINDOWS)
    assert await works(shop, old, new) == [False, True]
    [login] = await logins(shop, new)
    assert login["is_this"] and login["device"] == "Chrome, Windows"


async def test_the_duration_of_an_app(office, shop, email):
    usual = {"idle_minutes": 30, "max_minutes": 480, "one_login": True}
    assert (await found(office))["duration"] == usual
    assert (await shop.register(email)).status_code == 200
    before = await enter(shop, email)
    assert (await last(office, one_login=True)).status_code == 204
    assert (await found(office))["duration"] == {**MANY, "one_login": True}
    # Who is in goes on, and with the time without use that is new
    assert await works(shop, before) == [True]
    left = await redis_client.ask(
        lambda redis: [redis.ttl(k) for k in redis.keys("login:session:shop:*")]
    )
    assert max(left) > 43190 * 60
    after = await enter(shop, email)
    ends = jwt.decode(after, options={"verify_signature": False})
    assert ends["exp"] - ends["iat"] == 129600 * 60
    # An older backoffice doesn't send it, and nothing changes
    assert (await office.ask("PUT", "/projects/shop", json=WHAT)).status_code == 204
    assert (await found(office))["duration"]["max_minutes"] == 129600
    [change] = [
        x
        for x in (await office.ask("GET", "/projects/shop/changes")).json()
        if x["what"] == "duration"
    ]
    assert change["detail"] == "30 480 1 > 43200 129600 1"


@pytest.mark.parametrize(
    ("wrong", "what"),
    [
        ({"idle_minutes": 4}, "idle"),
        ({"idle_minutes": 90 * 1440 + 1, "max_minutes": 365 * 1440}, "idle"),
        ({"max_minutes": 43199}, "longest"),
        ({"max_minutes": 365 * 1440 + 1}, "longest"),
    ],
)
async def test_durations_that_make_no_sense(office, shop, wrong, what):
    before = await found(office)
    answer = await last(office, **wrong)
    assert answer.status_code == 422
    assert answer.json()["detail"][0]["type"] == what
    assert await found(office) == before


async def test_changing_between_one_login_and_many(office, many, email):
    first = await enter(many, email)
    assert (await last(office, one_login=True)).status_code == 204
    assert await works(many, first) == [False]
    second = await enter(many, email)
    assert (await last(office)).status_code == 204
    # Neither of them comes back
    assert await works(many, first, second) == [False, False]
    assert await works(many, await enter(many, email)) == [True]


async def test_a_token_from_before_still_says_when_it_began(many, email):
    token = await enter(many, email)
    kept = jwt.decode(token, options={"verify_signature": False})
    del kept["iat"]
    old = jwt.encode(kept, Config.AUTH.SECRET_KEY, algorithm=Config.AUTH.ALGORITHM)
    assert await works(many, old) == [True]
