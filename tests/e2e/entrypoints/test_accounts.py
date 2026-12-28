"""The accounts of the apps in the backoffice, and opening an app as one of its users."""

import asyncio
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import jwt
import pytest
from fastapi_async_sqlalchemy import db
from sqlalchemy import delete, select

from src.configs.envs import Config
from src.database.models.user_types import UserType
from src.database.models.users import User
from src.database.models.visits import Visit
from src.services import visit_service
from src.services.project_service import who_of
from src.utils import redis_client
from src.utils.enums import UserTypeEnum
from src.utils.rate_limits import WRONG_KEYS
from tests.e2e.entrypoints.test_apps import Caller, apps, database, email
from tests.e2e.entrypoints.test_email_links import PASSWORD, outbox
from tests.e2e.entrypoints.test_projects import office, shop

__all__ = ["apps", "database", "email", "office", "outbox", "pytestmark", "shop"]
pytestmark = pytest.mark.anyio
WHY = "Relatório em branco"


@pytest.fixture
async def ada(database):
    """Who takes care of the platform, with an ARTA account."""
    address = f"{uuid4().hex}@example.com"
    async with db(commit_on_exit=True):
        kind = await UserType.get_by_title(UserTypeEnum.USER)
        user = await User.new(
            user_type_id=kind.id, name="Ada Admin", email=address, password="none"
        )
        by = f"arta:{user.public_id}"
    yield by
    async with db(commit_on_exit=True):
        await db.session.execute(delete(User).where(User.email == address))


@pytest.fixture
async def ana(shop, email) -> int:
    return (await shop.register(email)).json()["id"]


async def allow(office: Caller, by: str, allows: bool = True, app: str = "shop"):
    body = {"allows_visits": allows, "by": by}
    done = await office.ask("PUT", f"/projects/{app}/visits", json=body)
    assert done.status_code == 204


async def begin(office: Caller, user: int, by: str, **more):
    body = {"by": by, "reason": WHY, **more}
    return await office.ask("POST", f"/projects/shop/accounts/{user}/visits", json=body)


@pytest.fixture
async def look(office, shop, ada, ana):
    """Opens the app as Ana, and answers the token."""
    await allow(office, ada)

    async def opened(**more) -> str:
        code = (await begin(office, ana, ada, **more)).json()["code"]
        answer = await shop.ask("POST", "/auth/visit", json={"code": code})
        assert answer.status_code == 200
        return answer.json()["access_token"]

    return opened


async def whole(office: Caller, user: int) -> dict:
    return (await office.ask("GET", f"/projects/shop/accounts/{user}")).json()


async def test_nobody_else_gets_in(client, shop, ana, monkeypatch):
    # Counted apart, as the other tests use wrong keys too
    monkeypatch.setattr(WRONG_KEYS, "name", uuid4().hex)
    here = f"/projects/shop/accounts/{ana}"
    ways = [
        ("POST", "/projects/accounts/search"),
        ("GET", here),
        ("PUT", here),
        ("PUT", f"{here}/blocked"),
        ("POST", f"{here}/end"),
        ("POST", f"{here}/password-link"),
        ("POST", f"{here}/visits"),
        ("PUT", "/projects/shop/visits"),
    ]
    for method, path in ways:
        for caller in (Caller(client), shop):
            assert (await caller.ask(method, path, json={})).status_code == 403


async def test_accounts_are_found_in_every_app(office, apps, shop):
    one, _ = apps
    tail = uuid4().hex[:8]
    people = [(one, "Márcio Dias", "marcio"), (shop, "Marcia Reis", "outra")]
    for app, name, address in people:
        body = {"name": name, "email": f"{address}{tail}@example.com"}
        body["password"] = PASSWORD
        assert (await app.ask("POST", "/user/register", json=body)).status_code == 200

    async def find(**what):
        answer = await office.ask("POST", "/projects/accounts/search", json=what)
        return [one["name"] for one in answer.json()]

    assert await find(search=tail) == ["Marcia Reis", "Márcio Dias"]
    # With or without the accents, on both sides
    assert "Márcio Dias" in await find(search="MARCIO d")
    assert "Marcia Reis" in await find(search="márcia")
    assert await find(search=tail, app="shop") == ["Marcia Reis"]
    assert await find(search=tail, offset=1) == ["Márcio Dias"]
    assert await find(search=tail, app="nobody") == []
    # What a search can mean by itself means nothing
    assert await find(search="%") == [] and await find(search=tail + "_") == []
    assert len(await find()) >= 2
    [row] = (
        await office.ask(
            "POST", "/projects/accounts/search", json={"search": f"outra{tail}"}
        )
    ).json()
    assert (row["app"], row["app_name"], row["is_blocked"]) == ("shop", "Shop", False)
    assert await find(search=str(row["id"]), app="shop") == ["Marcia Reis"]
    assert not {"password", "session_version"} & set(await whole(office, row["id"]))


async def test_an_account_is_changed(office, shop, apps, ana, ada, email):
    token = await shop.token(email)
    path, new = f"/projects/shop/accounts/{ana}", f"new{email}"
    body = {"name": "Ana Lima", "email": new, "is_email_confirmed": True, "by": ada}
    assert (await office.ask("PUT", path, json=body)).status_code == 204
    seen = await whole(office, ana)
    assert (seen["name"], seen["email"]) == ("Ana Lima", new)
    assert seen["is_email_confirmed"] and seen["has_password"]
    # Another email ends the logins
    assert (await shop.ask("GET", "/user/me", token)).status_code == 401
    assert (await shop.log_in(email)).status_code == 401
    assert (await shop.log_in(new)).status_code == 200

    await shop.register(email)
    for wrong, what, status in (
        ({"email": email}, "email_in_use", 409),
        ({"email": "x"}, "account_email", 422),
        ({"name": " "}, "account_name", 422),
    ):
        refused = await office.ask("PUT", path, json={**body, **wrong})
        assert refused.status_code == status
        assert refused.json()["detail"][0]["type"] == what
    assert (await whole(office, ana))["email"] == new
    # The same id is nobody in another app
    other = f"/projects/{apps[0].slug}/accounts/{ana}"
    assert (await office.ask("GET", other)).status_code == 404
    assert (await office.ask("PUT", other, json=body)).status_code == 404


async def test_who_is_blocked_leaves_at_once(office, shop, ana, ada, email):
    token = await shop.token(email)
    path = f"/projects/shop/accounts/{ana}"
    assert (await whole(office, ana))["is_online"]
    await office.ask("PUT", f"{path}/blocked", json={"is_blocked": True, "by": ada})
    assert (await shop.ask("GET", "/user/me", token)).status_code == 401
    assert (await shop.log_in(email)).status_code == 401
    assert (await whole(office, ana))["is_blocked"]
    await office.ask("PUT", f"{path}/blocked", json={"is_blocked": False, "by": ada})
    # The old login doesn't come back
    assert (await shop.ask("GET", "/user/me", token)).status_code == 401
    token = await shop.token(email)
    await office.ask("POST", f"{path}/end", json={"by": ada})
    assert (await shop.ask("GET", "/user/me", token)).status_code == 401
    assert not (await whole(office, ana))["is_online"]
    changes = (await office.ask("GET", "/projects/shop/changes")).json()
    assert [(one["what"], one["by"]) for one in changes[:3]] == [
        ("account_left", "Ada Admin"),
        ("account_unblocked", "Ada Admin"),
        ("account_blocked", "Ada Admin"),
    ]


async def test_a_link_for_another_password(office, shop, ana, ada, email, outbox):
    outbox.emails.clear()
    path = f"/projects/shop/accounts/{ana}/password-link"
    assert (await office.ask("POST", path, json={"by": ada})).status_code == 204
    page, token = outbox.emails[-1]["link"].split("#token=")
    assert page == "https://shop.test/reset-password"
    new = {"token": token, "password": "another-Pass-77"}
    done = await shop.ask("POST", "/auth/password-reset/confirm", json=new)
    assert done.status_code == 204


async def test_a_visit_from_the_beginning_to_the_end(
    office, shop, ana, ada, email, look
):
    own = await shop.token(email)
    token = await look()
    seen = (await shop.ask("GET", "/user/me", token)).json()
    assert seen["id"] == ana
    assert (seen["visit"]["by"], seen["visit"]["can_change"]) == ("Ada Admin", False)
    ends = datetime.fromisoformat(seen["visit"]["ends_at"])
    left = ends - datetime.now(timezone.utc)
    assert timedelta(minutes=29) < left <= timedelta(minutes=30)
    # The one of the user goes on, without any mark
    mine = await shop.ask("GET", "/user/me", own)
    assert mine.status_code == 200 and mine.json()["visit"] is None
    [visit] = (await whole(office, ana))["visits"]
    assert visit["reason"] == WHY and visit["ended_at"] is None
    assert (await shop.ask("POST", "/auth/logout", token)).status_code == 204
    assert (await shop.ask("GET", "/user/me", token)).status_code == 401
    assert (await shop.ask("GET", "/user/me", own)).status_code == 200
    [visit] = (await whole(office, ana))["visits"]
    assert visit["ended_at"] is not None


async def test_who_visits_can_not_take_the_account(shop, look, ana, email):
    """Also with everything that the user could do, and with the right password."""
    token = await look(can_change=True)
    change = {
        "name": "Eve Souza",
        "email": f"eve{email}",
        "password": "another-Pass-77",
        "current_password": PASSWORD,
    }
    for method, path, body in (
        ("PUT", f"/user/{ana}", change),
        ("DELETE", f"/user/{ana}", {"current_password": PASSWORD}),
        ("GET", f"/user/{ana}", None),
        ("GET", "/user/", None),
        ("GET", "/auth/verify-token?action=can_update_own", None),
        ("POST", "/auth/email-confirmation", None),
        ("POST", "/auth/external/disconnect", {"provider": "arta"}),
        (
            "POST",
            "/auth/external/open",
            {"code": "x" * 43, "code_verifier": "y" * 43, "redirect_uri": "https://a"},
        ),
    ):
        refused = await shop.ask(method, path, token, json=body)
        assert refused.status_code == 403, path
        assert refused.json()["detail"][0]["type"] == "visit"
    assert (await shop.log_in(email)).status_code == 200


async def test_a_code_works_once_and_only_in_its_app(
    office, shop, apps, ada, ana, monkeypatch
):
    one, _ = apps
    await allow(office, ada)
    await allow(office, ada, app=one.slug)

    async def code() -> dict:
        return {"code": (await begin(office, ana, ada)).json()["code"]}

    first = await code()
    assert (await shop.ask("POST", "/auth/visit", json=first)).status_code == 200
    assert (await shop.ask("POST", "/auth/visit", json=first)).status_code == 400
    # Two at the same time
    both = await code()
    answers = await asyncio.gather(
        *[shop.ask("POST", "/auth/visit", json=both) for _ in range(4)]
    )
    assert sorted(a.status_code for a in answers) == [200, 400, 400, 400]
    assert (await one.ask("POST", "/auth/visit", json=await code())).status_code == 400
    late = await code()
    place = visit_service._code_place(late["code"])
    assert 0 < await redis_client.ask(lambda redis: redis.ttl(place)) <= 60
    await redis_client.ask(lambda redis: redis.delete(place))
    assert (await shop.ask("POST", "/auth/visit", json=late)).status_code == 400
    # What wasn't opened isn't in the history of the account
    assert len((await whole(office, ana))["visits"]) == 2


async def test_when_a_visit_is_refused(office, shop, ada, ana, email):
    async def refusal(**more) -> str:
        answer = await begin(office, ana, more.pop("by", ada), **more)
        assert answer.status_code in (409, 422), answer.text
        return answer.json()["detail"][0]["type"]

    # Off until someone turns it on
    assert await refusal() == "visits_off"
    await allow(office, ada)
    assert await refusal(by="arta:nobody") == "visitor"
    async with db():
        user = await User.get_by_id(ana)
        theirs = f"arta:{user.public_id}"
    assert await refusal(by=theirs) == "visitor"
    for reason in ("", "  a ", "x" * 201):
        assert (await begin(office, ana, ada, reason=reason)).status_code == 422
    path = f"/projects/shop/accounts/{ana}/blocked"
    code = (await begin(office, ana, ada)).json()["code"]
    await office.ask("PUT", path, json={"is_blocked": True, "by": ada})
    assert await refusal() == "blocked"
    # Neither with a code from before
    opened = await shop.ask("POST", "/auth/visit", json={"code": code})
    assert opened.status_code == 400
    async with db():
        found = await db.session.execute(select(Visit).where(Visit.user_id == ana))
        assert [visit.opened_at for visit in found.scalars()] == [None]


async def test_a_visit_ends_with_the_switch_and_with_the_logins(
    office, shop, ada, ana, look
):
    path = f"/projects/shop/accounts/{ana}"
    for end in (
        lambda: allow(office, ada, False),
        lambda: office.ask("POST", f"{path}/end", json={"by": ada}),
        lambda: office.ask(
            "PUT", f"{path}/blocked", json={"is_blocked": True, "by": ada}
        ),
    ):
        token = await look()
        assert (await shop.ask("GET", "/user/me", token)).status_code == 200
        await end()
        assert (await shop.ask("GET", "/user/me", token)).status_code == 401
        [newest, *_] = (await whole(office, ana))["visits"]
        assert newest["ended_at"] is not None
        await allow(office, ada)
        # Neither when the app allows visits again
        assert (await shop.ask("GET", "/user/me", token)).status_code == 401


async def test_a_code_that_waits_ends_with_the_switch(office, shop, ada, ana):
    await allow(office, ada)
    code = (await begin(office, ana, ada)).json()["code"]
    await allow(office, ada, False)
    await allow(office, ada)
    late = await shop.ask("POST", "/auth/visit", json={"code": code})
    assert late.status_code == 400


async def test_who_opens_it_has_to_be_able_to_log_in(office, shop, ada, ana, look):
    token = await look()
    code = (await begin(office, ana, ada)).json()["code"]
    async with db(commit_on_exit=True):
        visitor = await who_of(ada)
        await visitor.update(is_blocked=True)
    assert (await shop.ask("GET", "/user/me", token)).status_code == 401
    waited = await shop.ask("POST", "/auth/visit", json={"code": code})
    assert waited.status_code == 400
    refused = await begin(office, ana, ada)
    assert refused.json()["detail"][0]["type"] == "visitor"


async def test_the_mark_can_not_be_taken_away(shop, look, email):
    """The same login without the mark isn't the one of anyone."""
    token = await look()
    said = jwt.decode(token, options={"verify_signature": False})
    assert said["visit"]
    forged = jwt.encode({**said, "visit": None}, "x" * 32, algorithm="HS256")
    assert (await shop.ask("GET", "/user/me", forged)).status_code == 401
    unmarked = {name: value for name, value in said.items() if name != "visit"}
    signed = jwt.encode(
        unmarked, Config.AUTH.SECRET_KEY, algorithm=Config.AUTH.ALGORITHM
    )
    assert (await shop.ask("GET", "/user/me", signed)).status_code == 401
