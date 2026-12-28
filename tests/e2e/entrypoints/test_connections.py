"""Programs that act for a person, such as an assistant, and what they could try."""

import asyncio
import base64
import secrets
from datetime import datetime, timedelta, timezone
from hashlib import sha256

import pytest
from fastapi_async_sqlalchemy import db
from sqlalchemy import update

from src.database.models.connections import Connection, ConnectionClient
from src.database.models.users import User
from src.services import connection_service
from src.utils import redis_client
from tests.e2e.entrypoints.test_apps import (  # noqa: F401
    PASSWORD,
    Caller,
    apps,
    database,
    email,
)
from tests.e2e.entrypoints.test_attacks import change

pytestmark = pytest.mark.anyio

BACK = "https://assistant.example/callback"


class Program:
    """An assistant that connects to an account of an app."""

    def __init__(self, app: Caller, back=BACK):
        self.app, self.back = app, back
        self.verifier = secrets.token_urlsafe(48)
        digest = sha256(self.verifier.encode()).digest()
        self.challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        self.client_id = ""

    async def post(self, path, login=None, **body):
        return await self.app.ask("POST", f"/connections{path}", login, json=body)

    async def register(self, *addresses, name="Claude"):
        response = await self.post(
            "/clients", name=name, redirect_uris=addresses or [self.back]
        )
        if response.status_code == 201:
            self.client_id = response.json()["client_id"]
        return response

    async def ask(self, **more):
        body = {
            "client_id": self.client_id,
            "redirect_uri": self.back,
            "code_challenge": self.challenge,
            "can_change": True,
            "state": "xyz",
        }
        return await self.post("/requests", **{**body, **more})

    async def code(self, token, can_change=True, agrees=True, **more):
        request = (await self.ask(**more)).json()["request"]
        answer = await self.post(
            "/requests/answer",
            token,
            request=request,
            agrees=agrees,
            can_change=can_change,
        )
        assert answer.status_code == 200, answer.text
        return answer.json()

    async def redeem(self, code, **more):
        body = {
            "client_id": self.client_id,
            "code": code,
            "code_verifier": self.verifier,
            "redirect_uri": self.back,
        }
        return await self.post("/tokens", **{**body, **more})

    async def connect(self, token, **more) -> dict:
        if not self.client_id:
            await self.register()
        code = (await self.code(token, **more))["code"]
        response = await self.redeem(code)
        assert response.status_code == 200, response.text
        return response.json()

    async def who(self, access):
        return await self.app.ask("GET", "/connections/who", access)


def why(response) -> str:
    return response.json()["detail"][0]["type"]


@pytest.fixture
async def person(apps, email):  # noqa: F811
    one, _ = apps
    account = (await one.register(email)).json()
    return {**account, "token": await one.token(email)}


@pytest.fixture
def claude(apps):  # noqa: F811
    return Program(apps[0])


async def test_a_program_acts_for_who_agreed(claude, person):
    assert (await claude.register()).status_code == 201
    asked = (await claude.ask()).json()["request"]
    shown = await claude.post("/requests/show", request=asked)
    assert shown.json() == {
        "name": "Claude",
        "goes_to": "assistant.example",
        "can_change": True,
    }
    tokens = await claude.connect(person["token"])
    assert tokens["expires_in"] == 3600 and tokens["can_change"]
    who = (await claude.who(tokens["access_token"])).json()
    assert who["user"]["id"] == person["id"] and who["can_change"]
    # The login of the person goes on, and the program doesn't have one
    app = claude.app
    assert (await app.ask("GET", "/user/me", person["token"])).status_code == 200
    denied = await app.ask("GET", "/user/me", tokens["access_token"])
    assert denied.status_code == 401
    # And a login doesn't work as a program
    assert (await claude.who(person["token"])).status_code == 401


async def test_the_person_can_give_less_and_never_more(claude, person):
    less = await claude.connect(person["token"], can_change=False)
    assert not less["can_change"]
    never = Program(claude.app)
    await never.register()
    code = (
        await never.post(
            "/requests/answer",
            person["token"],
            request=(await never.ask(can_change=False)).json()["request"],
            agrees=True,
            can_change=True,
        )
    ).json()["code"]
    assert not (await never.redeem(code)).json()["can_change"]


async def test_saying_no_gives_nothing(claude, person):
    await claude.register()
    answer = await claude.code(person["token"], agrees=False)
    assert answer == {"redirect_uri": BACK, "code": None, "state": "xyz"}


async def test_a_question_is_answered_once_and_only_with_a_login(claude, person):
    await claude.register()
    request = (await claude.ask()).json()["request"]
    body = {"request": request, "agrees": True}
    assert (await claude.post("/requests/answer", **body)).status_code == 401
    first = await claude.post("/requests/answer", person["token"], **body)
    assert first.status_code == 200
    again = await claude.post("/requests/answer", person["token"], **body)
    assert why(again) == "request_over"
    assert why(await claude.post("/requests/show", request=request)) == "request_over"


async def test_a_code_needs_who_began_and_the_same_place(
    claude, person, apps
):  # noqa: F811
    await claude.register()
    other = Program(claude.app)
    await other.register()
    outside = Program(apps[1])
    await outside.register()
    for wrong in (
        {"code_verifier": secrets.token_urlsafe(48)},
        {"redirect_uri": f"{BACK}/other"},
        {"client_id": other.client_id},
    ):
        code = (await claude.code(person["token"]))["code"]
        assert why(await claude.redeem(code, **wrong)) == "invalid_grant"
        # And a wrong try uses it
        assert why(await claude.redeem(code)) == "invalid_grant"
    code = (await claude.code(person["token"]))["code"]
    outside.verifier = claude.verifier
    assert (await outside.redeem(code)).status_code == 400


async def test_a_code_used_twice_ends_what_it_opened(claude, person):
    await claude.register()
    code = (await claude.code(person["token"]))["code"]
    tokens = (await claude.redeem(code)).json()
    assert why(await claude.redeem(code)) == "invalid_grant"
    assert (await claude.who(tokens["access_token"])).status_code == 401


async def test_renewing_changes_both_tokens(claude, person):
    old = await claude.connect(person["token"])
    body = {"client_id": claude.client_id, "refresh_token": old["refresh_token"]}
    answers = await asyncio.gather(
        *[claude.post("/tokens/refresh", **body) for _ in range(4)]
    )
    assert sorted(a.status_code for a in answers) == [200, 400, 400, 400]
    new = next(a.json() for a in answers if a.status_code == 200)
    assert (await claude.who(old["access_token"])).status_code == 401
    assert (await claude.who(new["access_token"])).status_code == 200
    # Each token only does what it is for, and only for its program
    assert (await claude.who(new["refresh_token"])).status_code == 401
    other = Program(claude.app)
    await other.register()
    taken = await other.post(
        "/tokens/refresh",
        client_id=other.client_id,
        refresh_token=new["refresh_token"],
    )
    assert why(taken) == "invalid_grant"


async def test_a_copied_token_ends_the_connection(claude, person):
    old = await claude.connect(person["token"])
    body = {"client_id": claude.client_id, "refresh_token": old["refresh_token"]}
    new = (await claude.post("/tokens/refresh", **body)).json()
    # The program may have asked twice at the same time
    assert why(await claude.post("/tokens/refresh", **body)) == "invalid_grant"
    assert (await claude.who(new["access_token"])).status_code == 200
    async with db():
        before = datetime.now(timezone.utc) - timedelta(minutes=2)
        await db.session.execute(update(Connection).values(renewed_at=before))
        await db.session.commit()
    # Not with the name of another program
    other = Program(claude.app)
    await other.register()
    await other.post("/tokens/refresh", **{**body, "client_id": other.client_id})
    assert (await claude.who(new["access_token"])).status_code == 200
    assert why(await claude.post("/tokens/refresh", **body)) == "invalid_grant"
    assert (await claude.who(new["access_token"])).status_code == 401


async def test_it_ends_by_itself(claude, person):
    tokens = await claude.connect(person["token"])
    before = datetime.now(timezone.utc) - timedelta(seconds=1)

    async def end(**values):
        async with db():
            await db.session.execute(update(Connection).values(**values))
            await db.session.commit()

    await end(access_ends_at=before)
    assert (await claude.who(tokens["access_token"])).status_code == 401
    await end(refresh_ends_at=before)
    body = {"client_id": claude.client_id, "refresh_token": tokens["refresh_token"]}
    assert why(await claude.post("/tokens/refresh", **body)) == "invalid_grant"
    listed = await claude.app.ask("GET", "/connections", person["token"])
    assert listed.json() == []


async def test_another_password_ends_it(claude, person):
    tokens = await claude.connect(person["token"])
    body = change(person, password="An0ther#one", current_password=PASSWORD)
    changed = await claude.app.ask(
        "PUT", f"/user/{person['id']}", person["token"], json=body
    )
    assert changed.status_code == 200
    assert (await claude.who(tokens["access_token"])).status_code == 401
    renew = {"client_id": claude.client_id, "refresh_token": tokens["refresh_token"]}
    assert why(await claude.post("/tokens/refresh", **renew)) == "invalid_grant"


async def test_logging_out_of_the_app_does_not_end_it(claude, person):
    tokens = await claude.connect(person["token"])
    await claude.app.ask("POST", "/auth/logout", person["token"])
    assert (await claude.who(tokens["access_token"])).status_code == 200


async def test_the_person_sees_and_ends_only_theirs(claude, person):
    app = claude.app
    tokens = await claude.connect(person["token"])
    stranger = f"other-{person['email']}"
    await app.register(stranger)
    other = await app.token(stranger)
    [mine] = (await app.ask("GET", "/connections", person["token"])).json()
    assert (mine["name"], mine["goes_to"]) == ("Claude", "assistant.example")
    assert not any("hash" in field or "token" in field for field in mine)
    assert (await app.ask("GET", "/connections", other)).json() == []
    path = f"/connections/{mine['id']}"
    assert (await app.ask("DELETE", path, other)).status_code == 404
    # A program doesn't manage the connections, not even its own
    denied = await app.ask("GET", "/connections", tokens["access_token"])
    assert denied.status_code == 401
    assert (await app.ask("DELETE", path, person["token"])).status_code == 204
    assert (await claude.who(tokens["access_token"])).status_code == 401


async def test_the_program_can_leave(claude, person):
    for name in ("access_token", "refresh_token"):
        tokens = await claude.connect(person["token"])
        left = await claude.post("/tokens/revoke", token=tokens[name])
        assert left.status_code == 204
        assert (await claude.who(tokens["access_token"])).status_code == 401


async def test_one_app_knows_nothing_of_the_other(claude, person, apps):  # noqa: F811
    one, two = apps
    tokens = await claude.connect(person["token"])
    assert (
        await two.ask("GET", "/connections/who", tokens["access_token"])
    ).status_code == 401
    outside = Program(two)
    outside.client_id = claude.client_id
    assert why(await outside.ask()) == "invalid_client"
    asked = (await claude.ask()).json()["request"]
    assert why(await outside.post("/requests/show", request=asked)) == "request_over"
    await outside.post("/tokens/revoke", token=tokens["access_token"])
    assert (await claude.who(tokens["access_token"])).status_code == 200


@pytest.mark.parametrize(
    "address",
    [
        "javascript:alert(1)",
        "data:text/html,x",
        "http://evil.example/cb",
        "https://user:word@evil.example/cb",
        "https://evil.example/cb#fragment",
        "https://evil.example\\@good.example/",
        "https://evil.example/a b",
        "file:///etc/passwd",
        "intent:x",
        "//evil.example",
        "https://",
    ],
)
async def test_it_does_not_go_back_to_strange_places(claude, address):
    assert (await claude.register(address)).status_code == 422


async def test_it_only_goes_back_to_where_it_said(claude):
    await claude.register()
    for address in (f"{BACK}/", "https://evil.example/callback", f"{BACK}?a=1"):
        assert why(await claude.ask(redirect_uri=address)) == "invalid_redirect_uri"


async def test_a_program_of_the_computer_can_change_its_port(
    apps, person
):  # noqa: F811
    here = Program(apps[0], "http://localhost:51234/callback")
    await here.register("http://localhost:1000/callback", "cursor://anysphere/cb")
    assert (await here.ask()).status_code == 201
    for address in (
        "http://127.0.0.1:51234/callback",
        "http://localhost:51234/other",
        "http://localhost.evil.example/callback",
        "http://localhost:99999/callback",
        "https://localhost:51234/callback",
        "http://me@localhost:51234/callback",
    ):
        assert (await here.ask(redirect_uri=address)).status_code == 400
    assert (await here.connect(person["token"]))["access_token"]


async def test_the_name_cannot_trick_the_page(claude):
    given = await claude.register(name="Claude\u202e\n\n<b>x</b>\0" + "a" * 100)
    name = given.json()["name"]
    assert name.startswith("Claude <b>x</b>") and len(name) == 80
    assert name.isprintable()


async def test_there_is_room_for_the_newest(claude, person, monkeypatch):
    monkeypatch.setattr(connection_service, "MAX_CONNECTIONS", 2)
    tokens = [await claude.connect(person["token"]) for _ in range(3)]
    works = [(await claude.who(t["access_token"])).status_code for t in tokens]
    assert works == [401, 200, 200]


async def test_programs_that_nobody_uses_leave(claude, person):
    used, unused = claude, Program(claude.app)
    await used.connect(person["token"])
    await unused.register()
    async with db():
        old = datetime.now(timezone.utc) - timedelta(days=8)
        await db.session.execute(update(ConnectionClient).values(created_at=old))
        await db.session.commit()
    await Program(claude.app).register()
    assert (await used.ask()).status_code == 201
    assert why(await unused.ask()) == "invalid_client"


async def test_a_blocked_account_is_out(claude, person):
    tokens = await claude.connect(person["token"])
    async with db():
        await db.session.execute(
            update(User).where(User.id == person["id"]).values(is_blocked=True)
        )
        await db.session.commit()
    assert (await claude.who(tokens["access_token"])).status_code == 401


async def test_secrets_are_not_kept_as_they_are(claude, person):
    await claude.register()
    request = (await claude.ask()).json()["request"]
    tokens = await claude.connect(person["token"])
    redis = redis_client.client()
    names = " ".join(redis.keys("login:connection-*"))
    assert request not in names
    async with db():
        rows = await Connection.get_all()
        assert all(tokens["access_token"] not in repr(row) for row in rows)
