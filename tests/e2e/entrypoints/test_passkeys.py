"""Logging in with a face or a finger, confirming who is there, and trying to get around it."""

import asyncio
import re
from copy import deepcopy

import pytest
from fastapi_async_sqlalchemy import db
from sqlalchemy import select, update

from src.database.models.apps import App
from src.database.models.passkeys import Passkey
from src.database.models.users import User
from src.services import confirmation_service, passkey_service
from src.utils import rate_limits, redis_client
from tests.e2e.entrypoints.a_device import Device, spoil
from tests.e2e.entrypoints.test_apps import (
    NEW_PASSWORD,
    PASSWORD,
    Caller,
    apps,
    database,
    email,
    outbox,
)
from tests.e2e.entrypoints.test_email_links import run_sql

__all__ = ["apps", "database", "email", "outbox", "pytestmark"]
pytestmark = pytest.mark.anyio

IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_2) Version/26.2 Mobile Safari/604.1"


@pytest.fixture(autouse=True)
def fresh_limits(monkeypatch, email):
    monkeypatch.setattr(rate_limits.LINK_CODE, "name", f"link-{email}")


@pytest.fixture
async def shop(apps, email) -> Caller:
    one, _ = apps
    one.key["X-Person-Device"] = IPHONE
    async with db(commit_on_exit=True):
        # Open in many places at once
        await db.session.execute(update(App).values(one_login=False))
    assert (await one.register(email)).status_code == 200
    return one


@pytest.fixture
def later(monkeypatch):
    """Time goes by, and the login isn't recent anymore."""

    def pass_time():
        monkeypatch.setattr(confirmation_service, "RECENT_SECONDS", 0)

    return pass_time


def why(answer) -> str:
    return answer.json()["detail"][0].get("type")


async def options(shop, token, what="passkeys") -> dict:
    answer = await shop.ask("POST", f"/auth/{what}/options", token)
    assert answer.status_code == 200, answer.text
    return answer.json()


async def add(shop, token, device=None) -> Device:
    device = device or Device()
    made = device.create(await options(shop, token))
    answer = await shop.ask("POST", "/auth/passkeys", token, json=made)
    assert answer.status_code == 201, answer.text
    return device


async def log_in(shop, device, **how):
    asked = await options(shop, None, "passkeys/login")
    given = device.get(asked, **how)
    return await shop.ask("POST", "/auth/passkeys/login", json=given)


async def listed(shop, token) -> list[dict]:
    return (await shop.ask("GET", "/auth/passkeys", token)).json()


async def test_from_the_password_to_the_face(shop, email, outbox):
    token = await shop.token(email)
    assert await listed(shop, token) == []
    asked = await options(shop, token)
    assert asked["rp"]["id"] == "a.test" and asked["user"]["name"] == email
    # The device looks at the face, and knows the account without an email
    assert asked["authenticatorSelection"]["userVerification"] == "required"
    assert asked["authenticatorSelection"]["residentKey"] == "required"
    device = await add(shop, token)
    [one] = await listed(shop, token)
    assert (one["device"], one["is_synced"]) == ("Safari, iPhone", True)
    assert one["used_at"] is None
    told = outbox.emails[-1]
    assert (told["template"], told["to"]) == ("login-connected", email)
    assert told["item"]["name"] == "Passkey (Safari, iPhone)"

    answer = await log_in(shop, device)
    assert answer.status_code == 200, answer.text
    inside = answer.json()["access_token"]
    assert (await shop.ask("GET", "/user/me", inside)).json()["email"] == email
    assert (await listed(shop, inside))[0]["used_at"]
    # The password goes on working
    assert (await shop.log_in(email)).status_code == 200


async def test_the_options_say_nothing_about_who_has_an_account(shop, email):
    await add(shop, await shop.token(email))
    asked = await options(shop, None, "passkeys/login")
    assert set(asked) == {
        "challenge",
        "timeout",
        "rpId",
        "allowCredentials",
        "userVerification",
    }
    assert asked["allowCredentials"] == []


async def test_removing_one(shop, email):
    token = await shop.token(email)
    phone, computer = await add(shop, token), await add(shop, token)
    newest, oldest = await listed(shop, token)
    path = f"/auth/passkeys/{oldest['id']}"
    assert (await shop.ask("DELETE", path, token)).status_code == 204
    assert [one["id"] for one in await listed(shop, token)] == [newest["id"]]
    refused = await log_in(shop, phone)
    assert (refused.status_code, why(refused)) == (400, "passkey")
    assert (await log_in(shop, computer)).status_code == 200
    # Again, or a number that can't exist, does nothing
    assert (await shop.ask("DELETE", path, token)).status_code == 204
    big = await shop.ask("DELETE", f"/auth/passkeys/{10**12}", token)
    assert big.status_code == 204


async def test_one_that_is_in_another_device_has_no_name(shop, email):
    """With the computer reading a code with the phone, the key stays in the phone."""
    token = await shop.token(email)
    await add(shop, token, Device(attachment="cross-platform", is_synced=False))
    [one] = await listed(shop, token)
    assert (one["device"], one["is_synced"]) == (None, False)


async def test_the_same_device_twice_and_too_many(shop, email, monkeypatch):
    token = await shop.token(email)
    device = await add(shop, token)
    asked = await options(shop, token)
    assert len(asked["excludeCredentials"]) == 1
    # What isn't known of how to reach it isn't kept
    assert asked["excludeCredentials"][0]["transports"] == ["hybrid", "internal"]
    again = await shop.ask("POST", "/auth/passkeys", token, json=device.create(asked))
    assert (again.status_code, why(again)) == (409, "connected")
    waiting = [await options(shop, token) for _ in range(3)]
    monkeypatch.setattr(passkey_service, "MOST", 2)
    save = Passkey.new

    async def slowly(**values):
        await asyncio.sleep(0.1)
        return await save(**values)

    monkeypatch.setattr(Passkey, "new", slowly)
    answers = await asyncio.gather(
        *(
            shop.ask("POST", "/auth/passkeys", token, json=Device().create(one))
            for one in waiting
        )
    )
    assert sorted(one.status_code for one in answers) == [201, 409, 409]
    full = await shop.ask("POST", "/auth/passkeys/options", token)
    assert (full.status_code, why(full)) == (409, "too_many")


# Getting around it


async def test_what_was_signed_works_once(shop, email):
    token = await shop.token(email)
    asked = await options(shop, token)
    device = Device()
    made = device.create(asked)
    assert (
        await shop.ask("POST", "/auth/passkeys", token, json=made)
    ).status_code == 201
    again = await shop.ask("POST", "/auth/passkeys", token, json=made)
    assert (again.status_code, why(again)) == (400, "passkey")

    given = device.get(await options(shop, None, "passkeys/login"))
    answers = await asyncio.gather(
        *(shop.ask("POST", "/auth/passkeys/login", json=given) for _ in range(5))
    )
    assert sorted(one.status_code for one in answers) == [200, 400, 400, 400, 400]


@pytest.mark.parametrize(
    "how",
    [
        {"origin": "https://a.test.evil.com"},
        {"origin": "http://a.test"},
        {"origin": "https://b.a.test"},
        {"site": "evil.com"},
        {"crossOrigin": True},
        {"type": "webauthn.create"},
        {"challenge": "bm90IGFza2VkIGhlcmU"},
    ],
)
async def test_a_false_page(shop, email, how):
    token = await shop.token(email)
    device = await add(shop, token)
    refused = await log_in(shop, device, **how)
    assert (refused.status_code, why(refused)) == (400, "passkey")
    how = {**how, "type": "webauthn.get"} if "type" in how else how
    made = Device().create(await options(shop, token), **how)
    refused = await shop.ask("POST", "/auth/passkeys", token, json=made)
    assert (refused.status_code, why(refused)) == (400, "passkey")
    assert len(await listed(shop, token)) == 1


async def test_what_was_changed_on_the_way(shop, email):
    token = await shop.token(email)
    device = await add(shop, token)
    for part in ("signature", "authenticatorData", "clientDataJSON"):
        given = device.get(await options(shop, None, "passkeys/login"))
        given["response"][part] = spoil(given["response"][part])
        refused = await shop.ask("POST", "/auth/passkeys/login", json=given)
        assert refused.status_code == 400, part
    # The key of someone else, with the name of this one
    thief = Device(id=device.id, handle=device.handle)
    assert (await log_in(shop, thief)).status_code == 400
    assert (await log_in(shop, device)).status_code == 200


async def test_without_looking_at_the_face(shop, email):
    token = await shop.token(email)
    device = await add(shop, token)
    device.is_verified = False
    assert (await log_in(shop, device)).status_code == 400
    made = Device(is_verified=False).create(await options(shop, token))
    refused = await shop.ask("POST", "/auth/passkeys", token, json=made)
    assert refused.status_code == 400


async def test_a_copy_of_the_device(shop, email):
    token = await shop.token(email)
    device = await add(shop, token, Device(uses=5, is_synced=False))
    device.uses = 9
    assert (await log_in(shop, device)).status_code == 200
    device.uses = 7
    assert (await log_in(shop, device)).status_code == 400


async def test_each_thing_that_was_asked_is_for_one_thing(shop, email):
    token = await shop.token(email)
    device = await add(shop, token)
    for_login = device.get(await options(shop, None, "passkeys/login"))
    refused = await shop.ask(
        "POST", "/auth/confirmation", token, json={"passkey": for_login}
    )
    assert (refused.status_code, why(refused)) == (400, "passkey")
    for_confirming = device.get(await options(shop, token, "confirmation"))
    refused = await shop.ask("POST", "/auth/passkeys/login", json=for_confirming)
    assert (refused.status_code, why(refused)) == (400, "passkey")
    # Asked in one login and used in another, of the same person
    made = Device().create(await options(shop, token))
    other = await shop.token(email)
    refused = await shop.ask("POST", "/auth/passkeys", other, json=made)
    assert (refused.status_code, why(refused)) == (400, "passkey")


async def test_it_takes_too_long(shop, email, monkeypatch):
    device = await add(shop, await shop.token(email))
    monkeypatch.setattr(passkey_service, "SECONDS", 1)
    given = device.get(await options(shop, None, "passkeys/login"))
    await asyncio.sleep(1.2)
    refused = await shop.ask("POST", "/auth/passkeys/login", json=given)
    assert (refused.status_code, why(refused)) == (400, "passkey")


async def test_only_in_its_app_and_its_account(apps, shop, email):
    _, two = apps
    assert (await two.register(email)).status_code == 200
    token = await shop.token(email)
    device = await add(shop, token)
    assert (await log_in(two, device)).status_code == 400
    # And what another app asked doesn't work here
    given = device.get(await options(two, None, "passkeys/login"))
    assert (
        await shop.ask("POST", "/auth/passkeys/login", json=given)
    ).status_code == 400

    other = f"other-{email}"
    await shop.register(other)
    theirs = await shop.token(other)
    [mine] = await listed(shop, token)
    await shop.ask("DELETE", f"/auth/passkeys/{mine['id']}", theirs)
    assert len(await listed(shop, token)) == 1 and await listed(shop, theirs) == []
    # Mine doesn't confirm that it is them, nor opens their account
    await add(shop, theirs)
    given = device.get(await options(shop, theirs, "confirmation"))
    refused = await shop.ask(
        "POST", "/auth/confirmation", theirs, json={"passkey": given}
    )
    assert (refused.status_code, why(refused)) == (400, "passkey")
    device.handle = spoil(device.handle)
    assert (await log_in(shop, device)).status_code == 400


async def test_who_cannot_get_in_does_not_with_a_face(shop, email):
    device = await add(shop, await shop.token(email))
    sql = "UPDATE users SET is_blocked = :blocked WHERE email = :email"
    await run_sql(sql, blocked=True, email=email)
    assert (await log_in(shop, device)).status_code == 400
    await run_sql(sql, blocked=False, email=email)
    assert (await log_in(shop, device)).status_code == 200


async def test_deleting_the_account_deletes_them(shop, email):
    token = await shop.token(email)
    device = await add(shop, token)
    me = (await shop.ask("GET", "/user/me", token)).json()["id"]
    body = {"current_password": PASSWORD}
    gone = await shop.ask("DELETE", f"/user/{me}", token, json=body)
    assert gone.status_code == 200
    assert (await log_in(shop, device)).status_code == 400
    async with db():
        found = await db.session.execute(select(Passkey).where(Passkey.user_id == me))
        assert not found.all()


async def test_who_made_the_account_before_its_owner(shop, email, outbox):
    """Someone writes the email of another person, and leaves a face to come back."""
    token = await shop.token(email)
    thief = await add(shop, token)
    await run_sql(
        "UPDATE users SET is_email_confirmed = false WHERE email = :email", email=email
    )
    outbox.emails.clear()
    await shop.ask("POST", "/auth/password-reset", json={"email": email})
    link = outbox.emails[-1]["link"].split("#token=")[1]
    new = {"token": link, "password": NEW_PASSWORD}
    done = await shop.ask("POST", "/auth/password-reset/confirm", json=new)
    assert done.status_code == 204
    assert (await log_in(shop, thief)).status_code == 400


@pytest.mark.parametrize("wrong", ["x" * 3_000, "a b", "não"])
async def test_what_no_browser_sends(shop, email, wrong):
    device = await add(shop, await shop.token(email))
    good = device.get(await options(shop, None, "passkeys/login"))
    for part in ("id", "rawId"):
        answer = await shop.ask(
            "POST", "/auth/passkeys/login", json={**good, part: wrong}
        )
        assert answer.status_code == 422
    for part in good["response"]:
        bad = deepcopy(good)
        bad["response"][part] = wrong
        answer = await shop.ask("POST", "/auth/passkeys/login", json=bad)
        assert answer.status_code == 422
    empty = deepcopy(good)
    empty["response"] = dict.fromkeys(good["response"], "")
    answer = await shop.ask("POST", "/auth/passkeys/login", json=empty)
    assert answer.status_code == 400


async def test_guessing_ends(shop, email, monkeypatch):
    device = await add(shop, await shop.token(email))
    monkeypatch.setattr(rate_limits.LOGIN, "times", 3)
    thief = Device(id=device.id, handle=device.handle)
    codes = [(await log_in(shop, thief)).status_code for _ in range(4)]
    assert codes == [400, 400, 400, 429]


# Confirming who is there


async def confirmation(shop, token) -> dict:
    return (await shop.ask("GET", "/auth/confirmation", token)).json()


async def test_a_recent_login_is_enough_and_an_old_one_is_not(
    shop, email, later, outbox
):
    token = await shop.token(email)
    assert (await confirmation(shop, token))["is_confirmed"] is True
    later()
    said = await confirmation(shop, token)
    assert said == {"is_confirmed": False, "ways": ["password", "email"]}
    for path, body in (
        ("passkeys/options", {}),
        ("password", {"password": "x-1aaaaa"}),
    ):
        refused = await shop.ask("POST", f"/auth/{path}", token, json=body)
        assert (refused.status_code, why(refused)) == (403, "confirm")
    assert (await shop.log_in(email)).status_code == 200


@pytest.fixture
def old_logins(monkeypatch):
    """Every login is from long ago, and only a confirmation counts."""
    real = confirmation_service.time
    monkeypatch.setattr(confirmation_service, "time", lambda: real() + 3600)


async def test_each_way_to_confirm(shop, email, outbox, old_logins, monkeypatch):
    async def confirm(token, **given):
        return await shop.ask("POST", "/auth/confirmation", token, json=given)

    async def is_confirmed(token) -> bool:
        return (await confirmation(shop, token))["is_confirmed"]

    first = await shop.token(email)
    refused = await confirm(first, password="wrong-Pass-1")
    assert refused.status_code == 403 and not await is_confirmed(first)
    assert (await confirm(first, password=PASSWORD)).status_code == 204
    assert await is_confirmed(first)
    device = await add(shop, first)

    # It is only of the login that confirmed it
    second = await shop.token(email)
    assert not await is_confirmed(second)
    assert (await confirmation(shop, second))["ways"] == [
        "passkey",
        "password",
        "email",
    ]
    given = device.get(await options(shop, second, "confirmation"))
    assert (await confirm(second, passkey=given)).status_code == 204
    assert await is_confirmed(second)

    third = await shop.token(email)
    sent = await shop.ask("POST", "/auth/confirmation/code", third)
    assert sent.status_code == 204
    code = outbox.emails[-1]["code"]
    assert re.fullmatch(r"\d{6}", code)
    # The code of one login doesn't confirm another
    fourth = await shop.token(email)
    assert why(await confirm(fourth, email_code=code)) == "code_over"
    wrong = f"{(int(code) + 1) % 10**6:06}"
    assert why(await confirm(third, email_code=wrong)) == "wrong_code"
    assert (
        await confirm(third, email_code=f"{code[:3]} {code[3:]}")
    ).status_code == 204
    assert await is_confirmed(third)
    assert why(await confirm(third, email_code=code)) == "code_over"

    # Trying every code ends it
    await shop.ask("POST", "/auth/confirmation/code", fourth)
    code = outbox.emails[-1]["code"]
    wrong = f"{(int(code) + 1) % 10**6:06}"
    codes = [(await confirm(fourth, email_code=wrong)).status_code for _ in range(5)]
    assert codes == [403] * 5
    assert why(await confirm(fourth, email_code=code)) == "code_over"
    assert not await is_confirmed(fourth)

    for nothing in ({}, {"password": PASSWORD, "email_code": "1"}):
        assert (await confirm(fourth, **nothing)).status_code == 422
    # And it ends by itself
    left = await redis_client.ask(
        lambda redis: [redis.ttl(k) for k in redis.keys("login:confirmed:*")]
    )
    assert left and all(0 < one <= 600 for one in left)


async def test_who_has_no_password(shop, email, old_logins, outbox):
    token = await shop.token(email)
    async with db(commit_on_exit=True):
        await db.session.execute(
            update(User).where(User.email == email).values(password="none")
        )
    assert (await confirmation(shop, token))["ways"] == ["email"]
    for word in ("none", ""):
        body = {"password": word}
        refused = await shop.ask("POST", "/auth/confirmation", token, json=body)
        assert refused.status_code == 403


async def test_changing_the_password_inside(shop, email, outbox):
    old, other = await shop.token(email), await shop.token(email)
    device = await add(shop, other)
    weak = await shop.ask("POST", "/auth/password", other, json={"password": "short"})
    assert weak.status_code == 422
    body = {"password": NEW_PASSWORD}
    done = await shop.ask("POST", "/auth/password", other, json=body)
    assert done.status_code == 200, done.text
    new = done.json()["access_token"]
    # Whoever was in with the old one is out, and who changed it stays
    for token, status in ((old, 401), (other, 401), (new, 200)):
        assert (await shop.ask("GET", "/user/me", token)).status_code == status
    assert outbox.emails[-1]["template"] == "password-changed"
    assert (await shop.log_in(email)).status_code == 401
    assert (await shop.log_in(email, NEW_PASSWORD)).status_code == 200
    assert (await log_in(shop, device)).status_code == 200


async def test_nothing_without_a_login(shop, email):
    token = await shop.token(email)
    await shop.ask("POST", "/auth/logout", token)
    for used in (None, token):
        for method, path in (
            ("GET", "/auth/passkeys"),
            ("POST", "/auth/passkeys/options"),
            ("DELETE", "/auth/passkeys/1"),
            ("GET", "/auth/confirmation"),
            ("POST", "/auth/confirmation/options"),
            ("POST", "/auth/confirmation/code"),
        ):
            answer = await shop.ask(method, path, used)
            assert answer.status_code == 401, path
