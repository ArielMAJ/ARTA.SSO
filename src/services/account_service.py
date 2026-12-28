"""The accounts of the apps, for who takes care of all of them in the backoffice."""

from fastapi_async_sqlalchemy import db
from sqlalchemy import func, or_, select

from src.configs.projects import Project
from src.database.models.apps import App
from src.database.models.users import User
from src.database.models.visits import Visit
from src.schemas.accounts import AccountChange, FoundAccount, SearchIn, WholeAccount
from src.services.access_service import clean_emails
from src.services.app_service import WrongApp
from src.services.email_link_service import EmailLinkService
from src.services.external_service import ExternalService
from src.services.notification_service import NotificationService
from src.services.project_service import remember, who_of
from src.services.session_service import SessionService
from src.services.visit_service import VisitService
from src.utils.rate_limits import RESET, ask_email

PAGE = 50
_WITH, _WITHOUT = "áàâãäéèêëíìîïóòôõöúùûüçñ", "aaaaaeeeeiiiiooooouuuucn"


def _plain(text: str) -> str:
    return text.lower().translate(str.maketrans(_WITH, _WITHOUT))


class AccountService:
    @staticmethod
    async def search(given: SearchIn) -> list[FoundAccount]:
        """The newest first, also without anything to look for."""
        query = (
            select(User, App)
            .join(App, App.id == User.app_id)
            .order_by(User.id.desc())
            .limit(PAGE)
            .offset(given.offset)
        )
        if given.app:
            query = query.where(App.slug == given.app)
        if words := given.search.strip():
            name = func.translate(func.lower(User.name), _WITH, _WITHOUT)
            ways = [
                name.contains(_plain(words), autoescape=True),
                User.email.icontains(words, autoescape=True),
            ]
            if words.isascii() and words.isdecimal() and int(words) < 2**31:
                ways.append(User.id == int(words))
            query = query.where(or_(*ways))
        rows = await db.session.execute(query)
        return [_found(user, app) for user, app in rows.unique()]

    @staticmethod
    async def whole(app: App, user: User) -> WholeAccount:
        project = app.as_project()
        return WholeAccount(
            **_found(user, app).model_dump(),
            is_email_confirmed=user.is_email_confirmed,
            language=user.language,
            created_at=user.created_at,
            has_password=user.has_password,
            providers=await ExternalService.providers_of(user),
            is_online=await SessionService.is_online(project, user.id),
            allows_visits=app.allows_visits,
            visits=await VisitService.of(user),
        )

    @staticmethod
    async def change(app: App, user: User, new: AccountChange) -> None:
        """All of it is right, or nothing changes."""
        name = new.name.strip()
        if not 1 <= len(name) <= 255 or not name.isprintable():
            raise WrongApp("account_name", "Write the name")
        try:
            [email] = clean_emails([new.email])
        except ValueError:
            raise WrongApp("account_email", "This isn't an email") from None
        if email != user.email:
            if await User.get_by_email(email, app.id):
                raise WrongApp("email_in_use", "Another account has this email")
            # The ones that were sent to the old address
            await EmailLinkService.forget_links(user.id)
            await _end(user)
        what = [name, email, new.is_email_confirmed]
        if what == [user.name, user.email, user.is_email_confirmed]:
            return
        await user.update(
            name=name, email=email, is_email_confirmed=new.is_email_confirmed
        )
        await remember(app, new.by, "account_changed", email)

    @staticmethod
    async def block(app: App, user: User, is_blocked: bool, by: str) -> None:
        if user.is_blocked == is_blocked:
            return
        await _end(user)
        await user.update(is_blocked=is_blocked)
        what = "account_blocked" if is_blocked else "account_unblocked"
        await remember(app, by, what, user.email)

    @staticmethod
    async def end_logins(app: App, user: User, by: str) -> None:
        await _end(user)
        await SessionService.give_places_back(app.as_project(), [user.id])
        await remember(app, by, "account_left", user.email)

    @staticmethod
    async def send_password_link(app: App, user: User, by: str) -> None:
        project: Project = app.as_project()
        if not NotificationService.settings_of(project) or not user.can_enter:
            raise WrongApp("no_link", "There is nowhere to send it")
        email = user.email
        await ask_email(RESET, f"{project.id} {email}")
        await remember(app, by, "password_sent", email)
        await EmailLinkService.send_reset(project, user)

    @staticmethod
    async def visit(
        app: App, user: User, by: str, reason: str, can_change: bool
    ) -> str:
        visitor = await who_of(by)
        if not visitor or not visitor.can_enter:
            raise WrongApp("visitor", "Only an ARTA account opens it")
        if not app.allows_visits or not app.is_active:
            raise WrongApp("visits_off", "It is off in this app")
        if not user.can_enter:
            raise WrongApp("blocked", "This account doesn't get in")
        return await VisitService.begin(
            app.as_project(), user, visitor, reason, can_change
        )


async def _end(user: User) -> None:
    """Every login, and the visits too."""
    await user.update(session_version=user.session_version + 1)
    await VisitService.end_all(Visit.user_id == user.id)


def _found(user: User, app: App) -> FoundAccount:
    return FoundAccount(
        id=user.id,
        name=user.name,
        email=user.email,
        app=app.slug,
        app_name=app.name,
        is_blocked=not user.can_enter,
    )
