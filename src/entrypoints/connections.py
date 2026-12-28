"""Programs that act for the people of an app. Only the server of the app calls this."""

from typing import Annotated

from fastapi import APIRouter, Depends, Path

from src.database.models.connections import ConnectionClient
from src.exceptions.http_exceptions import ConnectionRefusedException
from src.schemas.connections import (
    ActingFor,
    AnswerIn,
    AnswerOut,
    AskIn,
    AskOut,
    ClientIn,
    ClientOut,
    CodeIn,
    ConnectionOut,
    RefreshIn,
    RequestIn,
    RequestOut,
    TokenIn,
    TokensOut,
)
from src.schemas.user import UserOut
from src.services.auth import AuthService, Login, oauth2_scheme
from src.services.connection_service import ConnectionService
from src.utils.projects import CurrentProject
from src.utils.rate_limits import CLIENTS

router = APIRouter()


async def service_dependency(project: CurrentProject) -> ConnectionService:
    return ConnectionService(project)


Service = Annotated[ConnectionService, Depends(service_dependency)]
CurrentLogin = Annotated[Login, Depends(AuthService.get_current_login)]
"""Of the person. A visit of who takes care of the platform connects nothing"""


def _client_out(client: ConnectionClient) -> ClientOut:
    return ClientOut(
        client_id=client.public_id,
        name=client.name,
        redirect_uris=client.redirect_uris,
    )


@router.post("/clients", status_code=201)
async def register(service: Service, given: ClientIn) -> ClientOut:
    """The program says who it is. It gets nothing with this but a name."""
    await CLIENTS.consume(service.project.id)
    return _client_out(await service.register(given))


@router.post("/requests", status_code=201)
async def ask(service: Service, given: AskIn) -> AskOut:
    """It wants to act for someone, who decides in a page of the app."""
    return AskOut(request=await service.ask(given))


@router.post("/requests/show")
async def show(service: Service, given: RequestIn) -> RequestOut:
    """What the page shows. It is a POST so that the secret isn't in an address."""
    return await service.waiting(given.request)


@router.post("/requests/answer")
async def answer(service: Service, login: CurrentLogin, given: AnswerIn) -> AnswerOut:
    return await service.answer(login.user, given)


@router.post("/tokens")
async def redeem(service: Service, given: CodeIn) -> TokensOut:
    return await service.redeem(given)


@router.post("/tokens/refresh")
async def refresh(service: Service, given: RefreshIn) -> TokensOut:
    return await service.refresh(given)


@router.post("/tokens/revoke", status_code=204)
async def revoke(service: Service, given: TokenIn) -> None:
    await service.revoke(given.token)


@router.get("/who")
async def who(
    service: Service, token: Annotated[str, Depends(oauth2_scheme)]
) -> ActingFor:
    """Who the program acts for. A 401 when it doesn't work anymore."""
    user, connection = await service.acting_for(token)
    return ActingFor(
        user=UserOut.model_validate(user, from_attributes=True),
        connection_id=connection.id,
        name=connection.name,
        can_change=connection.can_change,
    )


@router.get("")
async def list_connections(
    service: Service, login: CurrentLogin
) -> list[ConnectionOut]:
    return [ConnectionOut.model_validate(one) for one in await service.of(login.user)]


@router.delete("/{connection_id}", status_code=204)
async def end(
    service: Service,
    login: CurrentLogin,
    connection_id: Annotated[int, Path(ge=1, le=2**31 - 1)],
) -> None:
    if not await service.end(login.user, connection_id):
        raise ConnectionRefusedException("not_found", 404)
