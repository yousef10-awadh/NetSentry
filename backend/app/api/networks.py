from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthPrincipal, require_permissions
from app.core.audit import add_audit_entry
from app.infrastructure.database import get_db
from app.models.network import Network
from app.schemas.network import NetworkCreate, NetworkRead

router = APIRouter(prefix="/networks", tags=["Networks"])


@router.post(
    "",
    response_model=NetworkRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_network(
    payload: NetworkCreate,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("networks:manage"))],
):
    network = Network(
        name=payload.name,
        cidr=payload.cidr,
        description=payload.description,
    )

    session.add(network)

    try:
        await session.flush()
        add_audit_entry(
            session,
            actor_user_id=principal.user.id,
            action="network.created",
            outcome="success",
            request=request,
            resource_type="network",
            resource_id=str(network.id),
            details={"name": network.name, "cidr": network.cidr},
        )
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A network with this CIDR already exists.",
        ) from exc

    await session.refresh(network)
    return network


@router.get(
    "",
    response_model=list[NetworkRead],
    dependencies=[Depends(require_permissions("networks:read"))],
)
async def list_networks(
    session: Annotated[AsyncSession, Depends(get_db)],
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    statement = select(Network).order_by(Network.created_at.desc()).offset(offset).limit(limit)

    result = await session.scalars(statement)
    return list(result.all())


@router.get(
    "/{network_id}",
    response_model=NetworkRead,
    dependencies=[Depends(require_permissions("networks:read"))],
)
async def get_network(
    network_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
):
    network = await session.get(Network, network_id)

    if network is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Network not found.",
        )

    return network
