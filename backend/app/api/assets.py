import ipaddress
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import AuthPrincipal, require_permissions
from app.core.audit import add_audit_entry
from app.infrastructure.database import get_db
from app.models.asset import Asset
from app.models.network import Network
from app.schemas.asset import AssetCreate, AssetRead, AssetUpdate

router = APIRouter(tags=["Assets"])


async def _load_asset_with_ports(session: AsyncSession, asset_id: UUID) -> Asset | None:
    return await session.scalar(
        select(Asset).options(selectinload(Asset.ports)).where(Asset.id == asset_id)
    )


@router.post(
    "/networks/{network_id}/assets",
    response_model=AssetRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_network_asset(
    network_id: UUID,
    payload: AssetCreate,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("assets:manage"))],
):
    network = await session.get(Network, network_id)

    if network is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Network not found.",
        )

    network_range = ipaddress.ip_network(network.cidr, strict=True)
    asset_ip = ipaddress.ip_address(str(payload.ip_address))

    if asset_ip.version != network_range.version or asset_ip not in network_range:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Asset IP address is outside the registered network.",
        )

    asset_data = payload.model_dump()
    asset_data["ip_address"] = str(asset_ip)

    asset = Asset(
        network_id=network_id,
        **asset_data,
    )

    session.add(asset)

    try:
        await session.flush()
        add_audit_entry(
            session,
            actor_user_id=principal.user.id,
            action="asset.created",
            outcome="success",
            request=request,
            resource_type="asset",
            resource_id=str(asset.id),
            details={"network_id": str(network_id), "ip_address": asset.ip_address},
        )
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An asset with this IP already exists in the network.",
        ) from exc

    loaded = await _load_asset_with_ports(session, asset.id)
    assert loaded is not None
    return loaded


@router.get(
    "/networks/{network_id}/assets",
    response_model=list[AssetRead],
    dependencies=[Depends(require_permissions("assets:read"))],
)
async def list_network_assets(
    network_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
    q: Annotated[str | None, Query(max_length=253)] = None,
    status_filter: Annotated[
        str | None,
        Query(alias="status", pattern="^(active|inactive|unknown)$"),
    ] = None,
    ip_address: Annotated[str | None, Query(max_length=45)] = None,
    hostname: Annotated[str | None, Query(max_length=253)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    network = await session.get(Network, network_id)

    if network is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Network not found.",
        )

    statement = (
        select(Asset).options(selectinload(Asset.ports)).where(Asset.network_id == network_id)
    )

    if q and q.strip():
        search_term = f"%{q.strip()}%"
        statement = statement.where(
            or_(
                Asset.ip_address.ilike(search_term),
                Asset.hostname.ilike(search_term),
            )
        )

    if status_filter:
        statement = statement.where(Asset.status == status_filter)

    if ip_address:
        try:
            normalized_ip = str(ipaddress.ip_address(ip_address.strip()))
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid IP address filter.",
            ) from exc

        statement = statement.where(Asset.ip_address == normalized_ip)

    if hostname and hostname.strip():
        statement = statement.where(Asset.hostname.ilike(f"%{hostname.strip()}%"))

    statement = statement.order_by(Asset.created_at.desc()).offset(offset).limit(limit)

    result = await session.scalars(statement)
    return list(result.all())


@router.patch(
    "/assets/{asset_id}",
    response_model=AssetRead,
)
async def update_asset(
    asset_id: UUID,
    payload: AssetUpdate,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("assets:manage"))],
):
    asset = await _load_asset_with_ports(session, asset_id)

    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Asset not found.",
        )

    changes = payload.model_dump(exclude_unset=True)

    if "ip_address" in changes:
        network = await session.get(Network, asset.network_id)

        if network is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="The asset's network no longer exists.",
            )

        network_range = ipaddress.ip_network(network.cidr, strict=True)
        new_ip = ipaddress.ip_address(changes["ip_address"])

        if new_ip not in network_range:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"IP address {new_ip} is outside network {network.cidr}.",
            )

    for field, value in changes.items():
        setattr(asset, field, value)

    try:
        add_audit_entry(
            session,
            actor_user_id=principal.user.id,
            action="asset.updated",
            outcome="success",
            request=request,
            resource_type="asset",
            resource_id=str(asset.id),
            details={"fields": sorted(changes.keys())},
        )
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An asset with this IP already exists in the network.",
        ) from exc

    loaded = await _load_asset_with_ports(session, asset.id)
    assert loaded is not None
    return loaded


@router.get(
    "/assets/{asset_id}",
    response_model=AssetRead,
    dependencies=[Depends(require_permissions("assets:read"))],
)
async def get_asset(
    asset_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
):
    asset = await _load_asset_with_ports(session, asset_id)

    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Asset not found.",
        )

    return asset


@router.delete(
    "/assets/{asset_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_asset(
    asset_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("assets:manage"))],
):
    asset = await session.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Asset not found.",
        )
    ip_addr = asset.ip_address
    await session.delete(asset)
    add_audit_entry(
        session,
        actor_user_id=principal.user.id,
        action="asset.deleted",
        outcome="success",
        request=request,
        resource_type="asset",
        resource_id=str(asset_id),
        details={"ip_address": ip_addr},
    )
    await session.commit()
    return None
