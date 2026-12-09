from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.rbac import (
    Permission,
    Role,
    role_permissions,
)

PERMISSIONS = {
    "users:read": "View user accounts.",
    "users:manage": "Create and manage user accounts.",
    "networks:read": "View registered networks.",
    "networks:manage": "Create and manage networks.",
    "assets:read": "View discovered assets.",
    "assets:manage": "Create and update assets.",
    "scans:read": "View scan jobs and results.",
    "scans:create": "Create network scan jobs.",
    "scans:cancel": "Cancel network scan jobs.",
    "events:read": "View security events.",
    "events:acknowledge": "Acknowledge security events.",
    "alerts:read": "View alert rules and alerts.",
    "alerts:manage": "Create alert rules and manage alert lifecycle.",
    "audit:read": "View audit records.",
}


ROLE_PERMISSIONS = {
    "admin": set(PERMISSIONS),
    "operator": {
        "networks:read",
        "assets:read",
        "assets:manage",
        "scans:read",
        "scans:create",
        "scans:cancel",
        "events:read",
        "events:acknowledge",
        "alerts:read",
        "alerts:manage",
    },
    "analyst": {
        "networks:read",
        "assets:read",
        "scans:read",
        "scans:create",
        "events:read",
        "events:acknowledge",
        "alerts:read",
        "alerts:manage",
        "audit:read",
    },
    "viewer": {
        "networks:read",
        "assets:read",
        "scans:read",
        "events:read",
        "alerts:read",
    },
}


ROLE_DESCRIPTIONS = {
    "admin": "Full administrative access.",
    "operator": "Operate scans and manage discovered assets.",
    "analyst": "Analyze scans and security events.",
    "viewer": "Read-only access.",
}


async def seed_default_rbac(session: AsyncSession) -> None:
    """
    Idempotently create default permissions, roles,
    and role-permission associations.
    """

    permission_objects: dict[str, Permission] = {}

    for name, description in PERMISSIONS.items():
        permission = await session.scalar(select(Permission).where(Permission.name == name))

        if permission is None:
            permission = Permission(
                name=name,
                description=description,
            )
            session.add(permission)

        permission_objects[name] = permission

    await session.flush()

    role_objects: dict[str, Role] = {}

    for name, _permissions in ROLE_PERMISSIONS.items():
        role = await session.scalar(select(Role).where(Role.name == name))

        if role is None:
            role = Role(
                name=name,
                description=ROLE_DESCRIPTIONS[name],
            )
            session.add(role)

        role_objects[name] = role

    await session.flush()

    for role_name, permission_names in ROLE_PERMISSIONS.items():
        role = role_objects[role_name]

        values = [
            {
                "role_id": role.id,
                "permission_id": permission_objects[permission_name].id,
            }
            for permission_name in permission_names
        ]

        if values:
            statement = pg_insert(role_permissions).values(values)
            await session.execute(statement.on_conflict_do_nothing())
