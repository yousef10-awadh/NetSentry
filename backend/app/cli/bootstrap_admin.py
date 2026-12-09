import asyncio
from getpass import getpass

from pydantic import EmailStr, TypeAdapter
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.core.rbac_seed import seed_default_rbac
from app.core.security import hash_password
from app.infrastructure.database import AsyncSessionFactory, engine
from app.models.audit_log import AuditLog
from app.models.rbac import Role, user_roles
from app.models.user import User


async def bootstrap_admin(
    email: str,
    display_name: str,
    password: str,
) -> None:
    async with AsyncSessionFactory() as session:
        async with session.begin():
            # Seed roles and permissions.
            await seed_default_rbac(session)

            existing_user = await session.scalar(select(User).where(User.email == email))

            if existing_user is not None:
                raise ValueError("A user with this email already exists.")

            # Only allow this initial bootstrap if no admin exists.
            admin_exists = await session.scalar(
                select(User.id)
                .join(user_roles, user_roles.c.user_id == User.id)
                .join(Role, Role.id == user_roles.c.role_id)
                .where(Role.name == "admin")
                .limit(1)
            )

            if admin_exists is not None:
                raise ValueError(
                    "An administrator already exists. Use the admin user-management API instead."
                )

            admin_role = await session.scalar(select(Role).where(Role.name == "admin"))

            if admin_role is None:
                raise RuntimeError("Admin role was not seeded.")

            user = User(
                email=email,
                display_name=display_name,
                password_hash=hash_password(password),
                is_active=True,
            )

            session.add(user)
            await session.flush()

            await session.execute(
                pg_insert(user_roles)
                .values(
                    user_id=user.id,
                    role_id=admin_role.id,
                )
                .on_conflict_do_nothing()
            )

            session.add(
                AuditLog(
                    actor_user_id=user.id,
                    action="bootstrap.admin_created",
                    resource_type="user",
                    resource_id=str(user.id),
                    outcome="success",
                    details={
                        "email": email,
                        "role": "admin",
                    },
                )
            )

            print(f"Administrator created: {email}")


async def main() -> None:
    try:
        adapter = TypeAdapter(EmailStr)

        email = adapter.validate_python(input("Administrator email: ").strip().lower())

        display_name = input("Administrator display name: ").strip()

        if not display_name or len(display_name) > 120:
            raise ValueError("Display name must contain 1 to 120 characters.")

        password = getpass("Administrator password: ")
        confirmation = getpass("Confirm password: ")

        if password != confirmation:
            raise ValueError("Passwords do not match.")

        if len(password) < 12:
            raise ValueError("Password must contain at least 12 characters.")

        if len(password) > 128:
            raise ValueError("Password cannot exceed 128 characters.")

        await bootstrap_admin(
            email=str(email),
            display_name=display_name,
            password=password,
        )

    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
