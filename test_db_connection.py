import asyncio
import getpass
import secrets

from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.config import get_settings


async def test_connection(url, host):
    engine = create_async_engine(url)

    try:
        async with engine.connect() as connection:
            result = await connection.exec_driver_sql(
                "SELECT current_user, current_database();"
            )
            print(f"{host}: SUCCESS - {result.fetchone()}")
    except Exception as error:
        print(f"{host}: FAILED - {type(error).__name__}")
    finally:
        await engine.dispose()


async def main():
    settings = get_settings()
    configured_url = make_url(settings.database_url)

    password = getpass.getpass("Enter the NEW PostgreSQL password: ")

    print(
        "Entered password matches .env:",
        secrets.compare_digest(password, configured_url.password or ""),
    )

    for host in ("localhost", "127.0.0.1"):
        test_url = configured_url.set(
            host=host,
            password=password,
        )
        await test_connection(test_url, host)


if __name__ == "__main__":
    asyncio.run(main())
