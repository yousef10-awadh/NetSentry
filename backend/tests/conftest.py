import pytest_asyncio

from app.infrastructure.database import engine


@pytest_asyncio.fixture(autouse=True)
async def dispose_async_engine_after_test():
    """Dispose pooled async connections before each test's event loop is closed."""
    try:
        yield
    finally:
        await engine.dispose()
