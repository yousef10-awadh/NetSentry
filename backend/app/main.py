from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.alerts import router as alerts_router
from app.api.assessment import router as assessment_router
from app.api.assets import router as assets_router
from app.api.audit import router as audit_router
from app.api.auth import router as auth_router
from app.api.events import router as events_router
from app.api.health import router as health_router
from app.api.logs import router as logs_router
from app.api.monitoring import router as monitoring_router
from app.api.networks import router as networks_router
from app.api.scans import router as scans_router
from app.api.users import router as users_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.rbac_seed import seed_default_rbac
from app.infrastructure.database import AsyncSessionFactory, engine
from app.infrastructure.redis import create_redis_client

settings = get_settings()

configure_logging(settings.log_level)
logger = structlog.get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(
        "application_starting",
        environment=settings.app_env,
    )

    try:
        async with AsyncSessionFactory() as session:
            async with session.begin():
                await seed_default_rbac(session)
    except Exception:
        logger.warning("rbac_startup_seed_skipped")

    redis_client = create_redis_client()
    app.state.redis = redis_client

    try:
        yield
    finally:
        await redis_client.aclose()
        await engine.dispose()

        logger.info("application_stopped")


app = FastAPI(
    title=settings.app_name,
    description="Open-source Network Security Monitoring Platform",
    version="1.0.0",
    debug=settings.debug,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health_router, prefix="/api/v1")
app.include_router(auth_router, prefix="/api/v1")
app.include_router(monitoring_router, prefix="/api/v1")
app.include_router(users_router, prefix="/api/v1")
app.include_router(audit_router, prefix="/api/v1")
app.include_router(networks_router, prefix="/api/v1")
app.include_router(assets_router, prefix="/api/v1")
app.include_router(scans_router, prefix="/api/v1")
app.include_router(events_router, prefix="/api/v1")
app.include_router(alerts_router, prefix="/api/v1")
app.include_router(assessment_router, prefix="/api/v1")
app.include_router(logs_router, prefix="/api/v1")


@app.get("/")
async def root():
    return {
        "name": "NetSentry",
        "version": "1.0.0",
        "message": "Network Security Monitoring Platform",
    }
