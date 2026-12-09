import structlog
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.infrastructure.database import engine

router = APIRouter(tags=["Health"])

logger = structlog.get_logger(__name__)


@router.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "NetSentry",
    }


@router.get("/ready")
async def readiness_check(request: Request):
    checks = {
        "database": "unknown",
        "redis": "unknown",
    }

    try:
        async with engine.connect() as connection:
            await connection.execute(text("SELECT 1"))

        checks["database"] = "healthy"

    except Exception:
        logger.exception("database_health_check_failed")
        checks["database"] = "unavailable"

    try:
        await request.app.state.redis.ping()
        checks["redis"] = "healthy"

    except Exception:
        logger.exception("redis_health_check_failed")
        checks["redis"] = "unavailable"

    is_ready = all(value == "healthy" for value in checks.values())

    return JSONResponse(
        status_code=200 if is_ready else 503,
        content={
            "status": "ready" if is_ready else "not_ready",
            "checks": checks,
        },
    )
