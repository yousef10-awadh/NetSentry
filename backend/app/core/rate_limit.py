import structlog
from fastapi import HTTPException, Request, status

from app.core.audit import request_ip
from app.core.config import get_settings

logger = structlog.get_logger(__name__)


def _redis_from_request(request: Request):
    return getattr(request.app.state, "redis", None)


async def enforce_login_rate_limit(request: Request, email: str) -> None:
    redis_client = _redis_from_request(request)
    if redis_client is None:
        return

    settings = get_settings()
    ip = request_ip(request) or "unknown"
    email_key = f"netsentry:rl:login:email:{email}"
    ip_key = f"netsentry:rl:login:ip:{ip}"

    try:
        email_attempts = int(await redis_client.get(email_key) or 0)
        ip_attempts = int(await redis_client.get(ip_key) or 0)
    except Exception:
        logger.warning("login_rate_limit_check_failed")
        return

    if (
        email_attempts >= settings.login_rate_limit_max_attempts
        or ip_attempts >= settings.login_rate_limit_ip_max_attempts
    ):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please try again later.",
            headers={"Retry-After": str(settings.login_rate_limit_window_seconds)},
        )


async def record_failed_login(request: Request, email: str) -> None:
    redis_client = _redis_from_request(request)
    if redis_client is None:
        return

    settings = get_settings()
    window = settings.login_rate_limit_window_seconds
    ip = request_ip(request) or "unknown"

    try:
        for key in (f"netsentry:rl:login:email:{email}", f"netsentry:rl:login:ip:{ip}"):
            count = await redis_client.incr(key)
            if count == 1:
                await redis_client.expire(key, window)
    except Exception:
        logger.warning("login_rate_limit_record_failed")


async def clear_failed_login(request: Request, email: str) -> None:
    redis_client = _redis_from_request(request)
    if redis_client is None:
        return

    try:
        await redis_client.delete(f"netsentry:rl:login:email:{email}")
    except Exception:
        logger.warning("login_rate_limit_clear_failed")
