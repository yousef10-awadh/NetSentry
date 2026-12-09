from enum import StrEnum

from app.modules.scanner.engine import PortState

COMMON_TCP_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
}


class SecurityEventType(StrEnum):
    NEW_ASSET_DETECTED = "new_asset_detected"
    PORT_OPENED = "port_opened"
    PORT_CLOSED = "port_closed"


class SecurityEventSeverity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def identify_service(port: int) -> str | None:
    return COMMON_TCP_SERVICES.get(port)


def detect_port_transition(
    previous_state: str | None,
    current_state: PortState,
) -> SecurityEventType | None:
    """
    Return a security event only for a confirmed state transition.

    NO_RESPONSE is intentionally ignored.
    """

    if current_state == PortState.NO_RESPONSE:
        return None

    if current_state == PortState.OPEN:
        if previous_state != PortState.OPEN.value:
            return SecurityEventType.PORT_OPENED

        return None

    if current_state == PortState.CLOSED:
        if previous_state == PortState.OPEN.value:
            return SecurityEventType.PORT_CLOSED

        return None

    return None
