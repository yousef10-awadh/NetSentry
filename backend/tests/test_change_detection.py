import pytest

from app.modules.monitoring.change_detection import (
    SecurityEventType,
    detect_port_transition,
)
from app.modules.scanner.engine import PortState


@pytest.mark.parametrize(
    ("previous", "current", "expected"),
    [
        (
            None,
            PortState.OPEN,
            SecurityEventType.PORT_OPENED,
        ),
        (
            "closed",
            PortState.OPEN,
            SecurityEventType.PORT_OPENED,
        ),
        (
            "open",
            PortState.OPEN,
            None,
        ),
        (
            "open",
            PortState.CLOSED,
            SecurityEventType.PORT_CLOSED,
        ),
        (
            "closed",
            PortState.CLOSED,
            None,
        ),
        (
            None,
            PortState.CLOSED,
            None,
        ),
        (
            "open",
            PortState.NO_RESPONSE,
            None,
        ),
    ],
)
def test_detect_port_transition(previous, current, expected):
    assert detect_port_transition(previous, current) == expected
