from __future__ import annotations

import asyncio
import errno
import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

DEFAULT_TCP_PORTS = (
    22,
    80,
    443,
    445,
    3389,
    8080,
    8443,
)


class DiscoveryError(ValueError):
    """Base exception for discovery configuration errors."""


class DiscoveryCancelled(Exception):
    """Raised when a running discovery operation is cancelled."""


class DiscoveryScopeError(DiscoveryError):
    """Raised when a target network is outside the allowed scope."""


class DiscoveryConfigurationError(DiscoveryError):
    """Raised when scan configuration is invalid."""


class PortState(StrEnum):
    OPEN = "open"
    CLOSED = "closed"
    NO_RESPONSE = "no_response"


@dataclass(frozen=True, slots=True)
class PortObservation:
    port: int
    state: PortState
    service_version: str | None = None


@dataclass(frozen=True, slots=True)
class DiscoveryPolicy:
    max_hosts: int = 1024
    max_ports: int = 1024
    max_concurrency: int = 64
    connect_timeout: float = 0.75
    allow_public_networks: bool = False

    def __post_init__(self) -> None:
        if not 1 <= self.max_hosts <= 4096:
            raise DiscoveryConfigurationError("max_hosts must be between 1 and 4096.")

        if not 1 <= self.max_ports <= 1024:
            raise DiscoveryConfigurationError("max_ports must be between 1 and 1024.")

        if not 1 <= self.max_concurrency <= 100:
            raise DiscoveryConfigurationError("max_concurrency must be between 1 and 100.")

        if not 0.1 <= self.connect_timeout <= 5.0:
            raise DiscoveryConfigurationError("connect_timeout must be between 0.1 and 5 seconds.")


@dataclass(frozen=True, slots=True)
class HostResult:
    ip_address: str
    open_ports: tuple[int, ...]
    port_observations: tuple[PortObservation, ...] = ()


@dataclass(frozen=True, slots=True)
class DiscoverySummary:
    network: str
    ports: tuple[int, ...]
    total_targets: int
    attempted_connections: int
    hosts: tuple[HostResult, ...]

    @property
    def discovered_hosts(self) -> int:
        return len(self.hosts)


class TCPConnectDiscoveryEngine:
    """Bounded asynchronous TCP Connect discovery engine."""

    def __init__(
        self,
        policy: DiscoveryPolicy | None = None,
    ) -> None:
        self.policy = policy or DiscoveryPolicy()

    def _validate_network(
        self,
        cidr: str,
    ) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
        try:
            network = ipaddress.ip_network(cidr, strict=True)
        except ValueError as exc:
            raise DiscoveryConfigurationError("Invalid CIDR. Use a valid network address.") from exc

        if network.is_multicast or network.is_reserved:
            raise DiscoveryScopeError("Multicast and reserved networks cannot be scanned.")

        if not self.policy.allow_public_networks and not network.is_private:
            raise DiscoveryScopeError("Public networks are disabled by the discovery policy.")

        if network.num_addresses > self.policy.max_hosts:
            raise DiscoveryScopeError(
                f"Network exceeds the maximum allowed size of {self.policy.max_hosts} addresses."
            )

        return network

    def _validate_ports(
        self,
        ports: Sequence[int],
    ) -> tuple[int, ...]:
        if not ports:
            raise DiscoveryConfigurationError("At least one TCP port must be specified.")

        if len(ports) > self.policy.max_ports:
            raise DiscoveryConfigurationError(
                f"A maximum of {self.policy.max_ports} ports is allowed."
            )

        if any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
            raise DiscoveryConfigurationError("Every port must be an integer between 1 and 65535.")

        if len(set(ports)) != len(ports):
            raise DiscoveryConfigurationError("Duplicate ports are not allowed.")

        return tuple(ports)

    @staticmethod
    def _extract_banner(port: int, raw: bytes) -> str | None:
        text = raw.decode("utf-8", errors="ignore").strip()
        if not text:
            return None
        if port in {80, 8000, 8080, 8443}:
            for line in text.splitlines():
                if line.lower().startswith("server:"):
                    return line.split(":", 1)[1].strip()[:64] or None
        first_line = text.splitlines()[0].strip()
        cleaned = "".join(ch for ch in first_line if 32 <= ord(ch) <= 126)
        return cleaned[:64] or None

    async def _grab_banner(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        ip_address: str,
        port: int,
    ) -> str | None:
        try:
            if port in {80, 8000, 8080}:
                req = f"HEAD / HTTP/1.0\r\nHost: {ip_address}\r\n\r\n".encode("ascii")
                writer.write(req)
                await writer.drain()
            raw = await asyncio.wait_for(reader.read(256), timeout=0.35)
            return self._extract_banner(port, raw)
        except (TimeoutError, OSError, RuntimeError):
            return None

    async def _probe_port(
        self,
        ip_address: str,
        port: int,
        semaphore: asyncio.Semaphore,
        cancel_event: asyncio.Event | None = None,
    ) -> tuple[PortState, str | None]:
        if cancel_event is not None and cancel_event.is_set():
            raise DiscoveryCancelled("Discovery was cancelled.")
        async with semaphore:
            if cancel_event is not None and cancel_event.is_set():
                raise DiscoveryCancelled("Discovery was cancelled.")

            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip_address, port),
                    timeout=self.policy.connect_timeout,
                )

            except TimeoutError:
                return PortState.NO_RESPONSE, None

            except OSError as exc:
                is_connection_refused = (
                    isinstance(exc, ConnectionRefusedError)
                    or exc.errno == errno.ECONNREFUSED
                    or getattr(exc, "winerror", None) == 10061
                )

                if is_connection_refused:
                    return PortState.CLOSED, None

                return PortState.NO_RESPONSE, None

            else:
                banner = await self._grab_banner(reader, writer, ip_address, port)
                writer.close()

                try:
                    await writer.wait_closed()
                except (OSError, RuntimeError, TimeoutError):
                    pass

                return PortState.OPEN, banner

    def validate_scan(
        self,
        cidr: str,
        ports: Sequence[int] = DEFAULT_TCP_PORTS,
    ) -> tuple[str, tuple[int, ...]]:
        """Validate and normalize a scan request without opening connections."""
        network = self._validate_network(cidr)
        selected_ports = self._validate_ports(ports)

        return str(network), selected_ports

    async def scan(
        self,
        cidr: str,
        ports: Sequence[int] = DEFAULT_TCP_PORTS,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> DiscoverySummary:
        normalized_cidr, selected_ports = self.validate_scan(cidr, ports)
        network = ipaddress.ip_network(normalized_cidr, strict=True)

        targets = [str(address) for address in network.hosts()]

        if len(targets) > self.policy.max_hosts:
            raise DiscoveryScopeError("Network exceeds the configured host limit.")

        queue: asyncio.Queue[str | None] = asyncio.Queue()

        for target in targets:
            queue.put_nowait(target)

        semaphore = asyncio.Semaphore(self.policy.max_concurrency)

        discovered: list[HostResult] = []

        async def worker() -> None:
            while True:
                target = await queue.get()

                try:
                    if target is None:
                        return

                    if cancel_event is not None and cancel_event.is_set():
                        raise DiscoveryCancelled("Discovery was cancelled.")

                    probe_tasks = [
                        asyncio.create_task(
                            self._probe_port(
                                target,
                                port,
                                semaphore,
                                cancel_event,
                            )
                        )
                        for port in selected_ports
                    ]

                    try:
                        states = await asyncio.gather(*probe_tasks)

                    except BaseException:
                        for task in probe_tasks:
                            if not task.done():
                                task.cancel()

                        await asyncio.gather(
                            *probe_tasks,
                            return_exceptions=True,
                        )
                        raise

                    open_ports = tuple(
                        port
                        for port, (state, _) in zip(
                            selected_ports,
                            states,
                            strict=True,
                        )
                        if state == PortState.OPEN
                    )

                    observations = tuple(
                        PortObservation(
                            port=port,
                            state=state,
                            service_version=banner,
                        )
                        for port, (state, banner) in zip(
                            selected_ports,
                            states,
                            strict=True,
                        )
                    )

                    responsive = any(
                        state
                        in (
                            PortState.OPEN,
                            PortState.CLOSED,
                        )
                        for state, _ in states
                    )

                    if responsive:
                        discovered.append(
                            HostResult(
                                ip_address=target,
                                open_ports=open_ports,
                                port_observations=observations,
                            )
                        )

                finally:
                    queue.task_done()

        worker_count = min(
            self.policy.max_concurrency,
            len(targets),
        )

        # Add one shutdown signal for each worker.
        for _ in range(worker_count):
            queue.put_nowait(None)

        # Create exactly one worker group.
        workers = [asyncio.create_task(worker()) for _ in range(worker_count)]

        try:
            await asyncio.gather(*workers)

        except BaseException:
            for task in workers:
                if not task.done():
                    task.cancel()

            await asyncio.gather(
                *workers,
                return_exceptions=True,
            )
            raise

        if cancel_event is not None and cancel_event.is_set():
            raise DiscoveryCancelled("Discovery was cancelled.")

        discovered.sort(key=lambda host: ipaddress.ip_address(host.ip_address))

        return DiscoverySummary(
            network=str(network),
            ports=selected_ports,
            total_targets=len(targets),
            attempted_connections=len(targets) * len(selected_ports),
            hosts=tuple(discovered),
        )
