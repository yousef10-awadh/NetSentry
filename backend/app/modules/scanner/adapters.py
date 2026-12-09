from __future__ import annotations

import asyncio
import importlib.util
import ipaddress
import shutil
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from app.modules.scanner.engine import (
    DEFAULT_TCP_PORTS,
    DiscoveryCancelled,
    DiscoveryError,
    DiscoveryPolicy,
    DiscoverySummary,
    HostResult,
    PortObservation,
    PortState,
    TCPConnectDiscoveryEngine,
)


class ScannerUnavailableError(DiscoveryError):
    """Raised when an optional external scanner adapter is not installed or usable."""


@dataclass(frozen=True, slots=True)
class ScannerEngineInfo:
    name: str
    available: bool
    description: str
    details: str


class ScannerAdapter(Protocol):
    name: str
    description: str

    def is_available(self) -> tuple[bool, str]: ...

    def validate_scan(
        self,
        cidr: str,
        ports: Sequence[int] = DEFAULT_TCP_PORTS,
    ) -> tuple[str, tuple[int, ...]]: ...

    async def scan(
        self,
        cidr: str,
        ports: Sequence[int] = DEFAULT_TCP_PORTS,
        *,
        cancel_event: asyncio.Event | None = None,
        port_profile: str | None = None,
    ) -> DiscoverySummary: ...


class TCPConnectAdapter:
    name = "tcp_connect"
    description = "Built-in asynchronous TCP connect scanner (zero external dependencies)."

    def __init__(self, policy: DiscoveryPolicy | None = None) -> None:
        self._engine = TCPConnectDiscoveryEngine(policy=policy)

    def is_available(self) -> tuple[bool, str]:
        return True, "Built-in async engine ready."

    def validate_scan(
        self,
        cidr: str,
        ports: Sequence[int] = DEFAULT_TCP_PORTS,
    ) -> tuple[str, tuple[int, ...]]:
        return self._engine.validate_scan(cidr, ports)

    async def scan(
        self,
        cidr: str,
        ports: Sequence[int] = DEFAULT_TCP_PORTS,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> DiscoverySummary:
        return await self._engine.scan(cidr, ports, cancel_event=cancel_event)


class NmapAdapter:
    name = "nmap"
    description = "Optional Nmap subprocess adapter (-sT -Pn -oX -) with strict scope validation."

    def __init__(self, policy: DiscoveryPolicy | None = None) -> None:
        self._validator = TCPConnectDiscoveryEngine(policy=policy)

    def is_available(self) -> tuple[bool, str]:
        binary = shutil.which("nmap")
        if binary:
            return True, f"Nmap detected at {binary}."
        return False, "Nmap binary not found in PATH. Install Nmap to enable this adapter."

    def validate_scan(
        self,
        cidr: str,
        ports: Sequence[int] = DEFAULT_TCP_PORTS,
    ) -> tuple[str, tuple[int, ...]]:
        return self._validator.validate_scan(cidr, ports)

    @staticmethod
    def parse_nmap_xml(
        xml_output: str,
        network_cidr: str,
        selected_ports: tuple[int, ...],
    ) -> DiscoverySummary:
        root = ET.fromstring(xml_output)
        network = ipaddress.ip_network(network_cidr, strict=True)
        total_targets = sum(1 for _ in network.hosts())
        discovered: list[HostResult] = []

        for host_el in root.findall("host"):
            addr_el = host_el.find("address[@addrtype='ipv4']")
            if addr_el is None:
                addr_el = host_el.find("address[@addrtype='ipv6']")
            if addr_el is None:
                continue
            ip_addr = addr_el.attrib.get("addr")
            if not ip_addr:
                continue
            try:
                parsed_ip = ipaddress.ip_address(ip_addr)
                if network.prefixlen < 31 and parsed_ip in (network.network_address, network.broadcast_address):
                    continue
            except ValueError:
                continue

            port_state_map: dict[int, PortState] = {}
            port_version_map: dict[int, str | None] = {}
            ports_el = host_el.find("ports")
            if ports_el is not None:
                for port_el in ports_el.findall("port"):
                    port_id_raw = port_el.attrib.get("portid")
                    state_el = port_el.find("state")
                    if not port_id_raw or state_el is None:
                        continue
                    port_num = int(port_id_raw)
                    raw_state = state_el.attrib.get("state", "")
                    if raw_state == "open":
                        port_state_map[port_num] = PortState.OPEN
                    elif raw_state == "closed":
                        port_state_map[port_num] = PortState.CLOSED
                    else:
                        port_state_map[port_num] = PortState.NO_RESPONSE

                    svc_el = port_el.find("service")
                    if svc_el is not None:
                        parts = [
                            svc_el.attrib.get("product", "").strip(),
                            svc_el.attrib.get("version", "").strip(),
                        ]
                        ver_str = " ".join(p for p in parts if p).strip()
                        if not ver_str:
                            ver_str = svc_el.attrib.get("name", "").strip()
                        port_version_map[port_num] = ver_str[:64] or None

            observed_ports = sorted(set(selected_ports) | set(port_state_map.keys()))
            observations = tuple(
                PortObservation(
                    port=port,
                    state=port_state_map.get(port, PortState.NO_RESPONSE),
                    service_version=port_version_map.get(port),
                )
                for port in observed_ports
                if port_state_map.get(port) == PortState.OPEN or port in selected_ports
            )
            open_ports = tuple(obs.port for obs in observations if obs.state == PortState.OPEN)
            responsive = bool(open_ports)

            if responsive:
                discovered.append(
                    HostResult(
                        ip_address=ip_addr,
                        open_ports=open_ports,
                        port_observations=observations,
                    )
                )

        # Filter transparent proxy / MikroTik DNS-redirect false positives:
        # If >= 8 hosts were scanned and a single port (e.g. 53, 80, 8080) is open on >= 80% of all IPs,
        # drop ghost hosts whose ONLY open ports are those proxy-redirected ports.
        if total_targets >= 8 and len(discovered) >= max(6, int(total_targets * 0.7)):
            port_hit_counts: dict[int, int] = {}
            for h in discovered:
                for p in h.open_ports:
                    port_hit_counts[p] = port_hit_counts.get(p, 0) + 1
            proxy_ports = {
                p for p, cnt in port_hit_counts.items()
                if cnt >= max(6, int(total_targets * 0.8))
            }
            if proxy_ports:
                filtered_hosts: list[HostResult] = []
                for h in discovered:
                    real_open = tuple(p for p in h.open_ports if p not in proxy_ports)
                    if real_open:
                        filtered_hosts.append(
                            HostResult(
                                ip_address=h.ip_address,
                                open_ports=h.open_ports,
                                port_observations=h.port_observations,
                            )
                        )
                discovered = filtered_hosts

        discovered.sort(key=lambda h: ipaddress.ip_address(h.ip_address))
        return DiscoverySummary(
            network=str(network),
            ports=selected_ports,
            total_targets=total_targets,
            attempted_connections=total_targets * len(selected_ports),
            hosts=tuple(discovered),
        )

    async def scan(
        self,
        cidr: str,
        ports: Sequence[int] = DEFAULT_TCP_PORTS,
        *,
        cancel_event: asyncio.Event | None = None,
        port_profile: str | None = None,
    ) -> DiscoverySummary:
        normalized_cidr, selected_ports = self.validate_scan(cidr, ports)
        available, reason = self.is_available()
        if not available:
            raise ScannerUnavailableError(reason)

        if cancel_event is not None and cancel_event.is_set():
            raise DiscoveryCancelled("Discovery was cancelled.")

        cmd = ["nmap", "-sT", "-sV", "--version-light", "-Pn", "-n", "-T4", "--open"]
        if port_profile == "all":
            cmd.append("-p-")
        elif port_profile == "top_1000":
            cmd.extend(["--top-ports", "1000"])
        elif port_profile == "top_100":
            cmd.extend(["--top-ports", "100"])
        else:
            cmd.extend(["-p", ",".join(str(p) for p in selected_ports)])
        cmd.extend(["-oX", "-", normalized_cidr])

        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        stdout_bytes, stderr_bytes = await process.communicate()
        if cancel_event is not None and cancel_event.is_set():
            raise DiscoveryCancelled("Discovery was cancelled.")

        if process.returncode != 0:
            err_msg = stderr_bytes.decode("utf-8", errors="replace").strip()
            raise DiscoveryError(f"Nmap exited with code {process.returncode}: {err_msg}")

        return self.parse_nmap_xml(
            stdout_bytes.decode("utf-8", errors="replace"),
            normalized_cidr,
            selected_ports,
        )


class ScapyAdapter:
    name = "scapy"
    description = "Optional Scapy TCP SYN packet probe adapter (requires scapy & Npcap/root)."

    def __init__(self, policy: DiscoveryPolicy | None = None) -> None:
        self._validator = TCPConnectDiscoveryEngine(policy=policy)

    def is_available(self) -> tuple[bool, str]:
        if importlib.util.find_spec("scapy") is not None:
            return True, "Scapy package detected (TCP SYN probes may require admin/Npcap)."
        return False, "Scapy is not installed. Run 'pip install scapy' to enable this adapter."

    def validate_scan(
        self,
        cidr: str,
        ports: Sequence[int] = DEFAULT_TCP_PORTS,
    ) -> tuple[str, tuple[int, ...]]:
        return self._validator.validate_scan(cidr, ports)

    def _run_scapy_sync(
        self,
        normalized_cidr: str,
        selected_ports: tuple[int, ...],
    ) -> DiscoverySummary:
        from scapy.all import IP, TCP, sr1  # type: ignore[import-untyped]

        network = ipaddress.ip_network(normalized_cidr, strict=True)
        targets = [str(addr) for addr in network.hosts()]
        timeout = self._validator.policy.connect_timeout
        discovered: list[HostResult] = []

        for target in targets:
            observations: list[PortObservation] = []
            open_ports: list[int] = []

            for port in selected_ports:
                pkt = IP(dst=target) / TCP(dport=port, flags="S")
                resp = sr1(pkt, timeout=timeout, verbose=0)
                if resp is None or not resp.haslayer(TCP):
                    observations.append(PortObservation(port=port, state=PortState.NO_RESPONSE))
                else:
                    flags = int(resp[TCP].flags)
                    if flags & 0x12 == 0x12:
                        observations.append(PortObservation(port=port, state=PortState.OPEN))
                        open_ports.append(port)
                    elif flags & 0x04:
                        observations.append(PortObservation(port=port, state=PortState.CLOSED))
                    else:
                        observations.append(
                            PortObservation(port=port, state=PortState.NO_RESPONSE)
                        )

            if any(obs.state in (PortState.OPEN, PortState.CLOSED) for obs in observations):
                discovered.append(
                    HostResult(
                        ip_address=target,
                        open_ports=tuple(open_ports),
                        port_observations=tuple(observations),
                    )
                )

        discovered.sort(key=lambda h: ipaddress.ip_address(h.ip_address))
        return DiscoverySummary(
            network=str(network),
            ports=selected_ports,
            total_targets=len(targets),
            attempted_connections=len(targets) * len(selected_ports),
            hosts=tuple(discovered),
        )

    async def scan(
        self,
        cidr: str,
        ports: Sequence[int] = DEFAULT_TCP_PORTS,
        *,
        cancel_event: asyncio.Event | None = None,
        port_profile: str | None = None,
    ) -> DiscoverySummary:
        normalized_cidr, selected_ports = self.validate_scan(cidr, ports)
        available, reason = self.is_available()
        if not available:
            raise ScannerUnavailableError(reason)

        if cancel_event is not None and cancel_event.is_set():
            raise DiscoveryCancelled("Discovery was cancelled.")

        return await asyncio.to_thread(self._run_scapy_sync, normalized_cidr, selected_ports)


def get_scanner_adapter(
    scan_type: str = "tcp_connect",
    policy: DiscoveryPolicy | None = None,
) -> ScannerAdapter:
    adapters: dict[str, type[TCPConnectAdapter | NmapAdapter | ScapyAdapter]] = {
        "tcp_connect": TCPConnectAdapter,
        "nmap": NmapAdapter,
        "scapy": ScapyAdapter,
    }
    adapter_cls = adapters.get(scan_type)
    if adapter_cls is None:
        raise DiscoveryError(
            f"Unsupported scan_type '{scan_type}'. Choose from: {', '.join(adapters)}."
        )
    return adapter_cls(policy=policy)


def list_scanner_adapters(policy: DiscoveryPolicy | None = None) -> list[ScannerEngineInfo]:
    infos: list[ScannerEngineInfo] = []
    for name in ("tcp_connect", "nmap", "scapy"):
        adapter = get_scanner_adapter(name, policy=policy)
        available, details = adapter.is_available()
        infos.append(
            ScannerEngineInfo(
                name=adapter.name,
                available=available,
                description=adapter.description,
                details=details,
            )
        )
    return infos
