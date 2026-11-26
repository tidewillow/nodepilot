"""Shared subscription and measurement models."""

from dataclasses import dataclass, field, replace
from typing import Any


RESERVED_NAMES = {
    "Auto", "Proxy", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"
}


@dataclass(frozen=True)
class Node:
    """A normalized proxy node; ``options`` holds protocol/transport details."""

    name: str
    server: str
    port: int
    protocol: str
    uuid: str | None = None
    password: str | None = None
    cipher: str | None = None
    network: str = "tcp"
    tls: bool = False
    sni: str | None = None
    skip_cert_verify: bool = False
    alpn: tuple[str, ...] = ()
    client_fingerprint: str | None = None
    options: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ParseIssue:
    """An invalid subscription line, without its potentially secret contents."""

    line_number: int
    reason: str


@dataclass(frozen=True)
class Subscription:
    """Valid nodes and recoverable line-level parsing failures."""

    nodes: list[Node]
    issues: list[ParseIssue]


@dataclass(frozen=True)
class NodeResult:
    """Endpoint reachability measurements, not a proxy authentication test."""

    node: Node
    working: bool
    tcp_latency_ms: float | None = None
    tls_latency_ms: float | None = None
    server_ip: str = "unknown"
    geo: str = "unknown"
    exit_ip: str = "unknown"
    error: str | None = None
    notes: tuple[str, ...] = ()

    @property
    def latency_ms(self) -> float | None:
        """Return TCP plus TLS latency, or TCP alone when TLS is not measured."""
        if self.tcp_latency_ms is None:
            return None
        return self.tcp_latency_ms + (self.tls_latency_ms or 0.0)


def unique_nodes(nodes: list[Node]) -> list[Node]:
    """Disambiguate names and avoid collisions with Mihomo policies/groups."""
    used = set(RESERVED_NAMES)
    normalized = []
    for node in nodes:
        base = " ".join(node.name.split()) or f"{node.protocol}-{node.server}:{node.port}"
        name = base
        suffix = 2
        while name in used:
            name = f"{base} ({suffix})"
            suffix += 1
        used.add(name)
        normalized.append(replace(node, name=name))
    return normalized


def result_sort_key(result: NodeResult) -> tuple[bool, float, str]:
    """Sort working nodes first, then by measured latency and display name."""
    latency = result.latency_ms
    return not result.working, latency if latency is not None else float("inf"), result.node.name
