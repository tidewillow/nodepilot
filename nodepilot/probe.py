"""Bounded TCP/TLS endpoint probes and optional server-IP geolocation."""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
from queue import Empty, Queue
import socket
import ssl
from threading import Thread
from time import perf_counter

import requests

from .models import Node, NodeResult


def _connect(server: str, port: int, timeout: float) -> socket.socket:
    """Connect within one deadline, including DNS and multiple address attempts.

    System DNS calls cannot be interrupted. A daemon resolver lets the caller
    honor the deadline even if the operating system resolver stalls.
    """
    deadline = perf_counter() + timeout
    resolved: Queue = Queue(maxsize=1)

    def resolve() -> None:
        try:
            resolved.put(socket.getaddrinfo(server, port, type=socket.SOCK_STREAM))
        except (OSError, UnicodeError) as exc:
            resolved.put(exc)

    Thread(target=resolve, daemon=True).start()
    try:
        addresses = resolved.get(timeout=max(0.0, deadline - perf_counter()))
    except Empty as exc:
        raise TimeoutError("DNS timed out") from exc
    if isinstance(addresses, (OSError, UnicodeError)):
        raise addresses
    last_error: OSError = OSError("no server addresses found")
    for family, socktype, protocol, _, address in addresses:
        remaining = deadline - perf_counter()
        if remaining <= 0:
            raise TimeoutError("TCP connection timed out")
        connection = socket.socket(family, socktype, protocol)
        try:
            connection.settimeout(remaining)
            connection.connect(address)
            return connection
        except OSError as exc:
            last_error = exc
            connection.close()
    raise last_error


def lookup_geo(server_ip: str, timeout: float = 5.0) -> str:
    """Look up a public server IP via ipwho.is; return unknown on any failure."""
    try:
        if not ipaddress.ip_address(server_ip).is_global:
            return "unknown"
        response = requests.get(f"https://ipwho.is/{server_ip}", timeout=timeout)
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict) or data.get("success") is not True:
            return "unknown"
        components = [data.get("country"), data.get("region"), data.get("city")]
        return ", ".join(dict.fromkeys(value for value in components if isinstance(value, str) and value)) or "unknown"
    except (requests.RequestException, ValueError, TypeError):
        return "unknown"


def probe_node(node: Node, timeout: float = 5.0, *, geo: bool = False) -> NodeResult:
    """Measure TCP and, when applicable, a separate TLS handshake deadline.

    No proxy traffic or credential authentication is attempted. Hysteria2 uses
    QUIC, so its TCP measurement is only a heuristic and TLS is not measured.
    REALITY receives an ordinary TLS probe, not an authenticated REALITY test.
    """
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    tcp_latency = None
    tls_latency = None
    server_ip = "unknown"
    error = None
    notes: list[str] = []
    if node.protocol == "hysteria2":
        notes.append("TCP heuristic only; QUIC/TLS not tested")
    if "reality-opts" in node.options:
        notes.append("Ordinary TLS only; REALITY not authenticated")
    connection = None
    phase = "TCP"
    try:
        start = perf_counter()
        connection = _connect(node.server, node.port, timeout)
        tcp_latency = (perf_counter() - start) * 1000
        server_ip = connection.getpeername()[0]
        if node.tls and node.protocol != "hysteria2":
            phase = "TLS"
            context = ssl.create_default_context()
            if node.skip_cert_verify:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            if node.alpn:
                context.set_alpn_protocols(list(node.alpn))
            connection.settimeout(timeout)
            connection = context.wrap_socket(
                connection, server_hostname=node.sni or node.server,
                do_handshake_on_connect=False,
            )
            connection.settimeout(timeout)
            start = perf_counter()
            connection.do_handshake()
            tls_latency = (perf_counter() - start) * 1000
    except (OSError, ValueError, UnicodeError) as exc:
        if isinstance(exc, TimeoutError):
            error = f"{phase} timed out"
        elif isinstance(exc, ssl.SSLCertVerificationError):
            error = "TLS certificate verification failed"
        else:
            error = f"{phase} failed ({type(exc).__name__})"
    finally:
        if connection is not None:
            connection.close()
    return NodeResult(
        node=node, working=error is None, tcp_latency_ms=tcp_latency,
        tls_latency_ms=tls_latency, server_ip=server_ip,
        geo=lookup_geo(server_ip, timeout) if geo else "unknown",
        error=error, notes=tuple(notes),
    )


def probe_nodes(nodes: list[Node], *, timeout: float = 5.0, workers: int = 10, geo: bool = False) -> list[NodeResult]:
    """Probe concurrently while preserving subscription order in the results."""
    if workers < 1 or timeout <= 0:
        raise ValueError("workers and timeout must be positive")
    with ThreadPoolExecutor(max_workers=workers) as executor:
        return list(executor.map(lambda node: probe_node(node, timeout, geo=geo), nodes))
