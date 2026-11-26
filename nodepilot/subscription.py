"""Load and parse common proxy share links without protocol client libraries."""

import base64
import binascii
import json
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, parse_qs, unquote, urlsplit
from uuid import UUID

import requests

from .models import Node, ParseIssue, Subscription, unique_nodes


class SubscriptionError(ValueError):
    """A subscription cannot be loaded or decoded."""


class LinkError(ValueError):
    """A share link is malformed or uses unsupported connection settings."""


def decode_base64(value: str) -> str:
    """Decode UTF-8 standard/URL-safe base64, tolerating missing padding."""
    compact = "".join(value.split())
    try:
        encoded = compact.encode("ascii")
        return base64.b64decode(
            encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True
        ).decode("utf-8-sig")
    except (UnicodeError, binascii.Error, ValueError) as exc:
        raise LinkError("invalid base64 or UTF-8 content") from exc


def load_subscription(*, path: Path | None = None, url: str | None = None) -> str:
    """Read a UTF-8 local subscription or fetch one over HTTP(S)."""
    if (path is None) == (url is None):
        raise SubscriptionError("provide exactly one file or URL")
    if path is not None:
        try:
            return path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError) as exc:
            raise SubscriptionError("could not read the subscription as a UTF-8 file") from exc
    try:
        parts = urlsplit(url or "")
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise SubscriptionError("subscription URL must use HTTP or HTTPS")
        response = requests.get(url, timeout=(5, 15))
        response.raise_for_status()
        return response.content.decode("utf-8-sig")
    except (requests.RequestException, UnicodeError, ValueError) as exc:
        if isinstance(exc, SubscriptionError):
            raise
        raise SubscriptionError("could not fetch the subscription (HTTP/network/encoding error)") from exc


def _query(parts: SplitResult) -> dict[str, str]:
    return {key: values[-1] for key, values in parse_qs(parts.query, keep_blank_values=True).items()}


def _boolean(value: Any, *, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    text = str(value).lower()
    if text in {"1", "true", "yes"}:
        return True
    if text in {"0", "false", "no"}:
        return False
    raise LinkError("invalid boolean setting")


def _port(value: Any) -> int:
    try:
        port = int(str(value))
    except (ValueError, TypeError) as exc:
        raise LinkError("missing or invalid port") from exc
    if not 1 <= port <= 65535:
        raise LinkError("port must be between 1 and 65535")
    return port


def _uuid(value: Any) -> str:
    try:
        return str(UUID(str(value)))
    except (ValueError, AttributeError) as exc:
        raise LinkError("missing or invalid UUID") from exc


def _host(value: Any) -> str:
    if not isinstance(value, str) or not value or any(character.isspace() for character in value):
        raise LinkError("missing or invalid server")
    if any(character in value for character in "/@?#\x00"):
        raise LinkError("invalid server")
    return value


def _endpoint(parts: SplitResult, *, default_port: int | None = None) -> tuple[str, int]:
    try:
        return _host(parts.hostname), _port(parts.port if parts.port is not None else default_port)
    except ValueError as exc:
        if isinstance(exc, LinkError):
            raise
        raise LinkError("invalid server or port (port hopping is not supported)") from exc


def _name(parts: SplitResult, protocol: str, server: str, port: int) -> str:
    return unquote(parts.fragment) or f"{protocol}-{server}:{port}"


def _tls_settings(query: dict[str, Any]) -> dict[str, Any]:
    if query.get("ech"):
        raise LinkError("ECH is not supported")
    for key in ("sni", "peer", "serverName", "fp"):
        if query.get(key) is not None and not isinstance(query[key], str):
            raise LinkError("TLS names and fingerprints must be strings")
    alpn = query.get("alpn", "")
    if not isinstance(alpn, str):
        raise LinkError("ALPN must be a comma-separated string")
    return {
        "sni": query.get("sni") or query.get("peer") or query.get("serverName") or None,
        "skip_cert_verify": _boolean(
            query.get("insecure", query.get("allowInsecure", query.get("skip-cert-verify")))
        ),
        "alpn": tuple(item.strip() for item in alpn.split(",") if item.strip()),
        "client_fingerprint": query.get("fp") or None,
    }


def _transport(protocol: str, query: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    network = query.get("type") or "tcp"
    allowed = {"tcp", "ws", "grpc"}
    if protocol != "trojan":
        allowed |= {"http", "h2"}
    upgrade = network == "httpupgrade"
    if upgrade:
        network = "ws"
    if network not in allowed:
        raise LinkError("unsupported transport (use TCP, WS, gRPC, HTTP, or H2 as applicable)")
    if query.get("headerType", "none") not in {"", "none"}:
        raise LinkError("TCP header camouflage is not supported")
    for key in ("path", "host", "serviceName"):
        if query.get(key) is not None and not isinstance(query[key], str):
            raise LinkError("transport paths, hosts, and service names must be strings")
    options: dict[str, Any] = {}
    path = query.get("path") or "/"
    host = query.get("host") or ""
    if network == "ws":
        settings: dict[str, Any] = {"path": path}
        if host:
            settings["headers"] = {"Host": host}
        if upgrade:
            settings["v2ray-http-upgrade"] = True
        options["ws-opts"] = settings
    elif network == "grpc":
        options["grpc-opts"] = {"grpc-service-name": query.get("serviceName") or ""}
    elif network in {"http", "h2"}:
        hosts = [item.strip() for item in host.split(",") if item.strip()]
        if network == "h2":
            options["h2-opts"] = {"path": path, **({"host": hosts} if hosts else {})}
        else:
            options["http-opts"] = {
                "method": "GET", "path": [path],
                **({"headers": {"Host": hosts}} if hosts else {}),
            }
    return network, options


def _parse_vmess(link: str) -> Node:
    body, _, fragment = link[len("vmess://"):].partition("#")
    try:
        data = json.loads(decode_base64(body))
    except json.JSONDecodeError as exc:
        raise LinkError("VMess payload is not valid JSON") from exc
    if not isinstance(data, dict):
        raise LinkError("VMess payload must be a JSON object")
    server, port = _host(data.get("add")), _port(data.get("port"))
    tls_value = str(data.get("tls", "")).lower()
    if tls_value not in {"", "none", "tls", "true", "false", "1", "0"}:
        raise LinkError("unsupported VMess TLS mode")
    tls = tls_value in {"tls", "true", "1"}
    query = {
        **data, "type": data.get("net") or "tcp",
        "serviceName": data.get("serviceName") or data.get("path") or "",
        "headerType": data.get("type") or "none",
    }
    network, options = _transport("vmess", query)
    try:
        alter_id = int(str(data.get("aid", 0)))
    except (ValueError, TypeError) as exc:
        raise LinkError("invalid VMess alter ID") from exc
    if not 0 <= alter_id <= 65535:
        raise LinkError("invalid VMess alter ID")
    options["alterId"] = alter_id
    cipher = data.get("scy") or "auto"
    if cipher not in {"auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"}:
        raise LinkError("unsupported VMess cipher")
    return Node(
        name=unquote(fragment) or str(data.get("ps") or f"vmess-{server}:{port}"),
        server=server, port=port, protocol="vmess", uuid=_uuid(data.get("id")),
        cipher=cipher, network=network, tls=tls, options=options, **_tls_settings(query),
    )


def _parse_shadowsocks(link: str) -> Node:
    body, _, fragment = link[len("ss://"):].partition("#")
    authority, _, query = body.partition("?")
    legacy = "@" not in authority
    if legacy:
        authority = decode_base64(authority)
    credentials, separator, endpoint = authority.rpartition("@")
    if not separator:
        raise LinkError("Shadowsocks link is missing credentials or server")
    if not legacy:
        credentials = unquote(credentials)
        if ":" not in credentials:
            credentials = decode_base64(credentials)
    cipher, separator, password = credentials.partition(":")
    if not cipher or not separator or not password:
        raise LinkError("Shadowsocks link requires a cipher and password")
    if parse_qs(query).get("plugin"):
        raise LinkError("Shadowsocks plugins are not supported")
    server, port = _endpoint(urlsplit("//" + endpoint.rstrip("/")))
    return Node(
        name=unquote(fragment) or f"ss-{server}:{port}", server=server, port=port,
        protocol="ss", cipher=cipher, password=password,
    )


def _parse_url_link(link: str, protocol: str) -> Node:
    parts = urlsplit(link)
    query = _query(parts)
    server, port = _endpoint(parts, default_port=443 if protocol != "vless" else None)
    credentials = unquote(parts.netloc.rsplit("@", 1)[0]) if "@" in parts.netloc else ""
    settings = _tls_settings(query)
    if protocol == "hysteria2":
        if query.get("mport"):
            raise LinkError("Hysteria2 port hopping is not supported")
        options: dict[str, Any] = {}
        obfs = query.get("obfs")
        if obfs:
            if obfs != "salamander" or not query.get("obfs-password"):
                raise LinkError("invalid Hysteria2 obfuscation settings")
            options.update({"obfs": obfs, "obfs-password": query["obfs-password"]})
        if query.get("pinSHA256"):
            fingerprint = query["pinSHA256"].replace(":", "").lower()
            if len(fingerprint) != 64 or any(digit not in "0123456789abcdef" for digit in fingerprint):
                raise LinkError("invalid SHA-256 certificate fingerprint")
            options["fingerprint"] = fingerprint
        return Node(
            name=_name(parts, protocol, server, port), server=server, port=port,
            protocol=protocol, password=credentials, network="quic", tls=True,
            options=options, **settings,
        )
    security = query.get("security", "tls" if protocol == "trojan" else "none")
    if security not in {"none", "tls", "reality"} or (protocol == "trojan" and security == "none"):
        raise LinkError("unsupported TLS/security setting")
    network, options = _transport(protocol, query)
    if security == "reality":
        if not query.get("pbk"):
            raise LinkError("REALITY requires a public key (pbk)")
        settings["client_fingerprint"] = settings["client_fingerprint"] or "chrome"
        options["reality-opts"] = {"public-key": query["pbk"], "short-id": query.get("sid", "")}
    if protocol == "vless":
        if query.get("encryption", "none") not in {"", "none"}:
            raise LinkError("VLESS encryption extensions are not supported")
        if query.get("flow"):
            if query["flow"] != "xtls-rprx-vision":
                raise LinkError("unsupported VLESS flow")
            options["flow"] = query["flow"]
        return Node(
            name=_name(parts, protocol, server, port), server=server, port=port,
            protocol=protocol, uuid=_uuid(credentials), network=network,
            tls=security != "none", options=options, **settings,
        )
    if not credentials:
        raise LinkError("Trojan requires a password")
    return Node(
        name=_name(parts, protocol, server, port), server=server, port=port,
        protocol=protocol, password=credentials, network=network, tls=True,
        options=options, **settings,
    )


def parse_link(link: str) -> Node:
    """Parse one VLESS, VMess JSON, Trojan, Shadowsocks, or Hysteria2 URI."""
    link = link.strip()
    protocol, separator, _ = link.partition("://")
    if not separator:
        raise LinkError("missing protocol scheme")
    protocol = protocol.lower()
    link = protocol + "://" + link.split("://", 1)[1]
    try:
        if protocol == "vmess":
            return _parse_vmess(link)
        if protocol == "ss":
            return _parse_shadowsocks(link)
        if protocol in {"vless", "trojan", "hysteria2", "hy2"}:
            return _parse_url_link(link, "hysteria2" if protocol == "hy2" else protocol)
    except LinkError:
        raise
    except (ValueError, TypeError, AttributeError, KeyError) as exc:
        raise LinkError("malformed link or invalid field type") from exc
    raise LinkError("unsupported protocol")


def parse_subscription(content: str) -> Subscription:
    """Parse base64 or plain-text subscriptions; retain sanitized line errors."""
    text = content.lstrip("\ufeff").strip()
    if not text:
        raise SubscriptionError("subscription is empty")
    if "://" not in text:
        try:
            text = decode_base64(text)
        except LinkError as exc:
            raise SubscriptionError("subscription is neither base64 nor a list of share links") from exc
    nodes: list[Node] = []
    issues: list[ParseIssue] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            nodes.append(parse_link(line))
        except LinkError as exc:
            issues.append(ParseIssue(line_number, str(exc)))
    if not nodes:
        raise SubscriptionError(f"subscription contains no supported valid nodes ({len(issues)} invalid lines)")
    return Subscription(unique_nodes(nodes), issues)
