"""Generate clean, latency-ordered Clash/Mihomo YAML."""

from copy import deepcopy
from typing import Any

import yaml

from .models import Node, NodeResult, result_sort_key, unique_nodes


def node_to_proxy(node: Node) -> dict[str, Any]:
    """Translate a normalized node to Mihomo's protocol-specific schema."""
    proxy: dict[str, Any] = {
        "name": node.name, "type": node.protocol, "server": node.server, "port": node.port,
    }
    if node.protocol != "hysteria2":
        proxy["udp"] = True
    if node.uuid is not None:
        proxy["uuid"] = node.uuid
    if node.password is not None:
        proxy["password"] = node.password
    if node.cipher is not None:
        proxy["cipher"] = node.cipher
    if node.protocol in {"vmess", "vless", "trojan"}:
        proxy["network"] = node.network
    if node.protocol in {"vmess", "vless"}:
        proxy["tls"] = node.tls
    if node.tls:
        key = "servername" if node.protocol in {"vmess", "vless"} else "sni"
        proxy[key] = node.sni or node.server
        proxy["skip-cert-verify"] = node.skip_cert_verify
        if node.alpn:
            proxy["alpn"] = list(node.alpn)
        if node.client_fingerprint and node.protocol != "hysteria2":
            proxy["client-fingerprint"] = node.client_fingerprint
    proxy.update(deepcopy(node.options))
    return proxy


def generate_config(results: list[NodeResult]) -> dict[str, Any]:
    """Include only working nodes; use REJECT when none passed the probes."""
    working = sorted((result for result in results if result.working), key=result_sort_key)
    nodes = unique_nodes([result.node for result in working])
    names = [node.name for node in nodes]
    return {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "proxies": [node_to_proxy(node) for node in nodes],
        "proxy-groups": [
            {
                "name": "Auto", "type": "url-test", "proxies": names or ["REJECT"],
                "url": "https://www.gstatic.com/generate_204", "interval": 300,
                "tolerance": 50,
            },
            {"name": "Proxy", "type": "select", "proxies": ["Auto", *names, "DIRECT"]},
        ],
        "rules": [
            "DOMAIN-SUFFIX,localhost,DIRECT",
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR6,::1/128,DIRECT,no-resolve",
            "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
            "MATCH,Proxy",
        ],
    }


def render_config(results: list[NodeResult]) -> str:
    """Serialize YAML with readable key order and Unicode node names."""
    return yaml.safe_dump(generate_config(results), allow_unicode=True, sort_keys=False)
