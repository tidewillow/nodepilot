"""Generated YAML includes only sorted working proxies and valid references."""

from dataclasses import replace

import yaml

from nodepilot.config import generate_config, node_to_proxy, render_config
from nodepilot.models import NodeResult


def test_working_only_sorted_by_combined_latency(sample_nodes):
    results = [
        NodeResult(sample_nodes[0], True, 30, 20),
        NodeResult(sample_nodes[1], False, 1, error="TLS failed"),
        NodeResult(sample_nodes[2], True, 15, 5),
        NodeResult(sample_nodes[3], True, 25),
    ]
    config = yaml.safe_load(render_config(results))
    names = [proxy["name"] for proxy in config["proxies"]]
    assert names == ["Sample Trojan", "Sample Shadowsocks", "Sample VLESS"]
    auto, manual = config["proxy-groups"]
    assert auto["type"] == "url-test" and auto["proxies"] == names
    assert manual["type"] == "select" and manual["proxies"] == ["Auto", *names, "DIRECT"]
    assert auto["url"].startswith("https://")
    assert "MATCH,Proxy" in config["rules"]
    assert config["allow-lan"] is False


def test_protocol_fields_survive_translation(sample_nodes):
    proxies = [node_to_proxy(node) for node in sample_nodes]
    vless, vmess, trojan, shadowsocks, hysteria2 = proxies
    assert vless["type"] == "vless" and vless["uuid"] == sample_nodes[0].uuid
    assert vless["servername"] == "example.com" and vless["tls"] is True
    assert vless["ws-opts"]["path"] == "/vless"
    assert vmess["alterId"] == 0 and vmess["cipher"] == "auto"
    assert trojan["sni"] == "example.com" and trojan["password"] == "sample-password"
    assert "tls" not in trojan
    assert shadowsocks["cipher"] == "aes-256-gcm" and shadowsocks["udp"] is True
    assert hysteria2["type"] == "hysteria2" and hysteria2["sni"] == "example.com"
    assert "network" not in hysteria2 and "tls" not in hysteria2


def test_no_working_nodes_yields_valid_rejecting_config(sample_nodes):
    config = generate_config([NodeResult(node, False) for node in sample_nodes])
    assert config["proxies"] == []
    assert config["proxy-groups"][0]["proxies"] == ["REJECT"]
    assert config["proxy-groups"][1]["proxies"] == ["Auto", "DIRECT"]
    assert yaml.safe_load(render_config([]))["proxies"] == []


def test_duplicate_and_reserved_names_are_unique(sample_nodes):
    nodes = [replace(node, name="Auto") for node in sample_nodes]
    config = generate_config([NodeResult(node, True, 1) for node in nodes])
    names = [proxy["name"] for proxy in config["proxies"]]
    assert len(set(names)) == 5 and "Auto" not in names
    assert config["proxy-groups"][0]["proxies"] == names


def test_unicode_and_special_passwords_round_trip(sample_nodes):
    node = replace(sample_nodes[2], name="日本: fast #1", password="null: [yes] #true")
    proxy = yaml.safe_load(render_config([NodeResult(node, True, 0.5)]))["proxies"][0]
    assert proxy["name"] == node.name and proxy["password"] == node.password


def test_tls_and_reality_options(sample_nodes):
    node = replace(
        sample_nodes[0], alpn=("h2",), client_fingerprint="chrome", skip_cert_verify=True,
        options={"reality-opts": {"public-key": "key", "short-id": "ab"}, "flow": "xtls-rprx-vision"},
    )
    proxy = node_to_proxy(node)
    assert proxy["alpn"] == ["h2"] and proxy["client-fingerprint"] == "chrome"
    assert proxy["skip-cert-verify"] is True and proxy["reality-opts"]["short-id"] == "ab"
    proxy["reality-opts"]["short-id"] = "changed"
    assert node.options["reality-opts"]["short-id"] == "ab"
