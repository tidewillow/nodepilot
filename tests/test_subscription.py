"""Protocol share-link parsing and local/remote subscription loading tests."""

import base64
import json
from unittest.mock import Mock

import pytest
import requests

from nodepilot.subscription import (
    LinkError, SubscriptionError, decode_base64, load_subscription,
    parse_link, parse_subscription,
)


UUID = "11111111-1111-4111-8111-111111111111"


def encode(value):
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


def vmess_link(**changes):
    data = {
        "v": "2", "ps": "VMess 日本", "add": "vmess.example.com", "port": "443",
        "id": UUID, "aid": "0", "scy": "auto", "net": "ws", "tls": "tls",
        "sni": "tls.example.com", "host": "ws.example.com", "path": "/proxy",
    }
    data.update(changes)
    return "vmess://" + encode(json.dumps(data))


def test_vless_ws_tls():
    node = parse_link(
        f"vless://{UUID}@vless.example.com:443?type=ws&security=tls"
        "&encryption=none&sni=tls.example.com&host=cdn.example.com&path=%2Fproxy"
        "&alpn=h2%2Chttp%2F1.1&fp=chrome#VLESS%20One"
    )
    assert (node.name, node.protocol, node.server, node.port) == ("VLESS One", "vless", "vless.example.com", 443)
    assert node.uuid == UUID
    assert node.network == "ws" and node.tls
    assert node.sni == "tls.example.com"
    assert node.alpn == ("h2", "http/1.1")
    assert node.client_fingerprint == "chrome"
    assert node.options["ws-opts"] == {"path": "/proxy", "headers": {"Host": "cdn.example.com"}}


def test_vless_reality_grpc():
    node = parse_link(
        f"vless://{UUID}@[2001:db8::1]:8443?security=reality&type=grpc"
        "&serviceName=hello&pbk=example-public-key&sid=abcd&flow=xtls-rprx-vision#Reality"
    )
    assert node.server == "2001:db8::1" and node.port == 8443
    assert node.tls and node.network == "grpc"
    assert node.options["grpc-opts"] == {"grpc-service-name": "hello"}
    assert node.options["reality-opts"] == {"public-key": "example-public-key", "short-id": "abcd"}
    assert node.options["flow"] == "xtls-rprx-vision"
    assert node.client_fingerprint == "chrome"


def test_vmess_json():
    node = parse_link(vmess_link())
    assert node.name == "VMess 日本"
    assert node.protocol == "vmess" and node.uuid == UUID
    assert node.server == "vmess.example.com" and node.port == 443
    assert node.tls and node.network == "ws"
    assert node.options["alterId"] == 0 and node.cipher == "auto"
    assert node.sni == "tls.example.com"
    assert node.options["ws-opts"]["path"] == "/proxy"


def test_vmess_grpc_service_from_path():
    node = parse_link(vmess_link(net="grpc", path="my-service", aid=3, tls=""))
    assert node.options["grpc-opts"]["grpc-service-name"] == "my-service"
    assert node.options["alterId"] == 3 and not node.tls


@pytest.mark.parametrize("network,option", [("http", "http-opts"), ("h2", "h2-opts")])
def test_vmess_http_transports(network, option):
    node = parse_link(vmess_link(net=network))
    assert node.network == network and option in node.options


def test_trojan_password_and_tls():
    node = parse_link(
        "trojan://p%40ss%3Aword%2F%2B@trojan.example.com:8443?peer=tls.example.com"
        "&allowInsecure=1&type=grpc&serviceName=stream#Trojan"
    )
    assert node.protocol == "trojan" and node.password == "p@ss:word/+"
    assert node.network == "grpc" and node.tls and node.skip_cert_verify
    assert node.sni == "tls.example.com"
    assert node.options["grpc-opts"]["grpc-service-name"] == "stream"


@pytest.mark.parametrize("credentials", [encode("aes-256-gcm:secret:word"), "aes-256-gcm:secret%3Aword"])
def test_shadowsocks_sip002(credentials):
    node = parse_link(f"ss://{credentials}@[2001:db8::2]:8388#SS%20IPv6")
    assert (node.name, node.protocol, node.server, node.port) == ("SS IPv6", "ss", "2001:db8::2", 8388)
    assert node.cipher == "aes-256-gcm" and node.password == "secret:word"
    assert node.network == "tcp" and not node.tls


def test_shadowsocks_legacy():
    node = parse_link("ss://" + encode("chacha20-ietf-poly1305:pass@ss.example.com:8388") + "#Legacy")
    assert node.cipher == "chacha20-ietf-poly1305" and node.password == "pass"
    assert node.server == "ss.example.com" and node.port == 8388


@pytest.mark.parametrize("scheme", ["hysteria2", "hy2"])
def test_hysteria2(scheme):
    node = parse_link(
        f"{scheme}://user%3Asecret@hy.example.com:443?sni=tls.example.com&insecure=true"
        "&obfs=salamander&obfs-password=test-obfuscation#HY2"
    )
    assert node.protocol == "hysteria2" and node.password == "user:secret"
    assert node.network == "quic" and node.tls and node.skip_cert_verify
    assert node.sni == "tls.example.com" and node.port == 443
    assert node.options == {"obfs": "salamander", "obfs-password": "test-obfuscation"}


def test_hysteria2_certificate_pin():
    node = parse_link("hy2://secret@hy.example.com?pinSHA256=" + "AB:" * 31 + "AB")
    assert node.options["fingerprint"] == "ab" * 32
    assert node.port == 443


def test_hysteria2_optional_auth():
    assert parse_link("hy2://hy.example.com:443#NoAuth").password == ""


@pytest.mark.parametrize("link", [
    "", "not-a-link", "socks5://example.com:1080", "vmess://!!", "vmess://" + encode("[]"),
    "vmess://" + encode("not-json"), vmess_link(id="not-a-uuid"), vmess_link(aid="bad"),
    vmess_link(tls="unknown"), vmess_link(scy="unknown"), vmess_link(net=["ws"]),
    vmess_link(sni=["invalid"]), vmess_link(fp={"invalid": "value"}),
    vmess_link(path=["invalid"]), vmess_link(host=["invalid"]),
    vmess_link(net="tcp", type="http"), vmess_link(ech="not-supported"),
    f"vless://{UUID}@example.com:0", f"vless://{UUID}@example.com:65536",
    f"vless://{UUID}@example.com:abc", f"vless://{UUID}@example.com:443?type=xhttp",
    f"vless://{UUID}@example.com:443?security=reality", "trojan://example.com:443",
    "trojan://secret@example.com:443?allowInsecure=maybe", "ss://" + encode("invalid"),
    "ss://" + encode("aes-256-gcm:secret") + "@example.com:8388?plugin=unsupported",
    "hy2://secret@example.com:443?obfs=salamander", "hy2://secret@example.com:443?pinSHA256=bad",
    "hy2://secret@example.com:443?mport=443-445",
    f"vless://{UUID}@example.com:443?security=tls&ech=not-supported",
])
def test_invalid_links_are_sanitized(link):
    with pytest.raises(LinkError) as error:
        parse_link(link)
    assert "secret" not in str(error.value)


def test_fixture_base64_matches_plaintext(fixture_dir):
    encoded = (fixture_dir / "subscription.txt").read_text()
    plain = (fixture_dir / "links.txt").read_text()
    assert decode_base64(encoded) == plain
    assert len(parse_subscription(encoded).nodes) == 5
    assert parse_subscription(encoded).nodes == parse_subscription(plain).nodes


def test_base64_subscription_wrapping_and_missing_padding(fixture_dir):
    encoded = (fixture_dir / "subscription.txt").read_text().strip().rstrip("=")
    wrapped = "\n".join(encoded[index:index + 60] for index in range(0, len(encoded), 60))
    assert len(parse_subscription("\ufeff" + wrapped).nodes) == 5


def test_bad_lines_deduplicate_names_and_protect_groups():
    valid = f"vless://{UUID}@example.com:443#Auto"
    subscription = parse_subscription(f"# Comment\n{valid}\ninvalid-secret\n{valid}\n")
    assert [node.name for node in subscription.nodes] == ["Auto (2)", "Auto (3)"]
    assert subscription.issues[0].line_number == 3
    assert "secret" not in subscription.issues[0].reason


@pytest.mark.parametrize("content", ["", " \n", "%%%", "bm90LWEtdXJp", "socks://x:1"])
def test_unusable_subscriptions_fail(content):
    with pytest.raises(SubscriptionError):
        parse_subscription(content)


def test_load_file(fixture_dir):
    text = load_subscription(path=fixture_dir / "subscription.txt")
    assert len(parse_subscription(text).nodes) == 5


def test_load_missing_file(tmp_path):
    with pytest.raises(SubscriptionError, match="read"):
        load_subscription(path=tmp_path / "missing.txt")


def test_load_url(monkeypatch, fixture_dir):
    response = Mock(content=(fixture_dir / "subscription.txt").read_bytes())
    get = Mock(return_value=response)
    monkeypatch.setattr("nodepilot.subscription.requests.get", get)
    assert len(parse_subscription(load_subscription(url="https://example.com/sub")).nodes) == 5
    get.assert_called_once_with("https://example.com/sub", timeout=(5, 15))
    response.raise_for_status.assert_called_once()


def test_load_http_failure_hides_subscription_token(monkeypatch):
    monkeypatch.setattr("requests.get", Mock(side_effect=requests.HTTPError("token=secret")))
    with pytest.raises(SubscriptionError) as error:
        load_subscription(url="https://example.com/sub?token=secret")
    assert "secret" not in str(error.value)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.com/sub", "https://"])
def test_non_http_urls_rejected(url):
    with pytest.raises(SubscriptionError):
        load_subscription(url=url)


def test_load_requires_one_source(fixture_dir):
    with pytest.raises(SubscriptionError):
        load_subscription()
    with pytest.raises(SubscriptionError):
        load_subscription(path=fixture_dir / "subscription.txt", url="https://example.com/sub")
