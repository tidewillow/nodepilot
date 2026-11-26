"""Network-free TCP, TLS, DNS deadline, geolocation, and batch probe tests."""

from dataclasses import replace
import socket
import ssl
from unittest.mock import Mock

import pytest
import requests

from nodepilot.models import NodeResult
from nodepilot.probe import _connect, lookup_geo, probe_node, probe_nodes


def mock_socket(monkeypatch):
    connection = Mock()
    connection.getpeername.return_value = ("203.0.113.7", 443)
    monkeypatch.setattr("nodepilot.probe._connect", Mock(return_value=connection))
    return connection


def test_plain_tcp_success(monkeypatch, sample_nodes):
    connection = mock_socket(monkeypatch)
    monkeypatch.setattr("nodepilot.probe.perf_counter", Mock(side_effect=[0.0, 0.025]))
    result = probe_node(sample_nodes[3])
    assert result.working and result.tcp_latency_ms == 25
    assert result.tls_latency_ms is None and result.latency_ms == 25
    assert result.server_ip == "203.0.113.7" and result.geo == result.exit_ip == "unknown"
    connection.close.assert_called_once()


def test_tcp_failure(monkeypatch, sample_nodes):
    monkeypatch.setattr("nodepilot.probe._connect", Mock(side_effect=ConnectionRefusedError))
    result = probe_node(sample_nodes[0])
    assert not result.working and result.latency_ms is None
    assert result.error == "TCP failed (ConnectionRefusedError)"


@pytest.mark.parametrize("exception,phase", [(TimeoutError(), "TCP"), (socket.gaierror(), "TCP")])
def test_connection_errors(monkeypatch, sample_nodes, exception, phase):
    monkeypatch.setattr("nodepilot.probe._connect", Mock(side_effect=exception))
    result = probe_node(sample_nodes[3])
    assert not result.working and result.error.startswith(phase)


def test_tls_success_and_sni(monkeypatch, sample_nodes):
    connection = mock_socket(monkeypatch)
    tls_socket = Mock()
    context = Mock()
    context.wrap_socket.return_value = tls_socket
    monkeypatch.setattr("nodepilot.probe.ssl.create_default_context", Mock(return_value=context))
    monkeypatch.setattr("nodepilot.probe.perf_counter", Mock(side_effect=[0, 0.01, 1, 1.02]))
    result = probe_node(replace(sample_nodes[0], alpn=("h2",)), timeout=5)
    assert result.working
    assert result.tcp_latency_ms == 10 and result.tls_latency_ms == pytest.approx(20)
    assert result.latency_ms == pytest.approx(30)
    context.wrap_socket.assert_called_once_with(connection, server_hostname="example.com", do_handshake_on_connect=False)
    context.set_alpn_protocols.assert_called_once_with(["h2"])
    tls_socket.settimeout.assert_called_with(5)
    tls_socket.do_handshake.assert_called_once()
    tls_socket.close.assert_called_once()


@pytest.mark.parametrize("exception,message", [
    (TimeoutError(), "TLS timed out"),
    (ssl.SSLCertVerificationError(), "TLS certificate verification failed"),
    (ssl.SSLError(), "TLS failed (SSLError)"),
])
def test_failed_tls_is_dead(monkeypatch, sample_nodes, exception, message):
    mock_socket(monkeypatch)
    tls_socket = Mock()
    tls_socket.do_handshake.side_effect = exception
    context = Mock()
    context.wrap_socket.return_value = tls_socket
    monkeypatch.setattr("nodepilot.probe.ssl.create_default_context", Mock(return_value=context))
    result = probe_node(sample_nodes[2])
    assert not result.working and result.error == message
    assert result.tcp_latency_ms is not None and result.tls_latency_ms is None
    tls_socket.close.assert_called_once()


def test_explicit_insecure_tls(monkeypatch, sample_nodes):
    mock_socket(monkeypatch)
    context = Mock()
    monkeypatch.setattr("nodepilot.probe.ssl.create_default_context", Mock(return_value=context))
    assert probe_node(replace(sample_nodes[0], skip_cert_verify=True)).working
    assert context.check_hostname is False and context.verify_mode == ssl.CERT_NONE


def test_hysteria2_skips_tcp_tls(monkeypatch, sample_nodes):
    mock_socket(monkeypatch)
    context_factory = Mock(side_effect=AssertionError("QUIC cannot use TCP TLS"))
    monkeypatch.setattr("nodepilot.probe.ssl.create_default_context", context_factory)
    result = probe_node(sample_nodes[4])
    assert result.working and result.tls_latency_ms is None
    assert "QUIC/TLS not tested" in result.notes[0]
    context_factory.assert_not_called()


def test_geo_is_opt_in(monkeypatch, sample_nodes):
    mock_socket(monkeypatch)
    lookup = Mock(return_value="Example Country")
    monkeypatch.setattr("nodepilot.probe.lookup_geo", lookup)
    probe_node(sample_nodes[3])
    lookup.assert_not_called()
    result = probe_node(sample_nodes[3], geo=True)
    assert result.geo == "Example Country"
    lookup.assert_called_once_with("203.0.113.7", 5.0)


def test_geo_success(monkeypatch):
    response = Mock()
    response.json.return_value = {"success": True, "country": "Country", "region": "City", "city": "City"}
    get = Mock(return_value=response)
    monkeypatch.setattr("requests.get", get)
    assert lookup_geo("8.8.8.8") == "Country, City"
    get.assert_called_once_with("https://ipwho.is/8.8.8.8", timeout=5.0)


@pytest.mark.parametrize("server_ip", ["unknown", "127.0.0.1", "10.0.0.1", "203.0.113.1", "::1"])
def test_geo_skips_non_public_addresses(server_ip):
    assert lookup_geo(server_ip) == "unknown"


@pytest.mark.parametrize("failure", [requests.Timeout(), ValueError()])
def test_geo_failure_is_unknown(monkeypatch, failure):
    monkeypatch.setattr("requests.get", Mock(side_effect=failure))
    assert lookup_geo("8.8.8.8") == "unknown"


@pytest.mark.parametrize("data", [[], {"success": False}, {"success": True}])
def test_bad_geo_payload(monkeypatch, data):
    response = Mock()
    response.json.return_value = data
    monkeypatch.setattr("requests.get", Mock(return_value=response))
    assert lookup_geo("8.8.8.8") == "unknown"


def test_batch_preserves_order(monkeypatch, sample_nodes):
    monkeypatch.setattr("nodepilot.probe.probe_node", lambda node, timeout, geo: NodeResult(node, True, 1))
    assert [result.node for result in probe_nodes(sample_nodes, workers=3)] == sample_nodes


@pytest.mark.parametrize("workers,timeout", [(0, 5), (1, 0)])
def test_invalid_batch_options(workers, timeout):
    with pytest.raises(ValueError):
        probe_nodes([], workers=workers, timeout=timeout)


def test_connect_falls_back_within_deadline(monkeypatch):
    addresses = [
        (socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("::1", 443, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 443)),
    ]
    monkeypatch.setattr("socket.getaddrinfo", Mock(return_value=addresses))
    first, second = Mock(), Mock()
    first.connect.side_effect = ConnectionRefusedError()
    factory = Mock(side_effect=[first, second])
    monkeypatch.setattr("socket.socket", factory)
    assert _connect("example.com", 443, 5) is second
    first.close.assert_called_once()
    second.connect.assert_called_once_with(("127.0.0.1", 443))
    assert 0 < second.settimeout.call_args.args[0] <= 5


def test_dns_failure_propagates(monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", Mock(side_effect=socket.gaierror))
    with pytest.raises(socket.gaierror):
        _connect("invalid.example", 443, 5)


def test_dns_wait_has_a_deadline(monkeypatch):
    from queue import Empty

    queue = Mock()
    queue.get.side_effect = Empty
    monkeypatch.setattr("nodepilot.probe.Queue", Mock(return_value=queue))
    monkeypatch.setattr("nodepilot.probe.Thread", Mock())
    with pytest.raises(TimeoutError, match="DNS"):
        _connect("invalid.example", 443, 5)
    assert 0 < queue.get.call_args.kwargs["timeout"] <= 5
