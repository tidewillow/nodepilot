"""Offline fixtures and guards against accidental outbound test traffic."""

from pathlib import Path

import pytest

from nodepilot.subscription import parse_subscription


@pytest.fixture(autouse=True)
def forbid_network(monkeypatch):
    """Every unit test must mock DNS, sockets, and HTTP explicitly."""
    def blocked(*args, **kwargs):
        raise AssertionError("Network access is forbidden in unit tests")

    monkeypatch.setattr("socket.getaddrinfo", blocked)
    monkeypatch.setattr("socket.socket", blocked)
    monkeypatch.setattr("requests.sessions.Session.request", blocked)


@pytest.fixture
def fixture_dir():
    return Path(__file__).parent / "fixtures"


@pytest.fixture
def sample_nodes(fixture_dir):
    return parse_subscription((fixture_dir / "subscription.txt").read_text()).nodes
