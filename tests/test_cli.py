"""CLI validation tests use only owned descriptors and mocked server startup."""

import socket
import sys
from unittest.mock import Mock

import pytest

from eventservices import __main__ as cli
from eventservices.broker import BrokerError


def test_listener_requires_owned_loopback_stream():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        cli.validate_listener(listener.fileno())
        assert listener.getsockname()[1] > 0
    with socket.socket() as listener:
        listener.bind(("0.0.0.0", 0))
        with pytest.raises(BrokerError):
            cli.validate_listener(listener.fileno())
    with socket.socket(type=socket.SOCK_DGRAM) as listener:
        listener.bind(("127.0.0.1", 0))
        with pytest.raises(BrokerError):
            cli.validate_listener(listener.fileno())
    with pytest.raises(BrokerError):
        cli.validate_listener(-1)


def test_cli_never_starts_with_nonloopback_or_invalid_port(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "eventservices",
            "serve",
            "--role",
            "order",
            "--database",
            "unused.db",
            "--broker-url",
            "nats://127.0.0.1:4222",
            "--broker-name",
            "synthetic",
            "--port",
            "0",
        ],
    )
    called = Mock()
    monkeypatch.setattr(cli.uvicorn, "run", called)
    with pytest.raises(SystemExit) as error:
        cli.main()
    assert error.value.code == 2
    called.assert_not_called()


def test_cli_server_options_without_starting_service(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "eventservices",
            "serve",
            "--role",
            "order",
            "--database",
            "unused.db",
            "--broker-url",
            "nats://127.0.0.1:4222",
            "--broker-name",
            "synthetic",
            "--port",
            "12345",
        ],
    )
    called = Mock()
    monkeypatch.setattr(cli.uvicorn, "run", called)
    cli.main()
    options = called.call_args.kwargs
    assert options["ws"] == "none" and options["workers"] == 1
    assert options["timeout_keep_alive"] == 2 and options["backlog"] == 32
