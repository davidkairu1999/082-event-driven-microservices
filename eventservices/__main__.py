"""Explicit local service and broker-resource commands."""

import argparse
import asyncio
import json
import os
import socket

import uvicorn

from .api import create_app
from .broker import BrokerError, provision, validate_endpoint
from .store import StoreError


def bounded_port(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("port must be1..65535")
    return number


def descriptor(value):
    number = int(value)
    if number < 3:
        raise argparse.ArgumentTypeError("inherited descriptor must be>=3")
    return number


def validate_listener(fd):
    """Inspect a duplicated descriptor; never close the caller's owned socket."""
    duplicate = None
    try:
        duplicate = os.dup(fd)
        with socket.socket(fileno=duplicate) as listener:
            duplicate = None
            address = listener.getsockname()
            if (
                listener.family != socket.AF_INET
                or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
                or address[0] != "127.0.0.1"
                or address[1] == 0
            ):
                raise BrokerError("invalid_listener")
            # listen() is portable on a prebound owned socket (including macOS).
            listener.listen(32)
    except (OSError, ValueError, TypeError) as exc:
        raise BrokerError("invalid_listener") from exc
    finally:
        if duplicate is not None:
            os.close(duplicate)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("provision", help="Create or verify the fixed JetStream resources")
    serve = commands.add_parser("serve", help="Run one independent service")
    for command in (setup, serve):
        command.add_argument("--broker-url", required=True)
        command.add_argument("--broker-name", required=True)
    serve.add_argument("--role", choices=("order", "inventory", "projection"), required=True)
    serve.add_argument("--database", required=True)
    serve.add_argument("--host", choices=("127.0.0.1",), default="127.0.0.1")
    binding = serve.add_mutually_exclusive_group(required=True)
    binding.add_argument("--port", type=bounded_port)
    binding.add_argument("--fd", type=descriptor)
    serve.add_argument("--commit-gate-fd", type=descriptor)
    args = parser.parse_args()
    try:
        validate_endpoint(args.broker_url, args.broker_name)
        if args.command == "provision":
            print(json.dumps(asyncio.run(provision(args.broker_url, args.broker_name)), indent=2))
        else:
            if args.fd is not None:
                validate_listener(args.fd)
            app = create_app(
                args.database, args.role, args.broker_url, args.broker_name, args.commit_gate_fd
            )
            uvicorn.run(
                app,
                host=args.host,
                port=args.port or 0,
                fd=args.fd,
                loop="asyncio",
                http="h11",
                ws="none",
                workers=1,
                access_log=False,
                log_level="warning",
                timeout_graceful_shutdown=3,
                limit_concurrency=16,
                timeout_keep_alive=2,
                backlog=32,
            )
    except (BrokerError, StoreError) as error:
        parser.exit(1, json.dumps({"status": "FAIL", "error": {"code": error.code}}) + "\n")


if __name__ == "__main__":
    main()
