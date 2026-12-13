"""Deterministic broker-protocol mocks; no NATS server or service starts."""

import asyncio
import copy
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from nats.errors import TimeoutError as NatsTimeout
from nats.js.errors import NotFoundError

from eventservices import broker
from eventservices.models import SUBJECTS, Created, canonical, make_event, order_id
from eventservices.store import Store


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    opened = []

    def make(role):
        result = Store(tmp_path / (role + ".db"), role)
        opened.append(result)
        return result

    yield make
    for result in opened:
        result.close()


def info():
    return {
        "version": "2.15.3",
        "server_name": "synthetic",
        "server_id": "synthetic-id",
        "jetstream": True,
    }


@pytest.mark.parametrize(
    "url,name",
    [
        ("nats://localhost:4222", "synthetic"),
        ("nats://0.0.0.0:4222", "synthetic"),
        ("nats://127.0.0.1:4222/", "synthetic"),
        ("nats://u:p@127.0.0.1:4222", "synthetic"),
        ("http://127.0.0.1:4222", "synthetic"),
        ("nats://127.0.0.1:0", "synthetic"),
        ("nats://127.0.0.1:4222?x=1", "synthetic"),
        ("nats://127.0.0.1:4222", "Bad Name"),
        ("nats://127.0.0.1:999999", "synthetic"),
        (None, "synthetic"),
    ],
)
def test_fixed_endpoint_rejects_alternatives(url, name):
    with pytest.raises(broker.BrokerError):
        broker.validate_endpoint(url, name)


@pytest.mark.parametrize(
    "field,value",
    [
        ("version", "2.15.4"),
        ("server_name", "other"),
        ("server_id", ""),
        ("jetstream", False),
    ],
)
def test_owned_broker_identity(field, value):
    with pytest.raises(broker.BrokerError):
        broker.identity(SimpleNamespace(_server_info=info() | {field: value}), "synthetic")


class ProtocolResources:
    def __init__(self):
        self.stream = None
        self.consumers = {}
        self.add_stream = AsyncMock(side_effect=self._add_stream)
        self.add_consumer = AsyncMock(side_effect=self._add_consumer)

    async def stream_info(self, _):
        if self.stream is None:
            raise NotFoundError
        return SimpleNamespace(config=self.stream)

    async def consumer_info(self, _, name, timeout):
        if name not in self.consumers:
            raise NotFoundError
        return SimpleNamespace(config=self.consumers[name])

    async def _add_stream(self, config):
        self.stream = copy.deepcopy(config)
        return SimpleNamespace(config=self.stream)

    async def _add_consumer(self, _, config, timeout):
        self.consumers[config.durable_name] = copy.deepcopy(config)
        return SimpleNamespace(config=config)


def test_resource_create_verify_never_rewrites():
    async def exercise():
        protocol = ProtocolResources()
        with pytest.raises(broker.BrokerError, match="unprovisioned"):
            await broker.resources(protocol)
        result = await broker.resources(protocol, create=True)
        assert result["stream"]["storage"] == "file"
        await broker.resources(protocol, create=True)
        assert protocol.add_stream.await_count == 1 and protocol.add_consumer.await_count == 2
        protocol.stream.max_msgs = 999
        with pytest.raises(broker.BrokerError, match="configuration"):
            await broker.resources(protocol, create=True)
        assert protocol.add_stream.await_count == 1

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "field,value",
    [
        ("ack_wait", 4.0),
        ("max_deliver", 0),
        ("ack_policy", "none"),
        ("deliver_subject", "push.subject"),
        ("filter_subjects", ["extra"]),
        ("mem_storage", True),
    ],
)
def test_consumer_configuration_mismatch(field, value):
    async def exercise():
        protocol = ProtocolResources()
        await broker.resources(protocol, create=True)
        setattr(protocol.consumers["inventory-v1"], field, value)
        with pytest.raises(broker.BrokerError, match="configuration"):
            await broker.resources(protocol)

    asyncio.run(exercise())


def test_publish_ack_boundary_and_ambiguous_failure(store):
    async def exercise():
        order = store("order")
        created = order.create({"idempotency_key": "publish", "sku": "widget-blue", "quantity": 2})
        worker = broker.Worker(order, "nats://127.0.0.1:4222", "synthetic")
        js = SimpleNamespace(publish=AsyncMock(side_effect=NatsTimeout))
        with pytest.raises(NatsTimeout):
            await worker._publish_one(js)
        assert order.stats()["outbox_pending"] == 1 and order.pending()["attempts"] == 1
        first_bytes = js.publish.await_args.args[1]
        js.publish.side_effect = None
        js.publish.return_value = SimpleNamespace(stream=broker.STREAM, seq=9)
        await worker._publish_one(js)
        assert js.publish.await_args.args[1] == first_bytes
        assert order.get_order(created["order_id"])["outbox_status"] == "published"
        await worker._publish_one(js)
        assert js.publish.await_count == 2

    asyncio.run(exercise())


def message(event, delivery=1, sequence=1):
    return SimpleNamespace(
        subject=SUBJECTS[event["event_type"]],
        data=canonical(event).encode(),
        metadata=SimpleNamespace(sequence=SimpleNamespace(stream=sequence), num_delivered=delivery),
        ack_sync=AsyncMock(),
        nak=AsyncMock(),
    )


def test_commit_precedes_ack_and_redelivery_preserves_effect(store):
    async def exercise():
        inventory = store("inventory")
        event = make_event(
            "order.created", order_id("lost-ack"), Created(sku="widget-blue", quantity=2)
        )
        worker = broker.Worker(inventory, "nats://127.0.0.1:4222", "synthetic")
        first = message(event)

        async def lost_ack(**_):
            assert inventory.reservation(event["order_id"])["outcome"] == "reserved"
            assert inventory.stats()["stock"]["widget-blue"] == 3
            raise NatsTimeout

        first.ack_sync.side_effect = lost_ack
        subscription = SimpleNamespace(fetch=AsyncMock(return_value=[first]))
        with pytest.raises(NatsTimeout):
            await worker._consume_one(subscription)
        second = message(event, delivery=2)
        subscription.fetch.return_value = [second]
        await worker._consume_one(subscription)
        second.ack_sync.assert_awaited_once()
        assert inventory.stats()["stock"]["widget-blue"] == 3
        assert inventory.stats()["reservation_count"] == 1
        assert inventory.inbox_entry(event["event_id"])["last_num_delivered"] == 2

    asyncio.run(exercise())


def test_gate_release_eof_timeout_and_owned_fd_cleanup(monkeypatch, capsys):
    async def exercise():
        for outcome in ("release", "eof", "timeout"):
            read_fd, write_fd = os.pipe()
            gate = broker.CommitGate(read_fd)
            try:
                if outcome == "release":
                    os.write(write_fd, b"x")
                elif outcome == "eof":
                    os.close(write_fd)
                    write_fd = None
                else:
                    monkeypatch.setattr(broker, "GATE_TIMEOUT", 0.01)
                if outcome == "release":
                    await gate.wait("synthetic", 1, 1)
                    await gate.wait("synthetic", 1, 1)
                else:
                    with pytest.raises(broker.BrokerError, match="commit_gate_"):
                        await gate.wait("synthetic", 1, 1)
                assert gate.fd is None and gate.used
            finally:
                gate.close()
                if write_fd is not None:
                    os.close(write_fd)

    asyncio.run(exercise())
    assert capsys.readouterr().out.count("consumer_committed_before_ack") == 3


def test_connect_failure_closes_client_without_ambient_retry(monkeypatch):
    async def exercise():
        client = SimpleNamespace(connect=AsyncMock(side_effect=NatsTimeout), close=AsyncMock())
        monkeypatch.setattr(broker, "Client", lambda: client)
        with pytest.raises(NatsTimeout):
            await broker.connect("nats://127.0.0.1:4222", "synthetic", "order")
        client.close.assert_awaited_once()
        arguments = client.connect.await_args.kwargs
        assert arguments["allow_reconnect"] is False and arguments["pending_size"] == 65536

    asyncio.run(exercise())


def test_worker_cancel_closes_connection_and_preserves_pending(store, monkeypatch):
    async def exercise():
        order = store("order")
        client = SimpleNamespace(
            _server_info=info(),
            is_connected=True,
            close=AsyncMock(),
            jetstream=lambda **_: object(),
        )
        monkeypatch.setattr(broker, "connect", AsyncMock(return_value=client))
        monkeypatch.setattr(broker, "resources", AsyncMock())
        worker = broker.Worker(order, "nats://127.0.0.1:4222", "synthetic")
        started = asyncio.Event()

        async def publish(_):
            started.set()

        monkeypatch.setattr(worker, "_publish_one", publish)
        task = asyncio.create_task(worker.run())
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        client.close.assert_awaited_once()
        assert worker.client is None

    asyncio.run(exercise())


def test_retry_exhaustion_is_durable_before_ack(store, monkeypatch):
    from eventservices.store import StoreError

    async def exercise():
        inventory = store("inventory")
        worker = broker.Worker(inventory, "nats://127.0.0.1:4222", "synthetic")
        event = make_event(
            "order.created", order_id("retry"), Created(sku="widget-blue", quantity=2)
        )
        monkeypatch.setattr(
            inventory,
            "consume",
            lambda *_: (_ for _ in ()).throw(StoreError("storage_unavailable")),
        )
        first = message(event, delivery=1)
        subscription = SimpleNamespace(fetch=AsyncMock(return_value=[first]))
        await worker._consume_one(subscription)
        first.nak.assert_awaited_once_with(delay=0.25)
        first.ack_sync.assert_not_awaited()
        last = message(event, delivery=5)

        async def verify_commit(**_):
            assert inventory.quarantined()["entries"][0]["reason"] == "retry_exhausted"

        last.ack_sync.side_effect = verify_commit
        subscription.fetch.return_value = [last]
        await worker._consume_one(subscription)
        last.ack_sync.assert_awaited_once()
        assert inventory.stats()["stock"]["widget-blue"] == 5

    asyncio.run(exercise())


def test_gate_failure_never_acknowledges_committed_message(store, monkeypatch):
    async def exercise():
        inventory = store("inventory")
        worker = broker.Worker(inventory, "nats://127.0.0.1:4222", "synthetic")
        event = make_event(
            "order.created", order_id("gate"), Created(sku="widget-blue", quantity=2)
        )
        pending = message(event)
        monkeypatch.setattr(
            worker.gate, "wait", AsyncMock(side_effect=broker.BrokerError("commit_gate_eof"))
        )
        with pytest.raises(broker.BrokerError):
            await worker._consume_one(SimpleNamespace(fetch=AsyncMock(return_value=[pending])))
        pending.ack_sync.assert_not_awaited()
        assert inventory.stats()["stock"]["widget-blue"] == 3

    asyncio.run(exercise())
