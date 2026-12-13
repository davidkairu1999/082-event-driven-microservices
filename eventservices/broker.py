"""Pinned JetStream adapter with explicit publication and consumer commit boundaries."""

import asyncio
import contextlib
import json
import os
import re
import stat
from urllib.parse import urlsplit

from nats.aio.client import Client
from nats.errors import Error as NatsError
from nats.js.api import (
    AckPolicy,
    ConsumerConfig,
    DeliverPolicy,
    DiscardPolicy,
    RetentionPolicy,
    StorageType,
    StreamConfig,
)
from nats.js.errors import NotFoundError

from .models import SUBJECTS
from .store import StoreError

STREAM = "P100082_EVENTS"
VERSION = "2.15.3"
GATE_TIMEOUT = 8.0
DURABLES = {"inventory": "inventory-v1", "projection": "projection-v1"}


class BrokerError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def validate_endpoint(url, name):
    try:
        parsed = urlsplit(url)
        if (
            not isinstance(url, str)
            or len(url) > 100
            or parsed.scheme != "nats"
            or parsed.hostname != "127.0.0.1"
            or parsed.port is None
            or not 1 <= parsed.port <= 65535
            or parsed.username
            or parsed.password
            or parsed.path
            or parsed.query
            or parsed.fragment
            or url != f"nats://127.0.0.1:{parsed.port}"
            or not isinstance(name, str)
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", name)
        ):
            raise ValueError
    except (ValueError, TypeError, AttributeError) as exc:
        raise BrokerError("invalid_endpoint") from exc
    return url


def identity(client, expected_name):
    # nats-py2.17.0 has no public server-name/ID accessor; this tiny pinned
    # compatibility boundary reads its INFO metadata and is independently tested.
    info = client._server_info
    if (
        info.get("version") != VERSION
        or info.get("server_name") != expected_name
        or info.get("jetstream") is not True
        or not isinstance(info.get("server_id"), str)
        or not 1 <= len(info["server_id"]) <= 128
    ):
        raise BrokerError("broker_identity_mismatch")
    return {key: info[key] for key in ("version", "server_name", "server_id", "jetstream")}


async def connect(url, name, role):
    validate_endpoint(url, name)
    client = Client()

    async def ignored_error(_error):
        # Network failures are reported as bounded worker_error codes by the owner.
        return None

    try:
        async with asyncio.timeout(2):
            await client.connect(
                servers=[url],
                name=f"project100-082-{role}",
                allow_reconnect=False,
                connect_timeout=0.5,
                max_reconnect_attempts=1,
                reconnect_time_wait=0.1,
                ping_interval=1,
                max_outstanding_pings=2,
                pending_size=65536,
                flusher_queue_size=16,
                flush_timeout=0.5,
                error_cb=ignored_error,
            )
        identity(client, name)
        return client
    except BaseException:
        with contextlib.suppress(Exception):
            async with asyncio.timeout(1):
                await client.close()
        raise


def stream_config():
    return StreamConfig(
        name=STREAM,
        subjects=list(SUBJECTS.values()),
        storage=StorageType.FILE,
        retention=RetentionPolicy.LIMITS,
        discard=DiscardPolicy.NEW,
        max_consumers=4,
        max_msgs=1000,
        max_bytes=8_388_608,
        max_msg_size=8192,
        num_replicas=1,
        max_age=0,
        no_ack=False,
    )


def consumer_config(role):
    return ConsumerConfig(
        durable_name=DURABLES[role],
        deliver_policy=DeliverPolicy.ALL,
        ack_policy=AckPolicy.EXPLICIT,
        ack_wait=5.0,
        max_deliver=5,
        max_ack_pending=1,
        max_waiting=4,
        filter_subject=SUBJECTS["order.created"] if role == "inventory" else "p100082.>",
        mem_storage=False,
        num_replicas=1,
    )


async def resources(js, create=False):
    desired = stream_config()
    try:
        stream = await js.stream_info(STREAM)
    except NotFoundError:
        if not create:
            raise BrokerError("unprovisioned") from None
        stream = await js.add_stream(config=desired)
    keys = (
        "name",
        "storage",
        "retention",
        "discard",
        "max_consumers",
        "max_msgs",
        "max_bytes",
        "max_msg_size",
        "num_replicas",
        "max_age",
        "no_ack",
    )
    if sorted(stream.config.subjects or []) != sorted(desired.subjects) or any(
        getattr(stream.config, k) != getattr(desired, k) for k in keys
    ):
        raise BrokerError("stream_configuration_mismatch")
    if (
        stream.config.sources
        or stream.config.mirror
        or stream.config.subject_transform
        or stream.config.sealed
    ):
        raise BrokerError("stream_configuration_mismatch")
    configurations = {}
    for role, durable in DURABLES.items():
        expected = consumer_config(role)
        try:
            consumer = await js.consumer_info(STREAM, durable, timeout=0.5)
        except NotFoundError:
            if not create:
                raise BrokerError("unprovisioned") from None
            consumer = await js.add_consumer(STREAM, config=expected, timeout=0.5)
        fields = (
            "durable_name",
            "deliver_policy",
            "ack_policy",
            "ack_wait",
            "max_deliver",
            "max_ack_pending",
            "max_waiting",
            "filter_subject",
        )
        if any(getattr(consumer.config, k) != getattr(expected, k) for k in fields):
            raise BrokerError("consumer_configuration_mismatch")
        if (
            consumer.config.deliver_subject
            or consumer.config.filter_subjects
            or consumer.config.backoff
            or consumer.config.mem_storage
        ):
            raise BrokerError("consumer_configuration_mismatch")
        configurations[role] = consumer.config.as_dict()
    return {"stream": stream.config.as_dict(), "consumers": configurations}


async def provision(url, name):
    client = await connect(url, name, "provision")
    try:
        async with asyncio.timeout(5):
            observed = await resources(client.jetstream(timeout=0.5), create=True)
        return {"status": "PASS", "broker": identity(client, name), **observed}
    finally:
        async with asyncio.timeout(1):
            await client.close()


class CommitGate:
    """An inherited pipe controls one synthetic commit/ACK interruption."""

    def __init__(self, fd=None):
        self.fd = fd
        self.used = False
        if fd is not None and (
            type(fd) is not int or fd < 3 or not stat.S_ISFIFO(os.fstat(fd).st_mode)
        ):
            raise BrokerError("invalid_commit_gate")

    async def wait(self, event_id, sequence, delivered):
        if self.fd is None or self.used:
            return
        self.used = True
        print(
            json.dumps(
                {
                    "event": "consumer_committed_before_ack",
                    "service": "inventory",
                    "pid": os.getpid(),
                    "event_id": event_id,
                    "stream_sequence": sequence,
                    "num_delivered": delivered,
                }
            ),
            flush=True,
        )
        loop = asyncio.get_running_loop()
        ready = loop.create_future()
        descriptor = self.fd

        def readable():
            if ready.done():
                return
            try:
                value = os.read(descriptor, 1)
                if value:
                    ready.set_result(None)
                else:
                    ready.set_exception(BrokerError("commit_gate_eof"))
            except OSError:
                ready.set_exception(BrokerError("commit_gate_failure"))

        loop.add_reader(descriptor, readable)
        try:
            async with asyncio.timeout(GATE_TIMEOUT):
                await ready
        except TimeoutError as exc:
            raise BrokerError("commit_gate_timeout") from exc
        finally:
            loop.remove_reader(descriptor)
            self.close()

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


class Worker:
    def __init__(self, store, url, name, gate_fd=None):
        validate_endpoint(url, name)
        if gate_fd is not None and store.role != "inventory":
            raise BrokerError("invalid_commit_gate")
        self.store, self.url, self.name = store, url, name
        self.gate = CommitGate(gate_fd)
        self.client = None
        self.broker_server_id = None
        self.worker_error = None

    @property
    def connected(self):
        return self.client is not None and self.client.is_connected

    async def _publish_one(self, js):
        row = self.store.pending()
        if row is None:
            return
        try:
            acknowledgment = await js.publish(row["subject"], row["body"].encode(), timeout=0.5)
            if (
                acknowledgment.stream != STREAM
                or type(acknowledgment.seq) is not int
                or acknowledgment.seq < 1
            ):
                raise BrokerError("invalid_publication_ack")
            self.store.published(row["event_id"], acknowledgment.seq)
        except (NatsError, TimeoutError, OSError):
            self.store.publish_failed(row["event_id"])
            raise

    async def _consume_one(self, subscription):
        try:
            messages = await subscription.fetch(batch=1, timeout=0.5)
        except TimeoutError:
            return
        for message in messages:
            metadata = message.metadata
            sequence = metadata.sequence.stream
            delivered = metadata.num_delivered
            try:
                outcome = self.store.consume(message.subject, message.data, sequence, delivered)
            except StoreError as error:
                if error.code == "capacity":
                    raise BrokerError("storage_capacity_blocked") from error
                if delivered >= 5:
                    self.store.quarantine("retry_exhausted", message.data, sequence)
                    await message.ack_sync(timeout=0.5)
                else:
                    await message.nak(delay=0.25)
                continue
            if self.store.role == "inventory" and outcome["new_effect"]:
                await self.gate.wait(outcome["event_id"], sequence, delivered)
            await message.ack_sync(timeout=0.5)

    async def run(self):
        try:
            while True:
                try:
                    self.client = await connect(self.url, self.name, self.store.role)
                    self.broker_server_id = identity(self.client, self.name)["server_id"]
                    js = self.client.jetstream(timeout=0.5)
                    await resources(js)
                    subscription = None
                    if self.store.role in DURABLES:
                        subscription = await js.pull_subscribe_bind(
                            stream=STREAM,
                            durable=DURABLES[self.store.role],
                            pending_msgs_limit=4,
                            pending_bytes_limit=32768,
                        )
                    self.worker_error = None
                    while self.client.is_connected:
                        if self.store.role in ("order", "inventory"):
                            await self._publish_one(js)
                        if subscription is not None:
                            await self._consume_one(subscription)
                        else:
                            await asyncio.sleep(0.05)
                    self.worker_error = "broker_disconnected"
                except BrokerError as exc:
                    self.worker_error = exc.code
                    return
                except StoreError as exc:
                    self.worker_error = exc.code
                    return
                except (NatsError, TimeoutError, OSError):
                    self.worker_error = "broker_unavailable"
                finally:
                    if self.client is not None:
                        async with asyncio.timeout(1):
                            await self.client.close()
                        self.client = None
                await asyncio.sleep(0.25)
        finally:
            self.gate.close()
