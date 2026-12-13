"""Real NATS, three independent services, durable redelivery and outage recovery."""

import asyncio
import hashlib
import json
import os
import platform
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import httpx
import nats


def output_path(path: Path, root: Path, *, directory=False):
    if path.is_symlink() or path.resolve() != path or not path.is_relative_to(root):
        raise RuntimeError("redirected demonstration output")
    if path.exists():
        info = path.stat()
        if directory:
            if not stat.S_ISDIR(info.st_mode):
                raise RuntimeError("demonstration output directory has wrong type")
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise RuntimeError("demonstration output must be a single-link regular file")
    return path


def wait_for(predicate, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.025)
    raise AssertionError("bounded condition deadline exceeded")


def request(client, method, path, body=None, status=200):
    response = client.request(method, path, json=body)
    assert response.status_code == status, (method, path, response.status_code, response.text[:300])
    return response.json() if response.content else None


class Lab:
    def __init__(self, work):
        self.work = work
        self.children = []
        self.logs = []
        self.gates = {}
        self.ports = set()
        self.process_evidence = []
        self.broker_name = "p100082-" + uuid.uuid4().hex[:12]
        self.broker_port = None
        self.urls = {}
        self.services = {}
        self.generations = {}

    def start(self, name, arguments, descriptors=()):
        log = (self.work / f"{name}.jsonl").open("w")
        self.logs.append(log)
        child = subprocess.Popen(
            arguments, cwd=self.work, stdout=log, stderr=log, pass_fds=descriptors
        )
        self.children.append(child)
        self.process_evidence.append({"role": name, "pid": child.pid})
        return child

    def command(self, name, arguments, seconds=15):
        child = self.start(name, arguments)
        assert child.wait(seconds) == 0, f"{name} failed; owned log retained"
        content = (self.work / f"{name}.jsonl").read_bytes()
        assert len(content) <= 4000000
        return content.decode()

    def broker(self, binary, generation):
        if self.broker_port is None:
            with socket.socket() as reserve:
                reserve.bind(("127.0.0.1", 0))
                self.broker_port = reserve.getsockname()[1]
            self.ports.add(self.broker_port)
            config = (
                f'server_name: "{self.broker_name}"\nhost: "127.0.0.1"\nport: {self.broker_port}\n'
                "max_connections: 16\nmax_payload: 16384\n"
                "jetstream {\n"
                f'  store_dir: "{self.work / "jetstream"}"\n'
                "  max_memory_store: 33554432\n  max_file_store: 67108864\n"
                "  sync_interval: always\n}\n"
            )
            (self.work / "broker.conf").write_text(config)
        child = self.start(f"broker-{generation}", [binary, "-c", str(self.work / "broker.conf")])

        def ready():
            if child.poll() is not None:
                raise AssertionError("owned broker exited before readiness")
            try:
                with socket.create_connection(
                    ("127.0.0.1", self.broker_port), timeout=0.3
                ) as stream:
                    data = bytearray()
                    while not data.endswith(b"\r\n"):
                        piece = stream.recv(4096)
                        if not piece or len(data) + len(piece) > 16384:
                            return None
                        data.extend(piece)
                assert data.startswith(b"INFO ")
                info = json.loads(bytes(data)[5:])
                assert info["server_name"] == self.broker_name
                assert info["version"] == "2.15.3" and info["jetstream"] is True
                return info
            except (OSError, json.JSONDecodeError):
                return None

        info = wait_for(ready, 15)
        self.broker_url = f"nats://127.0.0.1:{self.broker_port}"
        return child, info

    def service(self, role, gated=False):
        generation = self.generations.get(role, 0) + 1
        self.generations[role] = generation
        name = f"{role}-{generation}"
        port = int(self.urls[role].rsplit(":", 1)[1]) if role in self.urls else 0
        endpoint = socket.socket()
        endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        endpoint.bind(("127.0.0.1", port))
        endpoint.listen(32)
        port = endpoint.getsockname()[1]
        self.ports.add(port)
        self.urls[role] = f"http://127.0.0.1:{port}"
        descriptors = [endpoint.fileno()]
        arguments = [
            sys.executable,
            "-I",
            "-m",
            "eventservices",
            "serve",
            "--role",
            role,
            "--database",
            str(self.work / f"{role}.sqlite"),
            "--broker-url",
            self.broker_url,
            "--broker-name",
            self.broker_name,
            "--fd",
            str(endpoint.fileno()),
        ]
        if gated:
            read_fd, write_fd = os.pipe()
            descriptors.append(read_fd)
            arguments += ["--commit-gate-fd", str(read_fd)]
        try:
            child = self.start(name, arguments, tuple(descriptors))
        finally:
            endpoint.close()
            if gated:
                os.close(read_fd)
        if gated:
            self.gates[child.pid] = write_fd
        self.services[role] = child

        def ready():
            if child.poll() is not None:
                raise AssertionError(f"{role} exited before readiness")
            try:
                health = self.http(role, "GET", "/health")
                assert health["pid"] == child.pid and health["database_ready"]
                return health if health["broker_connected"] else None
            except httpx.HTTPError:
                return None

        health = wait_for(ready, 12)
        return child, name, health

    def http(self, role, method, path, body=None, status=200):
        with httpx.Client(base_url=self.urls[role], trust_env=False, timeout=2) as client:
            return request(client, method, path, body, status)

    def event(self, name, event_name, seconds=6):
        def found():
            for line in (self.work / f"{name}.jsonl").read_text().splitlines():
                try:
                    record = json.loads(line)
                    if isinstance(record, dict) and record.get("event") == event_name:
                        return record
                except json.JSONDecodeError:
                    continue
            return None

        return wait_for(found, seconds)

    @staticmethod
    def stop(child):
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(3)
        assert child.poll() is not None

    def crash(self, child):
        assert child.poll() is None
        child.kill()
        child.wait(3)
        if child.pid in self.gates:
            os.close(self.gates.pop(child.pid))

    def close(self):
        errors = []
        for child in reversed(self.children):
            try:
                self.stop(child)
            except Exception as error:
                errors.append(type(error).__name__)
        for pid, descriptor in list(self.gates.items()):
            try:
                os.close(descriptor)
                del self.gates[pid]
            except OSError as error:
                errors.append(type(error).__name__)
        for log in self.logs:
            log.close()
        closed = True
        for port in self.ports:
            with socket.socket() as probe:
                probe.settimeout(0.2)
                closed &= probe.connect_ex(("127.0.0.1", port)) != 0
        return {
            "owned_processes_exited": all(child.poll() is not None for child in self.children),
            "owned_listeners_closed": closed,
            "owned_gate_descriptors_closed": not self.gates,
            "all_cleanup_attempts_succeeded": not errors,
        }


async def transport(lab, *, subject=None, payload=None):
    async with asyncio.timeout(4):
        connection = await nats.connect(lab.broker_url, connect_timeout=0.5, allow_reconnect=False)
        try:
            assert connection._server_info["server_name"] == lab.broker_name
            jetstream = connection.jetstream(timeout=1)
            if subject is not None:
                acknowledgement = await jetstream.publish(subject, payload, timeout=1)
                assert acknowledgement.stream == "P100082_EVENTS"
                return {"stream": acknowledgement.stream, "sequence": acknowledgement.seq}
            stream = await jetstream.stream_info("P100082_EVENTS")
            assert stream.config.storage == "file"
            assert stream.config.discard == "new"
            assert stream.config.num_replicas == 1 and stream.config.max_msgs == 1000
            assert stream.config.max_bytes == 8388608 and stream.config.max_msg_size == 8192
            consumers = {}
            for name in ["inventory-v1", "projection-v1"]:
                consumer = await jetstream.consumer_info("P100082_EVENTS", name, timeout=1)
                assert consumer.config.ack_policy == "explicit"
                assert consumer.config.max_deliver == 5 and consumer.config.max_ack_pending == 1
                assert consumer.config.ack_wait == 5
                consumers[name] = {
                    "pending": consumer.num_pending,
                    "ack_pending": consumer.num_ack_pending,
                    "delivered_stream_sequence": consumer.delivered.stream_seq,
                }
            return {
                "messages": stream.state.messages,
                "last_sequence": stream.state.last_seq,
                "file_storage": True,
                "replicas": 1,
                "discard_new": True,
                "consumers": consumers,
            }
        finally:
            await connection.close()


def exercise(lab, result):
    manifest = os.environ.get("PROJECT100_BROKER_PROVENANCE")
    if not manifest:
        raise RuntimeError(
            "Build and audit the pinned broker first; set PROJECT100_BROKER_PROVENANCE."
        )
    helper = Path(__file__).resolve().with_name("build_broker.py")
    provenance = json.loads(
        lab.command(
            "verify-broker-artifact",
            [sys.executable, "-I", str(helper), "--verify-provenance", manifest],
        )
    )
    binary = provenance["binary"]
    assert hashlib.sha256(Path(binary).read_bytes()).hexdigest() == provenance["binary_sha256"]
    version = lab.command("broker-version", [binary, "--version"]).strip()
    assert version == "nats-server: v2.15.3"
    broker, initial_info = lab.broker(binary, 1)
    provision = json.loads(
        lab.command(
            "provision",
            [
                sys.executable,
                "-I",
                "-m",
                "eventservices",
                "provision",
                "--broker-url",
                lab.broker_url,
                "--broker-name",
                lab.broker_name,
            ],
        )
    )
    checks = {}
    result.update(
        {
            "checks": checks,
            "runtime_kind": "native NATS and three independent HTTP service processes",
            "broker_provenance": provenance,
            "broker_version_output": version,
            "provision": provision,
            "initial_broker_info": initial_info,
        }
    )
    lab.service("order")
    lab.service("projection")
    inventory, inventory_log, _ = lab.service("inventory", gated=True)
    assert len({child.pid for child in lab.services.values()}) == 3
    checks["three_independent_services_and_owned_broker"] = True

    first_request = {"idempotency_key": "blue-first", "sku": "widget-blue", "quantity": 2}
    first = lab.http("order", "POST", "/orders", first_request, 201)
    order_id = first["order_id"]
    event = lab.event(inventory_log, "consumer_committed_before_ack")
    assert event["event_id"] == first["event_id"]
    assert lab.http("inventory", "GET", "/stock")["stock"]["widget-blue"] == 3
    assert lab.http("inventory", "GET", f"/reservations/{order_id}")["outcome"] == "reserved"
    lab.crash(inventory)
    restarted_inventory, _, _ = lab.service("inventory")
    assert restarted_inventory.pid != inventory.pid

    def redelivered():
        inbox = lab.http("inventory", "GET", f"/inbox/{first['event_id']}")
        return inbox if inbox["delivery_count"] >= 2 and inbox["last_num_delivered"] >= 2 else None

    result["real_redelivery"] = wait_for(redelivered, 12)
    assert lab.http("inventory", "GET", "/stock")["stock"]["widget-blue"] == 3
    checks["consumer_commit_before_ack_interruption_and_actual_redelivery"] = True

    def projection_status(identifier, status):
        def observed():
            with httpx.Client(
                base_url=lab.urls["projection"], trust_env=False, timeout=2
            ) as client:
                response = client.get(f"/orders/{identifier}")
                if response.status_code == 404:
                    return None
                assert response.status_code == 200
                value = response.json()
                return value if value["status"] == status else None

        return wait_for(observed, 12)

    projection_status(order_id, "reserved")
    created = lab.http("order", "GET", f"/orders/{order_id}")["created_event"]

    def encode(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()

    before_duplicate = lab.http("inventory", "GET", "/stats")["duplicate_deliveries"]
    published = [
        asyncio.run(transport(lab, subject="p100082.order.created", payload=encode(created)))
    ]
    wait_for(
        lambda: lab.http("inventory", "GET", "/stats")["duplicate_deliveries"] > before_duplicate, 6
    )
    conflict = json.loads(json.dumps(created))
    conflict["data"]["quantity"] = 1
    published.append(
        asyncio.run(transport(lab, subject="p100082.order.created", payload=encode(conflict)))
    )
    unsupported = json.loads(json.dumps(created))
    unsupported["schema_version"] = 2
    published.append(
        asyncio.run(transport(lab, subject="p100082.order.created", payload=encode(unsupported)))
    )
    published.append(
        asyncio.run(transport(lab, subject="p100082.order.created", payload=b'{"broken":'))
    )
    for role in ["inventory", "projection"]:
        wait_for(lambda role=role: lab.http(role, "GET", "/stats")["quarantine_count"] >= 3, 8)
        assert lab.http(role, "GET", "/stats")["conflict_count"] >= 1
    assert lab.http("inventory", "GET", "/stock")["stock"]["widget-blue"] == 3
    assert lab.http("inventory", "GET", "/stats")["reservation_count"] == 1
    result["injected_publications"] = published
    result["quarantine"] = {
        role: lab.http(role, "GET", "/quarantine") for role in ["inventory", "projection"]
    }
    checks["real_duplicate_conflict_invalid_and_schema_version_quarantine"] = True

    rejected = lab.http(
        "order",
        "POST",
        "/orders",
        {"idempotency_key": "green-too-large", "sku": "widget-green", "quantity": 4},
        201,
    )
    projection_status(rejected["order_id"], "rejected")
    assert lab.http("inventory", "GET", "/stock")["stock"]["widget-green"] == 3
    checks["actual_insufficient_inventory_outcome_and_projection"] = True

    before_outage = asyncio.run(transport(lab))
    lab.stop(broker)
    for role in ["order", "inventory", "projection"]:
        wait_for(lambda role=role: lab.http(role, "GET", "/health")["broker_connected"] is False, 8)
    offline = lab.http(
        "order",
        "POST",
        "/orders",
        {"idempotency_key": "blue-offline", "sku": "widget-blue", "quantity": 1},
        201,
    )
    assert lab.http("order", "GET", f"/orders/{offline['order_id']}")["outbox_status"] == "pending"
    lab.http("projection", "GET", f"/orders/{offline['order_id']}", status=404)
    broker2, recovered_info = lab.broker(binary, 2)
    assert broker2.pid != broker.pid
    projection_status(offline["order_id"], "reserved")
    wait_for(
        lambda: (
            lab.http("order", "GET", f"/orders/{offline['order_id']}")["outbox_status"]
            == "published"
        ),
        8,
    )
    assert lab.http("inventory", "GET", "/stock")["stock"] == {"widget-blue": 2, "widget-green": 3}
    after_outage = asyncio.run(transport(lab))
    assert after_outage["last_sequence"] > before_outage["last_sequence"]
    result["broker_outage"] = {
        "before": before_outage,
        "after": after_outage,
        "recovered_info": recovered_info,
        "offline_order_id": offline["order_id"],
        "pending_outbox_observed": True,
    }
    checks["actual_broker_outage_pending_outbox_and_persistent_store_recovery"] = True

    ids = [order_id, rejected["order_id"], offline["order_id"]]
    expected = {
        identifier: lab.http("projection", "GET", f"/orders/{identifier}") for identifier in ids
    }
    consumer_snapshot = {
        role: {
            "quarantine": lab.http(role, "GET", "/quarantine"),
            "inbox": lab.http(role, "GET", f"/inbox/{first['event_id']}"),
        }
        for role in ["inventory", "projection"]
    }
    for role in ["order", "inventory", "projection"]:
        lab.stop(lab.services[role])
    for role in ["order", "inventory", "projection"]:
        lab.service(role)
    for role, previous in consumer_snapshot.items():
        assert lab.http(role, "GET", "/quarantine") == previous["quarantine"]
        current = lab.http(role, "GET", f"/inbox/{first['event_id']}")
        assert current["payload_sha256"] == previous["inbox"]["payload_sha256"]
        assert current["delivery_count"] >= previous["inbox"]["delivery_count"]
    result["consumer_restart_snapshot"] = consumer_snapshot
    for identifier, expected_value in expected.items():
        assert lab.http("projection", "GET", f"/orders/{identifier}") == expected_value
    assert lab.http("inventory", "GET", "/stock")["stock"] == {"widget-blue": 2, "widget-green": 3}
    replay = lab.http("order", "POST", "/orders", first_request)
    assert replay["replayed"] and replay["order_id"] == order_id
    lab.http("order", "POST", "/orders", first_request | {"quantity": 1}, 409)
    result["final_stats"] = {
        role: lab.http(role, "GET", "/stats") for role in ["order", "inventory", "projection"]
    }
    assert result["final_stats"]["order"]["order_count"] == 3
    assert result["final_stats"]["inventory"]["reservation_count"] == 3
    assert result["final_stats"]["projection"]["projection_count"] == 3
    result["final_broker"] = asyncio.run(transport(lab))
    for role in ["order", "inventory", "projection"]:
        lab.stop(lab.services[role])
    result["database_files"] = {
        role: {
            "bytes": (lab.work / f"{role}.sqlite").stat().st_size,
            "sha256": hashlib.sha256((lab.work / f"{role}.sqlite").read_bytes()).hexdigest(),
        }
        for role in ["order", "inventory", "projection"]
    }
    checks["three_service_restart_persistence_and_idempotency"] = True
    assert checks and all(checks.values())
    return result


def main():
    root = Path.cwd().resolve()
    scratch = root / ".scratch"
    evidence = Path(os.environ.get("PROJECT100_EVIDENCE_DIR", str(root / "evidence")))
    for path in [scratch, evidence]:
        output_path(path, root, directory=True).mkdir(parents=True, exist_ok=True)
    result = {
        "status": "FAIL",
        "python": platform.python_version(),
        "platform": platform.platform(),
    }
    output_path(evidence / "runtime.json", root)
    output_path(evidence / "runtime-logs", root, directory=True)
    temporary = None
    started = time.monotonic()
    previous_handlers = {}

    def interrupted(signum, _frame):
        raise InterruptedError(f"owned demonstration interrupted by signal {signum}")

    for sig in [signal.SIGTERM, signal.SIGINT]:
        previous_handlers[sig] = signal.signal(sig, interrupted)
    try:
        with tempfile.TemporaryDirectory(prefix="runtime-", dir=scratch) as temporary:
            lab = Lab(Path(temporary))
            try:
                exercise(lab, result)
                result["status"] = "PASS"
            finally:
                result["cleanup"] = lab.close()
                if not all(result["cleanup"].values()):
                    result["status"] = "FAIL"
                result["processes"] = lab.process_evidence
                logs = output_path(evidence / "runtime-logs", root, directory=True)
                logs.mkdir(exist_ok=True)
                result["retained_child_logs"] = {}
                for log in Path(temporary).glob("*.jsonl"):
                    observed_bytes = log.stat().st_size
                    with log.open("rb") as stream:
                        retained = stream.read(100000)
                    output_path(logs / log.name, root).write_bytes(retained)
                    result["retained_child_logs"][log.name] = {
                        "sha256": hashlib.sha256(retained).hexdigest(),
                        "retained_bytes": len(retained),
                        "observed_bytes": observed_bytes,
                        "truncated": observed_bytes > len(retained),
                    }
        result["cleanup"]["owned_temporary_state_removed"] = not Path(temporary).exists()
    except BaseException as exc:
        result["status"] = "FAIL"
        result["failure_type"] = type(exc).__name__
        raise
    finally:
        if temporary is not None:
            result.setdefault("cleanup", {})["owned_temporary_state_removed"] = not Path(
                temporary
            ).exists()
        result["elapsed_seconds"] = round(time.monotonic() - started, 3)
        output_path(evidence / "runtime.json", root).write_text(json.dumps(result, indent=2) + "\n")
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)
    assert result["status"] == "PASS" and all(result["cleanup"].values())
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
