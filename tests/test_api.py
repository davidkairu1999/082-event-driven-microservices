"""In-process HTTP protocol tests use a labeled inert worker, never a broker."""

import asyncio

import pytest
from fastapi.testclient import TestClient

from eventservices.api import create_app
from eventservices.broker import CommitGate
from eventservices.models import order_id


class InertProtocolWorker:
    connected = False
    broker_server_id = None
    worker_error = None

    def __init__(self, *_args):
        self.gate = CommitGate()

    async def run(self):
        await asyncio.Event().wait()


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = create_app(
        tmp_path / "order.db",
        "order",
        "nats://127.0.0.1:4222",
        "synthetic",
        worker_factory=InertProtocolWorker,
    )
    with TestClient(app) as client:
        yield client


def test_offline_order_acceptance_and_idempotency(client):
    assert client.get("/health").json()["broker_connected"] is False
    body = {"idempotency_key": "offline", "sku": "widget-blue", "quantity": 1}
    first = client.post("/orders", json=body)
    assert first.status_code == 201
    repeated = client.post("/orders", json=body)
    assert repeated.status_code == 200 and repeated.json()["replayed"]
    assert client.post("/orders", json=body | {"quantity": 2}).status_code == 409
    order = client.get("/orders/" + first.json()["order_id"]).json()
    assert order["outbox_status"] == "pending"
    assert client.get("/stats").json()["outbox_pending"] == 1
    assert client.get("/stock").status_code == 404
    assert client.get("/orders/" + order_id("missing")).status_code == 404


@pytest.mark.parametrize(
    "content",
    [
        b'{"idempotency_key":"x","sku":"widget-blue","quantity":1,"quantity":2}',
        b'{"idempotency_key":"x","sku":"widget-blue","quantity":NaN}',
        b'{"idempotency_key":"x","sku":"widget-blue","quantity":1e999}',
        b'{"idempotency_key":"x","sku":"widget-blue","quantity":true}',
        b'{"idempotency_key":"x","sku":"widget-blue","quantity":"1"}',
        b"{",
    ],
)
def test_invalid_request_recovery(client, content):
    response = client.post("/orders", content=content, headers={"content-type": "application/json"})
    assert response.status_code == 422
    assert client.get("/health").status_code == 200
    assert client.get("/stats").json()["order_count"] == 0


def test_body_limit_before_json_buffering(client):
    assert client.post("/orders", content=b"x" * 8193).status_code == 413
    assert client.get("/orders/not-valid").status_code == 422


def test_upload_deadline_and_malformed_asgi_event(monkeypatch):
    from eventservices.api import BodyLimit

    async def exercise():
        monkeypatch.setattr("eventservices.api.UPLOAD_TIMEOUT", 0.01)

        async def unreachable(*_):
            raise AssertionError("invalid upload reached application")

        for delayed in (True, False):
            sent = []

            async def receive(delayed=delayed):
                if delayed:
                    await asyncio.sleep(1)
                return {"type": "unexpected.event"}

            async def send(message, sent=sent):
                sent.append(message)

            await BodyLimit(unreachable)({"type": "http"}, receive, send)
            assert sent[0]["status"] == (408 if delayed else 400)

    asyncio.run(exercise())
