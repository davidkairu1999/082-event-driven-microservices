"""Actual bounded SQLite transactions with synthetic event fixtures, no broker."""

import copy
import json
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from eventservices.models import SUBJECTS, Created, Reservation, canonical, make_event, order_id
from eventservices.store import Store, StoreError


@pytest.fixture
def stores(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    opened = []

    def make(role, name=None):
        instance = Store(tmp_path / (name or role + ".db"), role)
        opened.append(instance)
        return instance

    yield make
    for instance in opened:
        instance.close()


def create(order, key="first", sku="widget-blue", quantity=2):
    answer = order.create({"idempotency_key": key, "sku": sku, "quantity": quantity})
    return order.get_order(answer["order_id"])["created_event"]


def consume(store, event, seq=1, delivery=1):
    return store.consume(SUBJECTS[event["event_type"]], canonical(event).encode(), seq, delivery)


def test_atomic_outbox_idempotency_and_publication(stores):
    order = stores("order")
    event = create(order)
    assert order.stats() == {
        "service": "order",
        "outbox_pending": 1,
        "outbox_published": 0,
        "order_count": 1,
    }
    assert order.create({"idempotency_key": "first", "sku": "widget-blue", "quantity": 2})[
        "replayed"
    ]
    with pytest.raises(StoreError) as error:
        order.create({"idempotency_key": "first", "sku": "widget-blue", "quantity": 3})
    assert error.value.code == "idempotency_conflict"
    pending = order.pending()
    assert json.loads(pending["body"]) == event
    order.publish_failed(event["event_id"])
    assert order.pending()["attempts"] == 1
    order.published(event["event_id"], 7)
    order.published(event["event_id"], 7)
    assert order.pending() is None
    assert order.get_order(event["order_id"])["outbox_status"] == "published"
    order.close()
    reopened = stores("order")
    assert reopened.stats()["order_count"] == 1
    assert reopened.stats()["outbox_published"] == 1


def test_inventory_commit_redelivery_conflict_and_reopen(stores):
    order, inventory = stores("order"), stores("inventory")
    event = create(order)
    assert consume(inventory, event)["new_effect"]
    before = inventory.stats()
    assert before["stock"]["widget-blue"] == 3
    assert before["reservation_count"] == before["outbox_pending"] == 1
    assert consume(inventory, event, 1, 2)["status"] == "duplicate"
    assert consume(inventory, event, 2, 1)["status"] == "duplicate"
    assert inventory.inbox_entry(event["event_id"])["delivery_count"] == 3
    changed = copy.deepcopy(event)
    changed["data"]["quantity"] = 1
    assert consume(inventory, changed, 3)["reason"] == "conflicting_duplicate"
    after = inventory.stats()
    assert after["stock"] == before["stock"] and after["reservation_count"] == 1
    assert after["duplicate_deliveries"] == 2 and after["conflict_count"] == 1
    inventory.close()
    restarted = stores("inventory")
    assert restarted.stats() == after
    assert restarted.reservation(event["order_id"])["outcome"] == "reserved"


def test_shortage_does_not_decrement_stock(stores):
    order, inventory = stores("order"), stores("inventory")
    event = create(order, sku="widget-green", quantity=4)
    consume(inventory, event)
    assert inventory.stats()["stock"]["widget-green"] == 3
    decision = inventory.reservation(event["order_id"])
    assert decision["outcome"] == "rejected" and decision["reason"] == "insufficient_stock"


def test_projection_accepts_out_of_order_without_regression(stores):
    projection = stores("projection")
    identifier = order_id("ordering")
    created = make_event("order.created", identifier, Created(sku="widget-blue", quantity=2))
    outcome = make_event(
        "inventory.reservation_decided",
        identifier,
        Reservation(sku="widget-blue", quantity=2, outcome="reserved", reason=None),
    )
    consume(projection, outcome)
    assert projection.get_order(identifier)["status"] == "awaiting_order"
    consume(projection, created, 2)
    expected = projection.get_order(identifier)
    assert expected["status"] == "reserved"
    consume(projection, created, 3)
    assert projection.get_order(identifier) == expected
    projection.close()
    assert stores("projection").get_order(identifier) == expected


def test_projection_conflicting_creation_preserves_existing_outcome(stores):
    projection = stores("projection")
    identifier = order_id("conflict")
    outcome = make_event(
        "inventory.reservation_decided",
        identifier,
        Reservation(sku="widget-blue", quantity=2, outcome="reserved", reason=None),
    )
    consume(projection, outcome)
    created = make_event("order.created", identifier, Created(sku="widget-blue", quantity=1))
    assert consume(projection, created, 2)["reason"] == "order_payload_conflict"
    assert projection.get_order(identifier)["status"] == "awaiting_order"
    assert projection.stats()["inbox_count"] == 1


def test_outbox_capacity_rolls_back_entire_domain_transaction(stores, monkeypatch):
    order, inventory = stores("order"), stores("inventory")
    event = create(order)
    monkeypatch.setattr("eventservices.store.MAX_OUTBOX", 0)
    with pytest.raises(StoreError, match="full"):
        create(order, key="second")
    assert order.stats()["order_count"] == 1
    with pytest.raises(StoreError, match="full"):
        consume(inventory, event)
    assert inventory.stats()["stock"]["widget-blue"] == 5
    assert inventory.stats()["reservation_count"] == inventory.stats()["inbox_count"] == 0


def test_quarantine_is_bounded_durable_and_deduplicated(stores, monkeypatch):
    inventory = stores("inventory")
    for number in range(2):
        assert (
            inventory.consume("p100082.order.created", b"malformed", number + 1, 1)["status"]
            == "quarantined"
        )
    assert inventory.stats()["quarantine_count"] == 1
    monkeypatch.setattr("eventservices.store.MAX_QUARANTINE", 1)
    with pytest.raises(StoreError, match="full"):
        inventory.consume("p100082.order.created", b"different", 3, 1)
    assert inventory.stats()["inbox_count"] == 0
    assert inventory.quarantined()["entries"][0]["preview"] == "malformed"


def test_two_concurrent_identical_creates_commit_one_outbox(stores):
    order = stores("order")
    body = {"idempotency_key": "race", "sku": "widget-blue", "quantity": 1}
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(order.create, [body, body]))
    assert sorted(item["replayed"] for item in results) == [False, True]
    assert order.stats()["order_count"] == order.stats()["outbox_pending"] == 1


def test_process_lock_role_and_closed_store(stores):
    order = stores("order")
    with pytest.raises(StoreError):
        stores("order")
    order.close()
    with pytest.raises(StoreError):
        order.stats()
    with pytest.raises(StoreError) as error:
        stores("inventory", "order.db")
    assert error.value.code == "role_mismatch"


def test_sqlite_busy_is_bounded_structured_failure(stores):
    order = stores("order")
    connection = sqlite3.connect(order.path, isolation_level=None)
    connection.execute("BEGIN EXCLUSIVE")
    try:
        with pytest.raises(StoreError) as error:
            order.stats()
        assert error.value.code == "storage_unavailable"
    finally:
        connection.rollback()
        connection.close()


def test_rejects_fifo_symlink_hardlink_and_wrong_schema(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "fifo"
    os.mkfifo(target)
    with pytest.raises(StoreError):
        Store(target, "order")
    plain = tmp_path / "plain"
    plain.write_bytes(b"not a database")
    link = tmp_path / "link"
    link.symlink_to(plain)
    with pytest.raises(StoreError):
        Store(link, "order")
    hard = tmp_path / "hard"
    os.link(plain, hard)
    with pytest.raises(StoreError):
        Store(hard, "order")
    bad = tmp_path / "wrong.db"
    connection = sqlite3.connect(bad)
    connection.execute("CREATE TABLE arbitrary(value)")
    connection.close()
    with pytest.raises(StoreError):
        Store(bad, "order")


@pytest.mark.parametrize("sequence,delivery", [(True, 1), (1, True), (0, 1), (1, 0), (1, 2**53)])
def test_delivery_metadata_strict(stores, sequence, delivery):
    inventory = stores("inventory")
    with pytest.raises(StoreError):
        inventory.consume("p100082.order.created", b"{}", sequence, delivery)


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE stock SET available=4 WHERE sku='widget-blue'",
        "UPDATE outbox SET payload_sha256='invalid'",
        "UPDATE inbox SET payload_sha256='invalid'",
        "UPDATE reservations SET quantity=1",
        "UPDATE inbox SET delivery_count=0",
    ],
)
def test_reopen_rejects_inconsistent_domain_bindings(stores, sql):
    order, inventory = stores("order"), stores("inventory")
    consume(inventory, create(order))
    inventory.close()
    connection = sqlite3.connect(inventory.path)
    connection.execute(sql)
    connection.commit()
    connection.close()
    with pytest.raises(StoreError) as error:
        stores("inventory")
    assert error.value.code == "corrupt_workspace"


def test_new_order_cannot_exceed_declared_domain_limit(stores, monkeypatch):
    order = stores("order")
    monkeypatch.setattr("eventservices.store.MAX_DOMAIN", 1)
    create(order)
    with pytest.raises(StoreError, match="full"):
        create(order, key="over-limit")
    assert order.stats()["order_count"] == order.stats()["outbox_pending"] == 1
