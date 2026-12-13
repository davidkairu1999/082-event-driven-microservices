"""Strict protocol fixtures; these tests are not live-broker evidence."""

import json

import pytest
from pydantic import ValidationError

from eventservices.models import (
    SUBJECTS,
    Created,
    CreateOrder,
    Event,
    ProtocolError,
    Reservation,
    canonical,
    decode,
    event_id,
    make_event,
    order_id,
    parse_event,
)


def created():
    return make_event(
        "order.created", order_id("synthetic"), Created(sku="widget-blue", quantity=2)
    )


def test_stable_identity_and_canonical_whitespace():
    value = created()
    assert value["event_id"] == event_id("order.created", order_id("synthetic"))
    assert parse_event(SUBJECTS["order.created"], json.dumps(value, indent=2).encode()) == value
    assert canonical(value) == canonical(dict(reversed(list(value.items()))))


@pytest.mark.parametrize(
    "change",
    [
        {"schema_version": True},
        {"schema_version": 2},
        {"schema_version": 1.0},
        {"event_id": "evt-" + "0" * 64},
        {"correlation_id": "ord-" + "0" * 64},
        {"causation_id": "evt-" + "0" * 64},
        {"extra": 1},
        {"data": {"sku": "widget-blue", "quantity": True}},
        {"data": {"sku": "widget-blue", "quantity": 0}},
        {"data": {"sku": "unknown", "quantity": 1}},
        {"data": {"sku": "widget-blue", "quantity": 2, "extra": 1}},
    ],
)
def test_event_rejects_invalid_structures(change):
    with pytest.raises(ProtocolError):
        parse_event(SUBJECTS["order.created"], canonical(created() | change).encode())


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"x" * 8193,
        b"\xff",
        b'{"a":1,"a":2}',
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":1e999}',
        b"[" * 18 + b"0" + b"]" * 18,
        b"{",
        b'{"x":"\\ud800"}',
    ],
)
def test_json_rejection(raw):
    with pytest.raises(ProtocolError):
        # A lone surrogate is rejected by event schema even when safely escaped.
        parse_event(SUBJECTS["order.created"], raw)


def test_subject_mismatch_and_outcome_rules():
    with pytest.raises(ProtocolError, match="fixed protocol"):
        parse_event(SUBJECTS["inventory.reservation_decided"], canonical(created()).encode())
    for outcome, reason in (("reserved", "insufficient_stock"), ("rejected", None)):
        with pytest.raises(ValidationError):
            Reservation(sku="widget-blue", quantity=1, outcome=outcome, reason=reason)
    reservation = make_event(
        "inventory.reservation_decided",
        order_id("synthetic"),
        Reservation(sku="widget-blue", quantity=2, outcome="reserved", reason=None),
    )
    assert reservation["causation_id"] == created()["event_id"]
    assert Event.model_validate(reservation).data.outcome == "reserved"


@pytest.mark.parametrize("value", [True, 1.0, "1", 0, 21])
def test_request_quantity_strict(value):
    with pytest.raises(ValidationError):
        CreateOrder(idempotency_key="test", sku="widget-blue", quantity=value)


def test_decode_does_not_accept_nonbytes():
    with pytest.raises(ProtocolError):
        decode("{}")
