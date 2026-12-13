"""Strict version-one protocol; unsupported schemas are quarantined, not upcast."""

import hashlib
import json
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

MAX_EVENT_BYTES = 8192
SUBJECTS = {
    "order.created": "p100082.order.created",
    "inventory.reservation_decided": "p100082.inventory.reservation_decided",
}
ROLES = ("order", "inventory", "projection")
Sku = Literal["widget-blue", "widget-green"]
Quantity = Annotated[int, Field(strict=True, ge=1, le=20)]
OrderId = Annotated[str, Field(pattern=r"^ord-[0-9a-f]{64}$")]
EventId = Annotated[str, Field(pattern=r"^evt-[0-9a-f]{64}$")]


class ProtocolError(ValueError):
    """A bounded error safe to expose without raw invalid input."""

    def __init__(self, code, message="Event or request violates the fixed protocol"):
        self.code = code
        super().__init__(message)


class Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class CreateOrder(Strict):
    idempotency_key: Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,39}$")]
    sku: Sku
    quantity: Quantity


class Created(Strict):
    sku: Sku
    quantity: Quantity


class Reservation(Created):
    outcome: Literal["reserved", "rejected"]
    reason: Literal["insufficient_stock"] | None

    @model_validator(mode="after")
    def coherent(self):
        if (self.outcome == "reserved") != (self.reason is None):
            raise ValueError("outcome and reason disagree")
        return self


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def order_id(key):
    return "ord-" + hashlib.sha256(key.encode()).hexdigest()


def event_id(event_type, identifier):
    return "evt-" + hashlib.sha256((event_type + ":" + identifier).encode()).hexdigest()


class Event(Strict):
    schema_version: Annotated[int, Field(strict=True, ge=1, le=1)]
    event_type: Literal["order.created", "inventory.reservation_decided"]
    event_id: EventId
    order_id: OrderId
    correlation_id: OrderId
    causation_id: EventId | None
    data: Created | Reservation

    @model_validator(mode="after")
    def coherent(self):
        expected = event_id(self.event_type, self.order_id)
        cause = (
            None if self.event_type == "order.created" else event_id("order.created", self.order_id)
        )
        expected_data = Created if self.event_type == "order.created" else Reservation
        if (
            self.event_id != expected
            or self.correlation_id != self.order_id
            or self.causation_id != cause
            or type(self.data) is not expected_data
        ):
            raise ValueError("event identity, data or causation mismatch")
        return self


def make_event(kind, identifier, data):
    return Event(
        schema_version=1,
        event_type=kind,
        event_id=event_id(kind, identifier),
        order_id=identifier,
        correlation_id=identifier,
        causation_id=None if kind == "order.created" else event_id("order.created", identifier),
        data=data,
    ).model_dump()


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _constant(_):
    raise ValueError("nonfinite JSON number")


def _depth(value, level=0):
    if level > 16:
        raise ValueError("JSON nesting exceeds bound")
    if isinstance(value, dict):
        for item in value.values():
            _depth(item, level + 1)
    elif isinstance(value, list):
        for item in value:
            _depth(item, level + 1)


def decode(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_EVENT_BYTES:
        raise ProtocolError("invalid_size")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant)
        _depth(value)
        canonical(value).encode("utf-8")
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        raise ProtocolError("invalid_json") from exc


def parse_event(subject, raw):
    value = decode(raw)
    try:
        event = Event.model_validate(value)
    except ValueError as exc:
        raise ProtocolError("invalid_event") from exc
    if SUBJECTS[event.event_type] != subject:
        raise ProtocolError("subject_mismatch")
    return event.model_dump()
