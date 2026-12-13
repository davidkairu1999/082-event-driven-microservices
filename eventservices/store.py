"""Role-owned SQLite commits; no transaction crosses a broker operation."""

import fcntl
import hashlib
import json
import os
import re
import sqlite3
import stat
from contextlib import closing, contextmanager
from pathlib import Path

from .models import (
    ROLES,
    SUBJECTS,
    Created,
    CreateOrder,
    ProtocolError,
    Reservation,
    canonical,
    digest,
    make_event,
    order_id,
    parse_event,
)

APP_ID = 100082
STOCK = {"widget-blue": 5, "widget-green": 3}
MAX_DOMAIN = 100
MAX_OUTBOX = 200
MAX_INBOX = 400
MAX_QUARANTINE = 100
SCHEMA = """
CREATE TABLE metadata(role TEXT NOT NULL);
CREATE TABLE orders(order_id TEXT PRIMARY KEY, request_key TEXT UNIQUE NOT NULL,
 sku TEXT NOT NULL, quantity INTEGER NOT NULL, event_json TEXT NOT NULL);
CREATE TABLE outbox(event_id TEXT PRIMARY KEY, subject TEXT NOT NULL, body TEXT NOT NULL,
 payload_sha256 TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','published')),
 stream_sequence INTEGER, attempts INTEGER NOT NULL DEFAULT 0);
CREATE TABLE inbox(event_id TEXT PRIMARY KEY, payload_sha256 TEXT NOT NULL,
 first_stream_sequence INTEGER NOT NULL, last_stream_sequence INTEGER NOT NULL,
 delivery_count INTEGER NOT NULL, last_num_delivered INTEGER NOT NULL);
CREATE TABLE stock(sku TEXT PRIMARY KEY, available INTEGER NOT NULL CHECK(available>=0));
CREATE TABLE reservations(order_id TEXT PRIMARY KEY, sku TEXT NOT NULL, quantity INTEGER NOT NULL,
 outcome TEXT NOT NULL, reason TEXT, event_id TEXT NOT NULL);
CREATE TABLE projections(order_id TEXT PRIMARY KEY, created_json TEXT, outcome_json TEXT);
CREATE TABLE quarantine(id INTEGER PRIMARY KEY, reason TEXT NOT NULL, event_id TEXT,
 payload_sha256 TEXT NOT NULL, stream_sequence INTEGER NOT NULL, preview TEXT NOT NULL,
 truncated INTEGER NOT NULL, UNIQUE(reason,payload_sha256));
"""
TABLES = {
    "metadata",
    "orders",
    "outbox",
    "inbox",
    "stock",
    "reservations",
    "projections",
    "quarantine",
}


class StoreError(ValueError):
    def __init__(self, code, message="Workspace operation failed", status=503):
        self.code = code
        self.status = status
        super().__init__(message)


def safe_path(path):
    path = Path(path).absolute()
    root = Path.cwd().resolve()
    if path.resolve() != path or not path.is_relative_to(root) or not path.parent.is_dir():
        raise StoreError(
            "unsafe_path", "Database must be a direct safe path inside the working directory"
        )
    if path.exists():
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 16_000_000:
            raise StoreError("unsafe_path")
    return path


class Store:
    def __init__(self, path, role):
        if role not in ROLES:
            raise StoreError("invalid_role")
        self.path = safe_path(path)
        self.role = role
        self._lock = None
        lock = safe_path(Path(str(self.path) + ".lock"))
        try:
            self._lock = os.open(
                lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600
            )
            info = os.fstat(self._lock)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise StoreError("unsafe_path")
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._initialize()
        except (OSError, sqlite3.Error, StoreError) as exc:
            self.close()
            if isinstance(exc, StoreError):
                raise
            raise StoreError("workspace_unavailable") from exc

    def close(self):
        if self._lock is not None:
            os.close(self._lock)
            self._lock = None

    def _connect(self):
        for suffix in ("", "-wal", "-shm", "-journal"):
            safe_path(Path(str(self.path) + suffix))
        connection = sqlite3.connect(self.path, timeout=0.25, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    def _initialize(self):
        with closing(self._connect()) as connection:
            application = connection.execute("PRAGMA application_id").fetchone()[0]
            tables = {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            if not tables and application == 0:
                connection.execute("PRAGMA journal_mode=DELETE")
                connection.executescript("BEGIN IMMEDIATE; " + SCHEMA)
                connection.execute("INSERT INTO metadata VALUES (?)", (self.role,))
                if self.role == "inventory":
                    connection.executemany("INSERT INTO stock VALUES (?,?)", STOCK.items())
                connection.execute(f"PRAGMA application_id={APP_ID}")
                connection.execute("PRAGMA user_version=1")
                connection.commit()
            else:
                if application != APP_ID or tables != TABLES:
                    raise StoreError("invalid_workspace")
                if connection.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                    raise StoreError("invalid_workspace")
                if connection.execute("PRAGMA user_version").fetchone()[0] != 1:
                    raise StoreError("invalid_workspace")
                roles = connection.execute("SELECT role FROM metadata").fetchall()
                if len(roles) != 1 or roles[0][0] != self.role:
                    raise StoreError("role_mismatch")
                if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise StoreError("corrupt_workspace")
                for table, cap in (
                    ("orders", 100),
                    ("reservations", 100),
                    ("projections", 100),
                    ("outbox", 200),
                    ("inbox", 400),
                    ("quarantine", 100),
                ):
                    if connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0] > cap:
                        raise StoreError("capacity")
                if self.role == "inventory":
                    stocks = dict(connection.execute("SELECT sku,available FROM stock"))
                    if stocks.keys() != STOCK.keys() or any(
                        type(n) is not int or not 0 <= n <= STOCK[k] for k, n in stocks.items()
                    ):
                        raise StoreError("corrupt_workspace")
            try:
                self._validate_rows(connection)
            except (ValueError, TypeError, KeyError) as exc:
                raise StoreError("corrupt_workspace") from exc

    def _validate_rows(self, connection):
        """Cross-check persisted domain, inbox and outbox bindings on reopen."""
        expected_outbox = {}
        expected_inbox = {}
        for row in connection.execute("SELECT * FROM orders"):
            if self.role != "order":
                raise ValueError("wrong-role data")
            request = CreateOrder(
                idempotency_key=row["request_key"], sku=row["sku"], quantity=row["quantity"]
            )
            if row["order_id"] != order_id(request.idempotency_key):
                raise ValueError("order identity mismatch")
            event = make_event(
                "order.created", row["order_id"], Created(sku=row["sku"], quantity=row["quantity"])
            )
            if row["event_json"] != canonical(event):
                raise ValueError("order event mismatch")
            expected_outbox[event["event_id"]] = event
        remaining = dict(STOCK)
        for row in connection.execute("SELECT * FROM reservations"):
            if self.role != "inventory":
                raise ValueError("wrong-role data")
            data = Reservation(
                sku=row["sku"],
                quantity=row["quantity"],
                outcome=row["outcome"],
                reason=row["reason"],
            )
            decision = make_event("inventory.reservation_decided", row["order_id"], data)
            if row["event_id"] != decision["event_id"]:
                raise ValueError("reservation event mismatch")
            expected_outbox[decision["event_id"]] = decision
            creation = make_event(
                "order.created", row["order_id"], Created(sku=data.sku, quantity=data.quantity)
            )
            expected_inbox[creation["event_id"]] = digest(creation)
            if data.outcome == "reserved":
                remaining[data.sku] -= data.quantity
        stocks = dict(connection.execute("SELECT sku,available FROM stock"))
        if stocks != (remaining if self.role == "inventory" else {}):
            raise ValueError("stock does not match committed reservations")
        for row in connection.execute("SELECT * FROM projections"):
            if self.role != "projection" or not (row["created_json"] or row["outcome_json"]):
                raise ValueError("invalid projection")
            events = []
            for field, kind in (
                ("created_json", "order.created"),
                ("outcome_json", "inventory.reservation_decided"),
            ):
                if row[field]:
                    event = parse_event(SUBJECTS[kind], row[field].encode())
                    if event["order_id"] != row["order_id"] or canonical(event) != row[field]:
                        raise ValueError("projection identity mismatch")
                    expected_inbox[event["event_id"]] = digest(event)
                    events.append(event)
            if len(events) == 2 and any(
                events[0]["data"][key] != events[1]["data"][key] for key in ("sku", "quantity")
            ):
                raise ValueError("projection payload mismatch")
        outbox = list(connection.execute("SELECT * FROM outbox"))
        if {row["event_id"] for row in outbox} != expected_outbox.keys():
            raise ValueError("outbox domain binding mismatch")
        for row in outbox:
            event = expected_outbox[row["event_id"]]
            sequence = row["stream_sequence"]
            if (
                row["subject"] != SUBJECTS[event["event_type"]]
                or row["body"] != canonical(event)
                or row["payload_sha256"] != digest(event)
                or row["state"] not in ("pending", "published")
                or (row["state"] == "pending" and sequence is not None)
                or (row["state"] == "published" and (type(sequence) is not int or sequence < 1))
                or type(row["attempts"]) is not int
                or not 0 <= row["attempts"] <= 1_000_000
            ):
                raise ValueError("invalid outbox")
        inbox = list(connection.execute("SELECT * FROM inbox"))
        if {row["event_id"] for row in inbox} != expected_inbox.keys():
            raise ValueError("inbox domain binding mismatch")
        for row in inbox:
            if row["payload_sha256"] != expected_inbox[row["event_id"]]:
                raise ValueError("inbox payload mismatch")
            for field in (
                "first_stream_sequence",
                "last_stream_sequence",
                "delivery_count",
                "last_num_delivered",
            ):
                if type(row[field]) is not int or not 1 <= row[field] <= 2**53 - 1:
                    raise ValueError("invalid delivery metadata")
        for row in connection.execute("SELECT * FROM quarantine"):
            if (
                self.role == "order"
                or not re.fullmatch(r"[0-9a-f]{64}", row["payload_sha256"])
                or len(row["preview"].encode()) > 1536
                or row["truncated"] not in (0, 1)
                or type(row["stream_sequence"]) is not int
                or row["stream_sequence"] < 1
            ):
                raise ValueError("invalid quarantine")

    @contextmanager
    def transaction(self, write=False):
        if self._lock is None:
            raise StoreError("closed_workspace")
        connection = None
        try:
            connection = self._connect()
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield connection
            connection.commit()
        except sqlite3.Error as exc:
            if connection is not None:
                connection.rollback()
            raise StoreError("storage_unavailable") from exc
        except BaseException:
            if connection is not None:
                connection.rollback()
            raise
        finally:
            if connection is not None:
                connection.close()

    def _role(self, *roles):
        if self.role not in roles:
            raise StoreError("wrong_service", status=404)

    @staticmethod
    def _capacity(connection, table, limit):
        if connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0] >= limit:
            raise StoreError("capacity", "The bounded laboratory store is full")

    @staticmethod
    def _outbox(connection, event):
        Store._capacity(connection, "outbox", MAX_OUTBOX)
        connection.execute(
            "INSERT INTO outbox(event_id,subject,body,payload_sha256,state) "
            "VALUES (?,?,?,?, 'pending')",
            (event["event_id"], SUBJECTS[event["event_type"]], canonical(event), digest(event)),
        )

    def create(self, value):
        self._role("order")
        request = CreateOrder.model_validate(value)
        with self.transaction(True) as connection:
            old = connection.execute(
                "SELECT * FROM orders WHERE request_key=?", (request.idempotency_key,)
            ).fetchone()
            if old:
                if (old["sku"], old["quantity"]) != (request.sku, request.quantity):
                    raise StoreError(
                        "idempotency_conflict",
                        "The request key already binds different arguments",
                        409,
                    )
                return {
                    "order_id": old["order_id"],
                    "event_id": json.loads(old["event_json"])["event_id"],
                    "replayed": True,
                }
            self._capacity(connection, "orders", MAX_DOMAIN)
            identifier = order_id(request.idempotency_key)
            event = make_event(
                "order.created", identifier, Created(sku=request.sku, quantity=request.quantity)
            )
            connection.execute(
                "INSERT INTO orders VALUES (?,?,?,?,?)",
                (
                    identifier,
                    request.idempotency_key,
                    request.sku,
                    request.quantity,
                    canonical(event),
                ),
            )
            self._outbox(connection, event)
            return {"order_id": identifier, "event_id": event["event_id"], "replayed": False}

    def pending(self):
        self._role("order", "inventory")
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT * FROM outbox WHERE state='pending' ORDER BY rowid LIMIT 1"
            ).fetchone()
            return dict(row) if row else None

    def published(self, identifier, sequence):
        if type(sequence) is not int or sequence < 1:
            raise StoreError("invalid_sequence")
        with self.transaction(True) as connection:
            changed = connection.execute(
                "UPDATE outbox SET state='published',stream_sequence=? "
                "WHERE event_id=? AND state='pending'",
                (sequence, identifier),
            ).rowcount
            if not changed:
                row = connection.execute(
                    "SELECT state FROM outbox WHERE event_id=?", (identifier,)
                ).fetchone()
                if not row or row["state"] != "published":
                    raise StoreError("unknown_outbox")

    def publish_failed(self, identifier):
        with self.transaction(True) as connection:
            connection.execute(
                "UPDATE outbox SET attempts=min(attempts+1,1000000) WHERE event_id=?", (identifier,)
            )

    def _quarantine(self, connection, reason, raw, sequence, identifier=None):
        payload_hash = hashlib.sha256(raw).hexdigest()
        old = connection.execute(
            "SELECT id FROM quarantine WHERE reason=? AND payload_sha256=?", (reason, payload_hash)
        ).fetchone()
        if not old:
            self._capacity(connection, "quarantine", MAX_QUARANTINE)
            connection.execute(
                "INSERT INTO quarantine(reason,event_id,payload_sha256,stream_sequence,"
                "preview,truncated) "
                "VALUES (?,?,?,?,?,?)",
                (
                    reason,
                    identifier,
                    payload_hash,
                    sequence,
                    raw[:512].decode("utf-8", errors="replace"),
                    int(len(raw) > 512),
                ),
            )
        return {
            "status": "quarantined",
            "event_id": identifier,
            "reason": reason,
            "new_effect": False,
        }

    def quarantine(self, reason, raw, sequence, identifier=None):
        self._role("inventory", "projection")
        with self.transaction(True) as connection:
            return self._quarantine(connection, reason, raw, sequence, identifier)

    def consume(self, subject, raw, sequence, num_delivered):
        self._role("inventory", "projection")
        if any(type(n) is not int or not 1 <= n <= 2**53 - 1 for n in (sequence, num_delivered)):
            raise StoreError("invalid_delivery")
        try:
            event = parse_event(subject, raw)
            if self.role == "inventory" and event["event_type"] != "order.created":
                raise ProtocolError("unexpected_event")
        except ProtocolError as exc:
            return self.quarantine(exc.code, raw, sequence)
        identifier = event["event_id"]
        payload_hash = digest(event)
        with self.transaction(True) as connection:
            existing = connection.execute(
                "SELECT * FROM inbox WHERE event_id=?", (identifier,)
            ).fetchone()
            if existing:
                if existing["payload_sha256"] != payload_hash:
                    return self._quarantine(
                        connection, "conflicting_duplicate", raw, sequence, identifier
                    )
                connection.execute(
                    "UPDATE inbox SET last_stream_sequence=?,"
                    "delivery_count=min(delivery_count+1,1000000),"
                    "last_num_delivered=? WHERE event_id=?",
                    (sequence, num_delivered, identifier),
                )
                return {"status": "duplicate", "event_id": identifier, "new_effect": False}
            self._capacity(connection, "inbox", MAX_INBOX)
            data = event["data"]
            if self.role == "inventory":
                self._capacity(connection, "reservations", MAX_DOMAIN)
                stock = connection.execute(
                    "SELECT available FROM stock WHERE sku=?", (data["sku"],)
                ).fetchone()[0]
                outcome = "reserved" if stock >= data["quantity"] else "rejected"
                reason = None if outcome == "reserved" else "insufficient_stock"
                if outcome == "reserved":
                    connection.execute(
                        "UPDATE stock SET available=available-? WHERE sku=?",
                        (data["quantity"], data["sku"]),
                    )
                decision = make_event(
                    "inventory.reservation_decided",
                    event["order_id"],
                    Reservation(**data, outcome=outcome, reason=reason),
                )
                connection.execute(
                    "INSERT INTO reservations VALUES (?,?,?,?,?,?)",
                    (
                        event["order_id"],
                        data["sku"],
                        data["quantity"],
                        outcome,
                        reason,
                        decision["event_id"],
                    ),
                )
                self._outbox(connection, decision)
            else:
                prior = connection.execute(
                    "SELECT * FROM projections WHERE order_id=?", (event["order_id"],)
                ).fetchone()
                field = "created_json" if event["event_type"] == "order.created" else "outcome_json"
                if prior:
                    other = prior["outcome_json" if field == "created_json" else "created_json"]
                    if other:
                        other_data = json.loads(other)["data"]
                        if any(data[key] != other_data[key] for key in ("sku", "quantity")):
                            return self._quarantine(
                                connection, "order_payload_conflict", raw, sequence, identifier
                            )
                    connection.execute(
                        f"UPDATE projections SET {field}=? WHERE order_id=?",
                        (canonical(event), event["order_id"]),
                    )
                else:
                    self._capacity(connection, "projections", MAX_DOMAIN)
                    connection.execute(
                        f"INSERT INTO projections(order_id,{field}) VALUES (?,?)",
                        (event["order_id"], canonical(event)),
                    )
            connection.execute(
                "INSERT INTO inbox VALUES (?,?,?,?,1,?)",
                (identifier, payload_hash, sequence, sequence, num_delivered),
            )
            return {"status": "processed", "event_id": identifier, "new_effect": True}

    def get_order(self, identifier):
        self._role("order", "projection")
        with self.transaction() as connection:
            if self.role == "order":
                row = connection.execute(
                    "SELECT o.*,b.state FROM orders o JOIN outbox b "
                    "ON json_extract(o.event_json,'$.event_id')=b.event_id WHERE order_id=?",
                    (identifier,),
                ).fetchone()
                if not row:
                    raise StoreError("not_found", status=404)
                return {
                    "order_id": row["order_id"],
                    "sku": row["sku"],
                    "quantity": row["quantity"],
                    "created_event": json.loads(row["event_json"]),
                    "outbox_status": row["state"],
                }
            row = connection.execute(
                "SELECT * FROM projections WHERE order_id=?", (identifier,)
            ).fetchone()
            if not row:
                raise StoreError("not_found", status=404)
            created = json.loads(row["created_json"]) if row["created_json"] else None
            outcome = json.loads(row["outcome_json"]) if row["outcome_json"] else None
            data = (created or outcome)["data"]
            status = (
                "awaiting_order"
                if not created
                else outcome["data"]["outcome"]
                if outcome
                else "pending"
            )
            return {
                "order_id": identifier,
                "sku": data["sku"],
                "quantity": data["quantity"],
                "status": status,
                "created_event_id": created["event_id"] if created else None,
                "outcome_event_id": outcome["event_id"] if outcome else None,
            }

    def reservation(self, identifier):
        self._role("inventory")
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT * FROM reservations WHERE order_id=?", (identifier,)
            ).fetchone()
            if not row:
                raise StoreError("not_found", status=404)
            return dict(row)

    def inbox_entry(self, identifier):
        self._role("inventory", "projection")
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT * FROM inbox WHERE event_id=?", (identifier,)
            ).fetchone()
            if not row:
                raise StoreError("not_found", status=404)
            return dict(row)

    def quarantined(self):
        self._role("inventory", "projection")
        with self.transaction() as connection:
            return {
                "entries": [
                    dict(row)
                    for row in connection.execute(
                        "SELECT reason,event_id,payload_sha256,stream_sequence,preview,truncated "
                        "FROM quarantine ORDER BY id LIMIT 100"
                    )
                ]
            }

    def stats(self):
        with self.transaction() as connection:
            result = {"service": self.role}
            if self.role in ("order", "inventory"):
                result.update(
                    outbox_pending=connection.execute(
                        "SELECT count(*) FROM outbox WHERE state='pending'"
                    ).fetchone()[0],
                    outbox_published=connection.execute(
                        "SELECT count(*) FROM outbox WHERE state='published'"
                    ).fetchone()[0],
                )
            if self.role == "order":
                result["order_count"] = connection.execute(
                    "SELECT count(*) FROM orders"
                ).fetchone()[0]
            else:
                result.update(
                    inbox_count=connection.execute("SELECT count(*) FROM inbox").fetchone()[0],
                    duplicate_deliveries=connection.execute(
                        "SELECT coalesce(sum(delivery_count-1),0) FROM inbox"
                    ).fetchone()[0],
                    quarantine_count=connection.execute(
                        "SELECT count(*) FROM quarantine"
                    ).fetchone()[0],
                    conflict_count=connection.execute(
                        "SELECT count(*) FROM quarantine "
                        "WHERE reason IN ('conflicting_duplicate','order_payload_conflict')"
                    ).fetchone()[0],
                )
                if self.role == "inventory":
                    result.update(
                        reservation_count=connection.execute(
                            "SELECT count(*) FROM reservations"
                        ).fetchone()[0],
                        stock=dict(connection.execute("SELECT sku,available FROM stock")),
                    )
                else:
                    result["projection_count"] = connection.execute(
                        "SELECT count(*) FROM projections"
                    ).fetchone()[0]
            return result
