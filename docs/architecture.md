# Architecture and commit boundaries

## Independent responsibilities

The order, inventory and projection processes each own one explicit SQLite path and a nonblocking process lock. A role marker prevents opening another role's database. All SQLite operations use short transactions, DELETE journaling, synchronous FULL and a 250 ms busy timeout. No network await happens inside a transaction. Read operations use their own transaction for a coherent response.

The order transaction inserts the immutable order and its outbox event together. Publication waits for a real JetStream PubAck before the local outbox row is marked published. If the broker accepts bytes but the acknowledgment is lost, the publisher may send the identical event again.

The inventory transaction binds the canonical event hash to an inbox identity, changes stock at most once, stores a reservation decision and inserts the outcome outbox. ACK follows that commit. A process failure between commit and ACK therefore causes actual broker redelivery, while the inbox prevents a second stock decrement.

The projection transaction commits its inbox and read-model update together. It consumes both event types. A reservation outcome that arrives before the matching creation is retained as awaiting_order; matching creation resolves the view. A late creation cannot regress a terminal reserved/rejected view.

## Version-one event contract

The exact envelope contains schema_version,event_type,event_id,order_id,correlation_id,causation_id,data. Schema version is strict integer 1. Event types and subjects are:

| Event type | Subject | Data |
|---|---|---|
| order.created | p100082.order.created | sku,quantity |
| inventory.reservation_decided | p100082.inventory.reservation_decided | sku,quantity,outcome,reason |

Order ID is `ord-` plus SHA256 of the idempotency key's UTF-8 bytes. Event ID is `evt-` plus SHA256 of `event_type + ':' + order_id`. Correlation ID equals order ID. Creation causation is null; outcome causation is the creation event ID. Data is strictly typed and has no extra fields. Reserved outcomes require a null reason; rejected outcomes require insufficient_stock.

Canonical JSON sorts keys, uses compact separators, escapes non-ASCII characters and rejects nonfinite values. The inbox compares a SHA256 of that canonical form. Whitespace changes are harmless duplicate deliveries; changed payload with the same event ID is a conflict. No broker Nats-Msg-Id deduplication header is used, so broker deduplication cannot suppress a conflicting event before the application checks it.

A conflict or invalid input is durably quarantined before ACK, retaining a hash and bounded preview. The original accepted inbox and business state stay unchanged. There is no upcasting of unsupported versions.

## Broker configuration

A project-owned patched build of stable NATS Server 2.15.3 and nats-py 2.17.0 use the fixed stream P100082_EVENTS. Stream storage is file, replicas 1, limits retention, discard-new behavior, 1000 messages, 8 MiB, 8192 bytes per message and at most 4 consumers. Inventory uses durable inventory-v1 on creation events; projection uses durable projection-v1 on both subjects. Each has explicit ACK, five-second AckWait, five delivery attempts, one pending ACK and pull batch 1.

The parent supplies resolved owned paths and a selected loopback port:

```text
server_name: "p100082-manual"
host: "127.0.0.1"
port: 14282
max_connections: 16
max_payload: 16384
jetstream {
  store_dir: "<absolute-owned-path>/.scratch/manual/jetstream"
  max_memory_store: 33554432
  max_file_store: 67108864
  sync_interval: always
}
```

The [pinned official parser](https://github.com/nats-io/nats-server/blob/v2.15.3/server/opts.go#L2621-L2628) recognizes sync_interval:always in the JetStream block. This synchronizes each message before acknowledgment as described by [NATS documentation](https://github.com/nats-io/nats.docs/blob/master/nats-concepts/jetstream/README.md). It does not turn one broker into a replicated or highly available service. Actual version/configuration/source, toolchain and binary identity must still be checked by the runtime harness. The [native build record](native-broker.md) explains the fixed source-tree proof and dependency update.

The adapter accepts only nats://127.0.0.1:PORT, the expected server name and exact pinned version. nats-py 2.17.0 has no public server-name/ID accessor; one documented adapter function reads its INFO metadata. No credentials, alternate hosts or server-selected URLs enter application configuration. Broker access is trusted local access, not a zero-trust boundary.

## Bounds and failure behavior

Domain records are capped at 100 per service; producer outboxes 200, consumer inboxes 400 and quarantine 100. Inbox identities are never automatically evicted. Full capacity is an explicit error. HTTP body uploads are at most 8192 bytes/three seconds; event parsing limits nesting and rejects duplicate keys/nonfinite numbers. SQLite files and sidecars are path/type/link checked; reopen cross-checks domain records, event hashes, inbox/outbox bindings and remaining stock.

Connection, publication, pull and acknowledgment calls have deadlines. Failed publication leaves its outbox pending. Network reconnect attempts occur in a bounded-delay outer loop without an unbounded reconnect buffer. Transient consumer storage failures request redelivery. A fifth delivered failure is durably quarantined when storage is usable. MaxDeliver alone is not a dead-letter queue: if failure evidence cannot be committed, the worker reports blocked instead of claiming disposal.

No ordering is promised across publishers, aggregates, retries or independently committed databases. Visibility is eventual. There is no atomic transaction spanning the three services and broker, and no exactly-once execution claim.

## Trusted interruption instrumentation

Inventory optionally accepts an inherited pipe through --commit-gate-fd. For one newly committed reservation it emits consumer_committed_before_ack, then waits at most 8 seconds outside the SQL transaction. The parent kills that exact process before ACK and restarts without instrumentation. EOF/timeout closes the broker connection and reports unhealthy rather than silently acknowledging. This flag is not exposed as an HTTP capability.

Process/listener ownership and real-runtime evidence belong to `scripts/demo.py`. `scripts/build_broker.py` prepares and revalidates the project-owned patched broker; `scripts/audit_broker.py` queries its bound package inventory. `scripts/prepare_broker.py` retains the original official-binary provenance path for the separately labeled baseline. `tests/test_broker.py` uses labeled protocol mocks and never substitutes them for the required real demonstration.
