# Learning guide — pending personal work

Implementation evidence and personal learning are separate. Documentation review, a personal code walkthrough and an independently implemented change remain pending.

Start with one fictional order. Follow the POST handler into the transaction that creates its outbox row. Identify the exact line where the database transaction ends and the later point where a PubAck permits marking the row published.

Next, trace the consumer's inbox lookup, stock reservation and outcome outbox. Explain why killing inventory after SQL commit but before ACK may repeat delivery without repeating stock changes. Compare stream sequence, event ID and delivery count: they describe different identities.

Inspect a conflicting duplicate and an unsupported schema. Explain why the original inbox record is preserved and why quarantine must commit before ACK. Check what happens when quarantine itself is full.

Read the projection code and its out-of-order test. Explain why a late order-created event cannot overwrite a completed reservation outcome and why the system still provides no total order across independent publishers.

Finally inspect the actual runtime receipts, native audit and Linux CI result. Distinguish local unit-test mocks, real SQLite tests and observed broker/process recovery. Do not infer an unmeasured throughput, latency, availability or security guarantee.

## Concepts and read order

An outbox is durable work waiting for publication. An inbox records accepted event identity so repeated delivery does not repeat a committed effect. ACK tells the broker that a delivery can stop; it is separate from a database commit. Eventual consistency means another service may temporarily show an older or incomplete view.

Read `eventservices/models.py`, `store.py`, `broker.py`, `api.py`, then `scripts/demo.py`. Follow their corresponding tests and the actual runtime receipt. Read `scripts/build_broker.py` and `audit_broker.py` last to separate software behavior, artifact integrity and vulnerability-query scope.

## Prediction, debugging and interview practice

- Predict the stock, inbox, outbox and delivery count after a crash before commit, after commit but before ACK, and after ACK. Check each prediction against retained test or runtime evidence.
- Explain why an HTTP 200 health response does not prove the projection has caught up. Locate the durable state and broker metadata needed to diagnose a pending order.
- Trace a broker outage without deleting a database or purging the stream. Explain which outbox remains pending and what a successful PubAck changes.
- Explain why event ID, correlation ID, stream sequence and delivery count cannot replace one another.
- Describe why eleven zero-advisory package queries do not prove a secure deployment, and why the patched broker must not be called the official binary.

These are pending learner exercises; automation has not completed them on the learner's behalf.

## Reserved independent challenge

Add a versioned event upcaster for an older synthetic schema with replay tests. This challenge is deliberately unimplemented. Before attempting it, design how event identity, canonical hashes and conflicting duplicates should behave across versions, then implement and verify the change independently.

No personal learning completion is recorded by this repository's automation.
