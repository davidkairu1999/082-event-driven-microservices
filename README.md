# 082 — Event-Driven Microservices

Three independently running services process fictional orders through an actual local NATS JetStream broker. The order service commits an order and outbox event; inventory commits an inbox record, reservation and outcome outbox; projection builds an eventually consistent read model. Each process owns a separate SQLite database.

Delivery is at least once. An inbox makes committed local effects repeat-safe; it does not make execution or the three services' transactions globally exactly once. Unsupported event versions are rejected and quarantined. The independent version-upcaster challenge remains unimplemented.

## Installation

Use Python 3.12 on macOS arm64 or Linux amd64. The native helper builds the fixed stable NATS source with a verified Go toolchain and one pinned dependency update. This is a project-owned patched build, not the upstream release binary. No Docker, global broker installation or unrelated database is required.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements-dev.txt
.venv/bin/python -m pip install --no-deps --no-build-isolation -e .
.venv/bin/python -m pip check
mkdir -p .scratch evidence
.venv/bin/python -I scripts/build_broker.py --cache "$PWD/.cache/broker-build" > .scratch/native-build.json
export PROJECT100_BROKER_PROVENANCE="$(.venv/bin/python -c 'import json; from pathlib import Path; print(json.loads(Path(".scratch/native-build.json").read_text())["provenance_path"])')"
.venv/bin/python -I scripts/audit_broker.py --provenance "$PROJECT100_BROKER_PROVENANCE"
```

The build uses NATS 2.15.3 source commit `2a9066eb57ff4aa50d8e6a979bdfbd6a8b9db251`, Go 1.27.5 and `golang.org/x/crypto` 0.59.0. An actual linked-package scan completed 11 queries with zero returned advisories. The [original official-binary scan](docs/broker-audit-baseline.json) remains retained with seven findings. Neither result assesses host OS vulnerabilities, configuration or call-graph reachability. See the [native build and audit record](docs/native-broker.md).

## Running the demonstration

The repository's `scripts/demo.py` is the owned real-runtime harness. It revalidates the supplied provenance and binary hash, then starts an isolated broker and three actual service processes, then exercises publication, durable consumer redelivery after interruption, conflicting duplicates, invalid events, shortage outcomes, broker outage recovery and service restart. The harness owns its child processes/listeners and cleans them in `finally`.

```sh
PROJECT100_EVIDENCE_DIR="$PWD/evidence" .venv/bin/python scripts/demo.py
```

Read the resulting `evidence/runtime.json`; successful process exit alone does not replace its assertions. The final direct authoring run passed all six scenario checks and owned cleanup in 10.69 seconds. This single observation is not a performance benchmark. The installed-wheel verifier runs the same demonstration with an isolated installed package and retains `installed-runtime.json` separately. Keep `PROJECT100_BROKER_PROVENANCE` exported: the wheel verifier inherits it, verifies the external native artifact and does not recompile it.

## Running services manually

Create an owned scratch directory and a loopback NATS config using the fixed [broker configuration](docs/architecture.md). Run the verified binary returned by `build_broker.py --verify-provenance "$PROJECT100_BROKER_PROVENANCE"` with that config using `-c CONFIG_PATH`. Its `server_name` must match each command's `--broker-name`. Keep the broker and each service in its own foreground terminal; use Ctrl-C in those terminals to stop only the processes you started.

```sh
mkdir -p .scratch/manual
.venv/bin/eventservices provision --broker-url nats://127.0.0.1:14282 --broker-name p100082-manual

# Run these in three separate terminals from the project directory.
.venv/bin/eventservices serve --role order --database .scratch/manual/order.db --broker-url nats://127.0.0.1:14282 --broker-name p100082-manual --port 18082
.venv/bin/eventservices serve --role inventory --database .scratch/manual/inventory.db --broker-url nats://127.0.0.1:14282 --broker-name p100082-manual --port 18083
.venv/bin/eventservices serve --role projection --database .scratch/manual/projection.db --broker-url nats://127.0.0.1:14282 --broker-name p100082-manual --port 18084
```

The fixed broker resources must be provisioned before services connect. Existing incompatible stream/consumer configuration is rejected, never purged or silently overwritten. Services reconnect to the same trusted loopback endpoint after a broker outage. `/health` distinguishes process/database availability from broker connectivity; a 200 response does not mean projections are caught up.

Example request:

```sh
curl --fail-with-body http://127.0.0.1:18082/orders \
  -H 'content-type: application/json' \
  -d '{"idempotency_key":"example-order","sku":"widget-blue","quantity":2}'
```

Use the returned `order_id` with the order service's and projection service's `GET /orders/{order_id}`. Inspect inventory at `GET /stock` and `GET /reservations/{order_id}`. Fresh synthetic stock is five blue widgets and three green widgets.

## API

| Service | Endpoint | Behavior |
|---|---|---|
| All | GET /health, GET /stats | Bounded health and persisted counters |
| Order | POST /orders | Create order plus outbox atomically; exact replay 200, creation 201, conflicting key 409 |
| Order | GET /orders/{order_id} | Original event and pending/published outbox state |
| Inventory | GET /stock | Remaining fictional stock |
| Inventory | GET /reservations/{order_id} | Reserved/rejected outcome |
| Projection | GET /orders/{order_id} | Pending/reserved/rejected/awaiting_order view |
| Consumers | GET /inbox/{event_id} | Payload hash and real delivery metadata |
| Consumers | GET /quarantine | At most 100 bounded invalid/conflicting event records |

Order input has exactly `idempotency_key`, `sku` and `quantity`. Keys match `[a-z][a-z0-9-]{0,39}`; SKU is `widget-blue` or `widget-green`; quantity is a strict integer 1–20. HTTP bodies are limited to 8192 bytes and a three-second upload deadline. Unknown fields, duplicate JSON keys, nonfinite numbers and malformed events fail validation.

## Verification

```sh
.venv/bin/ruff check eventservices tests scripts
.venv/bin/ruff format --check eventservices tests scripts
.venv/bin/pytest --cov=eventservices --cov-branch --cov-report=term-missing
.venv/bin/python -m pip_audit -r requirements-dev.txt --require-hashes --disable-pip
.venv/bin/python -m build --no-isolation
.venv/bin/python scripts/verify_wheel.py
```

Broker adapters in unit tests are explicit protocol mocks; SQLite persistence, locks and HTTP validation use actual local implementations. Native-helper tests use labeled HTTP/subprocess fixtures. These tests do not count as real-broker or live OSV-query evidence. Read [verification](docs/verification.md) for measured source checks, the separate direct and installed runtime receipts, native audit scope and publication gates.

## Scope

This small local laboratory has one broker, one process per role, fixed schemas and bounded retained state. It has no payments, purchases, production authentication, cluster failover, automatic replay/reset or event upcaster. The local machine and workspace owner are trusted; hashes and reopen checks detect inconsistent stored records without claiming resistance to a malicious filesystem owner.

See [architecture](docs/architecture.md), [verification](docs/verification.md), [learning guide](docs/learning-guide.md) and [project report](docs/project-report.md). Personal review, walkthrough and an independently implemented change remain pending.


## Verified authoring release

The complete local release gate passed 137 tests, Ruff, dependency consistency, source/wheel builds and the clean installed-package recovery demonstration. Application-package coverage was 731/814 statements (89.80%) and 206/266 branches (77.44%). Python dependency audit: 54 distributions, zero known findings. The selected native binary completed 11 actual linked-package queries with zero returned advisories; its scope and the seven original findings remain separately documented. See [verification](docs/verification.md) for exact evidence. Published-commit CI is recorded separately in the batch checkpoint.
