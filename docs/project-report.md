# Project 082 report

Project: 082 — Event-Driven Microservices. Curriculum ID, title and order are preserved. Personal documentation review, code walkthrough and an independent change remain pending. Publication and downstream synchronization are tracked separately from implementation and runtime observations.

## Implemented scope

Three independent processes own separate SQLite databases and exchange fixed version-one fictional order/reservation events through actual local NATS JetStream. The application includes stable event IDs, correlation and causation links, transactional outboxes, durable consumer inboxes, inventory outcomes, eventual projections, bounded quarantine, strict validation and explicit commit/ACK boundaries.

The system permits repeated delivery while keeping committed local stock effects repeat-safe. Each database transaction is independent; there is no global exactly-once execution or transaction spanning the services and broker.

## Observed evidence

The final direct authoring demonstration passed all six scenario checks in 10.69 seconds. It exercised real publication and consumption, commit-before-ACK interruption and second delivery, duplicates and conflicts, invalid schema quarantine, shortage outcomes, broker outage with pending outbox recovery and three-service restart persistence. Owned process, listener, descriptor and temporary-state cleanup passed. The earlier 11.461-second run is a separate observation; neither is a benchmark.

The native runtime is a project-owned patched build of stable NATS 2.15.3 source, not an official release binary. Its verified Go 1.27.5 toolchain and single crypto 0.59.0 update address the versions identified by the original scan. The seven original advisory findings remain retained. Actual queries against the patched binary's 11 linked package/version records returned zero advisories; native OS, configuration, call graph and exploitability remain outside that scan.

Software fixture tests, actual broker runtime, installed-package checks and published-commit CI have distinct evidence scopes. Read [verification](verification.md) for measured gates and [native broker](native-broker.md) for build provenance and audit limitations. Full release status is established only after quality/publication checks and shared portfolio/index synchronization are verified.

## Résumé evidence draft

AI-assisted implementation draft: “Built a three-service event-driven order laboratory with independent SQLite stores and local NATS JetStream; demonstrated transactional outbox/inbox recovery, repeat-safe inventory effects, real commit-before-ACK redelivery and broker outage recovery, with bounded quarantine and verified native dependency provenance.”

This wording describes observed implementation scope. It does not claim independent authorship, production deployment, cluster failover, payments, a measured throughput target or completed personal learning. Add exact published commit, CI and portfolio evidence only after those gates succeed.

## Independent practice

Documentation review: pending. Personal walkthrough: pending. Independently implemented change: pending.

Reserved challenge: add a versioned event upcaster for an older synthetic event schema with replay tests. It remains unimplemented.

## Recorded local release gate

The full suite passed 137 tests with zero failures, errors or skips. Coverage measures the Python application package: 731/814 statements (89.80%) and 206/266 branches (77.44%); native broker code and infrastructure helpers are outside that coverage denominator. Ruff, pinned dependency consistency, the 54-distribution Python audit, source/wheel packaging and a clean installed-wheel real-runtime demonstration passed. The installed run took 10.494 seconds, separately from the 10.69-second direct run. All owned cleanup passed. The build, native audit and both demonstrations agree on the selected binary hash. Repeated local/installed/CI observations are not added as extra unique test cases. Exact published-commit CI remains externally recorded in the batch release ledger.
