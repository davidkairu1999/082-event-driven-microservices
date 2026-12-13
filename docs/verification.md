# Verification evidence and limitations

## Evidence boundaries

Unit tests cover strict schemas and identities, atomic stock/inbox/outbox commits, actual SQLite restart/locking/contention/corruption checks, out-of-order projection, duplicate/conflict preservation, HTTP bounds, descriptor validation and deterministic publisher/consumer failure behavior. Broker objects in protocol tests are explicit mocks. Native build/audit tests use explicit HTTP and subprocess fixtures; they do not establish live broker operation or actual OSV results.

The earlier focused service suite passed 91 tests. The separately frozen native-helper suite passed 46 tests. The subsequent aggregate release run passed 137 tests, as sealed below; this is the combined suite, not a sum of repeated executions. The HTTPX-backed Starlette TestClient emits an upstream deprecation warning; no result is suppressed. Final aggregate tests, coverage, packaging and publication evidence are recorded by the release checks below.

## Actual direct runtime

The first genuine patched-broker demonstration passed in 11.461 seconds. After the native helper freeze, a final direct run passed all six scenario checks in 10.69 seconds, with runtime receipt SHA256 `8dc93ace67284900ab5d992fedb6663e11b1317258b4f1c98f42b00cb6527966`. These are bounded single-run observations, not performance benchmarks.

The final direct run observed three independent HTTP service processes and an actual native NATS broker; durable consumer commit followed by interruption before ACK; actual second delivery; repeat-safe stock effects; conflicting duplicate, malformed and unsupported-version quarantine; insufficient-stock rejection and projection; a broker-down pending outbox followed by persistent-store recovery; and restart persistence across all three services. All owned processes, listeners, gate descriptors and temporary state were cleaned up.

Full local quality, the separate installed-package demonstration and published-commit CI remain separate release gates. Their eventual PASS must be based on their own receipts, not inferred from the direct run.

## Native build and audit

The [native build record](native-broker.md) documents the stable source commit, 598-file tree proof, verified Go 1.27.5 toolchain, exact crypto 0.59.0 update and binary binding. It is a project-owned patched build. The [immutable official-binary baseline](broker-audit-baseline.json) retains seven findings from 11 completed package/version queries. The initial actual patched linked-package scan completed 11 queries with zero returned advisories. The release scan is retained separately and must match the direct and installed runtime binary hashes.

Host OS packages, configuration, call-graph reachability and exploitability are unassessed. Native provenance alone is not a clean advisory result; a Python dependency audit cannot clear a Go binary.

## Release evidence

- `evidence/runtime.json`: direct actual-runtime assertions and cleanup.
- `evidence/installed-runtime.json`: separate installed-package actual-runtime assertions.
- `evidence/installed-wheel.json`: distribution identity, isolated import, runtime/stdout binding and cleanup.
- `evidence/quality.json`, `coverage.json` and `tests.xml`: aggregate source checks and statement/branch coverage.
- `evidence/tooling-audit.json`: hash-locked Python dependency audit.
- `evidence/native-build.json`: verified patched native build identity.
- `evidence/broker-audit.json`: actual linked-package advisory queries, separately retained from the baseline.
- Bounded retained child logs with hashes of their retained bytes.

A PASS applies only to the exact source, binary and receipt hashes it binds. An unsuccessful rerun invalidates an older aggregate PASS. The quality runner checks that the direct runtime, installed runtime and native audit use the verified build's same binary SHA256. CI is configured to build the pinned Linux variant, export its provenance to the isolated-wheel verifier and run the actual local stack; its eventual result is a separate platform observation.

The application makes committed local inventory effects repeat-safe. It does not claim exactly-once execution, a distributed transaction, replicated availability or resistance to a malicious workspace owner. No automatic replay/reset or old-schema upcaster is implemented.

## Recorded authoring verification — 2026-12-12 (America/New_York)

The full quality runner passed Ruff lint and format, pytest, dependency consistency, hash-locked dependency audit, source/wheel builds, and a clean installed-wheel real runtime demonstration.

- Tests: 137 collected, 0 failures, 0 errors, 0 skipped.
- Statements: 731/814 (89.80%).
- Branches: 206/266 (77.44%).
- Combined coverage: 86.76%.
- Dependency audit: 54 distributions, 0 known findings at audit time.
- Direct actual runtime: PASS; 6 named scenario checks, reported separately from pytest cases.
- Clean installed wheel: real network/process demonstration passed from outside the source tree; temporary environment removed.
- Scoped cleanup: every recorded direct and installed-runtime cleanup condition passed.

Measurements: [quality.json](quality.json), [direct runtime](runtime.json), [installed runtime](installed-runtime.json), and [captured demonstration](demo.txt). The two runtime executions are repeated verification, not distinct feature or test-case counts. Their timings are measurements of a tiny synthetic demonstration, not throughput or scalability benchmarks.

This authoring evidence is distinct from Linux GitHub Actions. The batch release checkpoint records the matching published SHA and successful CI run. Source fingerprints cover program, tests, runtime scripts and dependency/CI configuration; report sealing happens afterward. The authoring archive hash describes the archive built during that gate, before these measured reports were sealed. CI builds the published documentation too. Dependency audit coverage does not constitute a complete native-library or infrastructure security assessment. Personal documentation review, code walkthrough and independent practice remain pending.

The selected native broker is a locally built stable-source artifact at `2a9066eb57ff4aa50d8e6a979bdfbd6a8b9db251`, using `go1.27.5` and crypto `v0.59.0`. The actual linked-package OSV scan completed 11 queries with 0 returned advisory matches. This is separate from the Python audit and does not cover the host OS, broker configuration, unknown vulnerabilities or call-graph reachability. [Build provenance](broker-build.json), [selected native audit](broker-audit.json), and [original official-binary audit](broker-audit-baseline.json) preserve the exact scope and the original seven findings. Direct and installed runtime binary hashes match the selected audited build.
