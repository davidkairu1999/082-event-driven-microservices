# Native broker build and audit

The runtime uses a project-owned patched build of stable NATS Server 2.15.3. It is not the upstream release binary. The original official binary and its seven advisory findings remain documented in [broker-audit-baseline.json](broker-audit-baseline.json); those findings were not suppressed or relabeled as passing.

## Fixed inputs and measured build

| Input | Bound value |
|---|---|
| Stable source commit | `2a9066eb57ff4aa50d8e6a979bdfbd6a8b9db251` |
| Source Git tree | `8284e5b53cafdfa0a1c1f135bbc80ce780939555` |
| Source archive SHA256 | `82a7b50d5a49e385177ad4c0d05f6e5a8fd423df2026d9162a7f718398689b79` |
| Verified source files | 598 |
| Official Go toolchain | 1.27.5, separately pinned archives for Darwin arm64 and Linux amd64 |
| Only dependency version change | `golang.org/x/crypto` 0.58.0 → 0.59.0 |
| Authoring Darwin binary SHA256 | `55b0d1fe019560e3e319062dc28565962309e11ab048a16f4f3379aa25a9cf7b` |

The helper verifies the fixed source archive, reconstructs its Git tree and compares all 598 files before patching. It records exactly one `go.mod` version-line change and two `go.sum` additions. Other source files and dependency versions remain unchanged. No Git checkout is created or changed. Source, archive/toolchain hashes, dependency diffs, actual `go version -m` output, linked inventory and final binary hash are retained in the provenance cache.

The first successful authoring build took 45.89 seconds overall, including a 34.29-second compile. These are one local run's observations, not cross-platform or reproducibility benchmarks. All seven subprocess commands exited successfully, their owned process groups stopped, and temporary build state was removed. An earlier missing-crypto-checksum build failure was retained separately; explicitly downloading the already approved module supplied that checksum without widening dependency versions.

Upstream references: [fixed NATS source](https://github.com/nats-io/nats-server/tree/2a9066eb57ff4aa50d8e6a979bdfbd6a8b9db251), [official Go downloads](https://go.dev/dl/) and [Go module authentication](https://go.dev/ref/mod#authenticating).

## Reuse and isolation

Follow the README setup commands. `build_broker.py --cache PATH` prints JSON containing `provenance_path`, `binary`, `binary_sha256`, source/toolchain identities and cleanup observations. `--verify-provenance PATH` revalidates an existing build without compiling or starting a broker. The demonstration requires `PROJECT100_BROKER_PROVENANCE`, rechecks it before use and separately checks the binary bytes and version. The clean installed-wheel run inherits this native-artifact reference and imports the Python application from its isolated installation.

Toolchain, module, compiler and temporary caches stay beneath this project. Build subprocesses use `GOTOOLCHAIN=local`, `GOENV=off`, `GOAUTH=off`, `GOVCS=off`, a fixed HTTPS Go proxy and checksum database, `CGO_ENABLED=0`, `GOMAXPROCS=2` and build parallelism one. HOME and global Git/Go settings are unchanged. The owned `TEST_TELEMETRY_DIR` contains an `off` mode file before every Go subprocess, following the pinned [Go telemetry directory mechanism](https://github.com/golang/go/blob/go1.27.5/src/cmd/internal/telemetry/counter/counter.go#L20-L23). Merely setting the reporting variables `GOTELEMETRY` or `GOTELEMETRYDIR` would not establish isolation.

Downloads, extraction, subprocess lifetimes and output sizes are bounded. Cache inputs reject redirected or unsafe file types. Hashes and exact manifests detect inconsistent artifacts within a trusted local workspace; they do not protect against an operating-system owner who can rewrite the verifier and its records.

## Actual advisory queries

The baseline made 11 actual OSV package/version queries against the official SPDX inventory. It returned seven advisory IDs, including six CVE aliases, across Go 1.27.4 and crypto 0.58.0. Its original JSON is retained byte-for-byte with SHA256 `224daa1282a1d5bfb673dc63fb933a053f6468066449257201d7af5289730ebe`; it contained no private local path requiring redaction.

| Advisory | Package/version and reported affected area |
|---|---|
| [GO-2026-5932](https://vuln.go.dev/ID/GO-2026-5932.json) | crypto 0.58.0: unmaintained OpenPGP package and subpackages |
| [GO-2026-7037](https://vuln.go.dev/ID/GO-2026-7037.json) | stdlib 1.27.4: multipart/header continuation allocations |
| [GO-2026-7038](https://vuln.go.dev/ID/GO-2026-7038.json) | stdlib 1.27.4: excessive JSON decode error work |
| [GO-2026-7039](https://vuln.go.dev/ID/GO-2026-7039.json) | stdlib 1.27.4: multipart headers retaining memory beyond counted limits |
| [GO-2026-7049](https://vuln.go.dev/ID/GO-2026-7049.json) | stdlib 1.27.4: HTTPS proxy connection-pool keying |
| [GO-2026-7051](https://vuln.go.dev/ID/GO-2026-7051.json) | stdlib 1.27.4: costly IDNA hostname conversion |
| [GO-2026-7052](https://vuln.go.dev/ID/GO-2026-7052.json) | stdlib 1.27.4: backend HTTP trailer deduplication work |

The patched binary's actual linked inventory contains nine dependency modules, the main NATS module and stdlib 1.27.5. All 11 package/version queries completed with zero returned advisories in the initial patched scan. The main module's build-info version is `(devel)`; its queried 2.15.3 source version is independently bound to the fixed source commit and recorded crypto override. This is not an unmodified official binary claim.

The audit uses the [OSV query API](https://google.github.io/osv.dev/post-v1-query/), retains bounded raw responses and follows pagination to completion. Incomplete queries fail rather than inheriting an earlier PASS. Mocked HTTP tests are distinct from actual network queries. Fresh quality-gate audit output is retained separately from the immutable baseline.

Neither scan assesses native host OS packages, shared libraries, broker configuration, call-graph/symbol reachability, exploitability, undeclared dependencies or unknown vulnerabilities. Zero returned advisories means zero findings in the stated package/version query scope. Python dependency auditing is a separate check.
