"""Deterministic artifact/OSV protocol fixtures; these tests are not live scan evidence."""

import asyncio
import copy
import hashlib
import io
import json
import os
import sys
import tarfile
import time
from pathlib import Path

import httpx
import pytest

from scripts import audit_broker as audit
from scripts import build_broker as build
from scripts import prepare_broker as prepare


def encoded(value):
    return json.dumps(value).encode()


def fixture_sbom(binary=b"synthetic executable"):
    digest = hashlib.sha256(binary).hexdigest()

    def module(name, version, normalized=None):
        return {
            "name": name,
            "SPDXID": "SPDXRef-" + name,
            "versionInfo": version,
            "externalRefs": [
                {
                    "referenceType": "purl",
                    "referenceLocator": f"pkg:golang/{name}@{normalized or version}",
                }
            ],
        }

    value = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            module("github.com/nats-io/nats-server/v2", "v" + prepare.VERSION),
            module("stdlib", "go1.27.4", "1.27.4"),
            module("example.org/library/v2", "v2.1.0-beta.1"),
            {
                "name": "nats-server",
                "SPDXID": "SPDXRef-binary",
                "versionInfo": "sha256:" + digest,
                "primaryPackagePurpose": "FILE",
                "checksums": [{"algorithm": "SHA256", "checksumValue": digest}],
            },
        ],
    }
    return value, {"sbom_sha256": audit.sha256(encoded(value)), "binary_sha256": digest}


def checked_inventory(value, provenance):
    return audit.inventory(
        encoded(value), {**provenance, "sbom_sha256": audit.sha256(encoded(value))}
    )


def test_inventory_normalizes_only_stdlib_and_binds_binary():
    value, provenance = fixture_sbom()
    result = audit.inventory(encoded(value), provenance)
    targets = {item["query"]["package"]["name"]: item for item in result["queries"]}
    assert targets["stdlib"]["sbom_version"] == "go1.27.4"
    assert targets["stdlib"]["query"] == {
        "package": {"ecosystem": "Go", "name": "stdlib"},
        "version": "1.27.4",
    }
    assert targets["example.org/library/v2"]["query"]["version"] == "v2.1.0-beta.1"
    assert result["excluded_records"][0]["reason"] == "Binary identity, not a Go module"
    with pytest.raises(ValueError, match="provenance"):
        audit.inventory(encoded(value) + b" ", provenance)
    value["packages"][-1]["checksums"][0]["checksumValue"] = "0" * 64
    with pytest.raises(ValueError, match="bound"):
        checked_inventory(value, provenance)


@pytest.mark.parametrize(
    "change", ["missing_version", "bad_purl", "duplicate", "unknown", "no_stdlib", "empty"]
)
def test_inventory_fails_closed_instead_of_silently_omitting_modules(change):
    value, provenance = fixture_sbom()
    if change == "missing_version":
        del value["packages"][2]["versionInfo"]
    elif change == "bad_purl":
        value["packages"][2]["externalRefs"][0]["referenceLocator"] = "pkg:pypi/unrelated@1.0.0"
    elif change == "duplicate":
        value["packages"].append(copy.deepcopy(value["packages"][0]))
    elif change == "unknown":
        value["packages"].append({"name": "unknown", "versionInfo": "1", "SPDXID": "unknown"})
    elif change == "no_stdlib":
        del value["packages"][1]
    else:
        value["packages"] = []
    with pytest.raises(ValueError):
        checked_inventory(value, provenance)


@pytest.mark.parametrize("raw", [b'{"vulns":[],"vulns":[]}', b'{"x":NaN}', b'{"x":1e999}', b"\xff"])
def test_json_parser_rejects_duplicate_nonfinite_or_invalid_encoding(raw):
    with pytest.raises(ValueError):
        audit.decode(raw)


@pytest.fixture
def audit_environment(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    directory = tmp_path / ".cache/broker/fixture"
    directory.mkdir(parents=True)
    binary = directory / "nats-server"
    binary.write_bytes(b"synthetic executable")
    value, provenance = fixture_sbom(binary.read_bytes())
    (directory / "sbom.spdx.json").write_bytes(encoded(value))
    monkeypatch.setattr(
        audit,
        "prepare",
        lambda _cache: {
            **provenance,
            "status": "PASS",
            "binary": str(binary),
            "version": prepare.VERSION,
        },
    )
    return tmp_path, tmp_path / "evidence/broker-audit.json"


def run_audit(environment, handler):
    root, output = environment

    def streaming_response(request):
        response = handler(request)
        # MockTransport's json/content constructor is already consumed, unlike
        # the real network stream. Supply an actual asynchronous test stream.
        if response.is_stream_consumed:
            return httpx.Response(
                response.status_code,
                headers=response.headers,
                stream=Chunks([response.content]),
            )
        return response

    return audit.audit(
        root / ".cache/broker",
        output,
        transport=httpx.MockTransport(streaming_response),
        baseline=True,
    )


def test_complete_paginated_scan_preserves_findings_and_exact_requests(audit_environment):
    requests = []
    active = {"id": "GO-2099-0001", "aliases": ["CVE-2099-0001"], "modified": "2099-01-01"}
    withdrawn = {"id": "GO-2099-0002", "withdrawn": "2099-01-02"}

    def handler(request):
        query = json.loads(request.content)
        requests.append(query)
        assert request.url == audit.OSV_URL
        if query["package"]["name"] == "stdlib":
            if "page_token" not in query:
                return httpx.Response(200, json={"vulns": [active], "next_page_token": "next"})
            return httpx.Response(200, json={"vulns": [active, withdrawn]})
        return httpx.Response(200, json={})

    result = run_audit(audit_environment, handler)
    assert result["status"] == "FINDINGS" and result["scan_complete"]
    assert result["finding_instances"] == 1 and result["withdrawn_instances"] == 1
    assert result["unique_advisory_ids"] == [active["id"]]
    assert result["unique_cve_ids"] == active["aliases"]
    assert not result["actual_osv_queries"]  # Test fixtures never become real scan evidence.
    assert any(query.get("page_token") == "next" for query in requests)
    page = result["results"][1]["pages"][0]
    assert audit.sha256(page["response_utf8"].encode()) == page["response_sha256"]
    assert json.loads(audit_environment[1].read_text()) == result


@pytest.mark.parametrize(
    "response",
    [
        {"error": "unexpected"},
        {"vulns": None},
        {"vulns": [{}]},
        {"next_page_token": ""},
        {"vulns": [{"id": "GO-2099-0001", "aliases": "CVE-not-a-list"}]},
    ],
)
def test_malformed_http200_never_counts_as_clean(audit_environment, response):
    result = run_audit(audit_environment, lambda _: httpx.Response(200, json=response))
    assert result["status"] == "FAIL" and not result["scan_complete"]
    assert result["queries_completed"] == 0
    assert result["error"]["type"] == "ValueError"
    assert result["results"][0]["pages"][0]["response_bytes"] > 0


@pytest.mark.parametrize("failure", ["http", "pagination", "oversized", "compressed", "connection"])
def test_incomplete_scan_replaces_stale_pass_and_retains_partial_evidence(
    audit_environment, monkeypatch, failure
):
    root, output = audit_environment
    output.parent.mkdir()
    output.write_text('{"status":"PASS","scan_complete":true}')
    monkeypatch.setattr(audit, "MAX_RESPONSE_BYTES", 64)

    def handler(_request):
        if failure == "http":
            return httpx.Response(503, json={"error": "try later"})
        if failure == "pagination":
            return httpx.Response(200, json={"next_page_token": "repeated"})
        if failure == "oversized":
            return httpx.Response(200, content=b"x" * 65)
        if failure == "compressed":
            return httpx.Response(200, headers={"content-encoding": "br"}, stream=Chunks([]))
        raise httpx.ConnectError("synthetic connection failure")

    result = run_audit((root, output), handler)
    assert result["status"] == "FAIL" and not result["scan_complete"]
    assert json.loads(output.read_text())["status"] == "FAIL"
    assert result["results"][0]["pages"] and result["error"]
    assert result["error"]["type"] == {"http": "HTTPStatusError", "connection": "ConnectError"}.get(
        failure, "ValueError"
    )


def test_preparation_failure_invalidates_old_pass(audit_environment, monkeypatch):
    root, output = audit_environment
    output.parent.mkdir()
    output.write_text('{"status":"PASS"}')

    def unavailable(_cache):
        raise ValueError("fixture mismatch")

    monkeypatch.setattr(audit, "prepare", unavailable)
    result = run_audit((root, output), lambda _: pytest.fail("must not query OSV"))
    assert result["status"] == "FAIL" and not result["actual_osv_queries"]
    assert result["results"] == [] and json.loads(output.read_text())["status"] == "FAIL"


class Chunks(httpx.AsyncByteStream):
    def __init__(self, chunks, *, delay=0):
        self.chunks, self.delay, self.closed = chunks, delay, False

    async def __aiter__(self):
        for chunk in self.chunks:
            await asyncio.sleep(self.delay)
            yield chunk

    async def aclose(self):
        self.closed = True


def test_slow_trickle_is_cancelled_by_whole_request_deadline(audit_environment, monkeypatch):
    monkeypatch.setattr(audit, "REQUEST_SECONDS", 0.04)
    stream = Chunks([b" "] * 1000, delay=0.005)
    started = time.monotonic()
    result = run_audit(audit_environment, lambda _: httpx.Response(200, stream=stream))
    assert result["status"] == "FAIL" and result["error"]["type"] == "TimeoutError"
    assert time.monotonic() - started < 1 and stream.closed
    assert 0 < result["results"][0]["pages"][0]["response_bytes"] < 1000


def test_page_budget_and_aggregate_bytes_are_not_silent_truncation(audit_environment, monkeypatch):
    monkeypatch.setattr(audit, "MAX_PAGES", 2)
    calls = []

    def page(_request):
        calls.append(True)
        return httpx.Response(200, json={"next_page_token": str(len(calls))})

    result = run_audit(audit_environment, page)
    assert result["status"] == "FAIL" and result["queries_completed"] == 0
    assert len(result["results"][0]["pages"]) == 2
    monkeypatch.setattr(audit, "MAX_TOTAL_RESPONSE_BYTES", 1)
    result = run_audit(audit_environment, lambda _: httpx.Response(200, json={}))
    assert result["status"] == "FAIL" and not result["scan_complete"]
    assert result["retained_response_bytes"] == 0


def test_changed_binary_prevents_any_osv_queries(audit_environment):
    root, _ = audit_environment
    (root / ".cache/broker/fixture/nats-server").write_bytes(b"replaced")
    result = run_audit(audit_environment, lambda _: pytest.fail("must not query changed binary"))
    assert result["status"] == "FAIL" and result["results"] == []


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "directory"])
def test_output_and_input_path_guards_preserve_unsafe_targets(tmp_path, monkeypatch, kind):
    monkeypatch.chdir(tmp_path)
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    output = evidence / "audit.json"
    original = tmp_path / "original"
    original.write_bytes(b"preserve")
    if kind == "symlink":
        output.symlink_to(original)
    elif kind == "hardlink":
        os.link(original, output)
    elif kind == "fifo":
        os.mkfifo(output)
    else:
        output.mkdir()
    with pytest.raises(ValueError):
        audit.audit(tmp_path / ".cache", output)
    assert original.read_bytes() == b"preserve"


def test_cache_mismatch_is_preserved_and_does_not_download(tmp_path, monkeypatch):
    path = tmp_path / "archive"
    path.write_bytes(b"incorrect")
    monkeypatch.setattr(prepare.httpx, "AsyncClient", lambda **_: pytest.fail("must not download"))
    with pytest.raises(ValueError):
        prepare.download(path, "https://example.invalid", 9, "0" * 64, tmp_path)
    assert path.read_bytes() == b"incorrect"


def test_setup_total_deadline_cancels_slow_download_without_publishing(tmp_path, monkeypatch):
    original_client, original_timeout = httpx.AsyncClient, asyncio.timeout
    stream = Chunks([b"x"] * 1000, delay=0.005)
    requested_deadlines = []

    def deadline(seconds):
        requested_deadlines.append(seconds)
        return original_timeout(0.04)

    monkeypatch.setattr(prepare.asyncio, "timeout", deadline)
    monkeypatch.setattr(
        prepare.httpx,
        "AsyncClient",
        lambda **kwargs: original_client(
            **kwargs, transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=stream))
        ),
    )
    output = tmp_path / "archive"
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        prepare.download(output, "https://example.invalid/archive", 1000, "0" * 64, tmp_path)
    assert requested_deadlines == [60]
    assert time.monotonic() - started < 1 and stream.closed and not output.exists()


def test_setup_rejects_insecure_redirect_before_following_it(tmp_path, monkeypatch):
    original_client = httpx.AsyncClient
    requested = []

    def handler(request):
        requested.append(str(request.url))
        return httpx.Response(307, headers={"location": "http://example.invalid/insecure"})

    monkeypatch.setattr(
        prepare.httpx,
        "AsyncClient",
        lambda **kwargs: original_client(**kwargs, transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(ValueError, match="insecure"):
        prepare.download(
            tmp_path / "archive", "https://example.invalid/secure", 1, "0" * 64, tmp_path
        )
    assert requested == ["https://example.invalid/secure"]
    assert not (tmp_path / "archive").exists()


@pytest.mark.parametrize("kind", ["traversal", "symlink", "fifo"])
def test_setup_rejects_archive_paths_and_special_files(tmp_path, monkeypatch, kind):
    monkeypatch.chdir(tmp_path)
    target = prepare.ARTIFACTS[("Darwin", "arm64")]
    name = f"nats-server-v{prepare.VERSION}-{target['platform']}"
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for filename in ["LICENSE", "nats-server"]:
            member = tarfile.TarInfo(f"{name}/{filename}")
            member.size = 4
            archive.addfile(member, io.BytesIO(b"test"))
        bad = tarfile.TarInfo(f"{name}/../outside" if kind == "traversal" else f"{name}/special")
        if kind == "symlink":
            bad.type, bad.linkname = tarfile.SYMTYPE, "outside"
        elif kind == "fifo":
            bad.type = tarfile.FIFOTYPE
        archive.addfile(bad)
    monkeypatch.setattr(prepare.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(prepare.platform, "machine", lambda: "arm64")
    monkeypatch.setattr(
        prepare, "download", lambda path, *_: output.getvalue() if path.suffix == ".gz" else b"{}"
    )
    with pytest.raises(ValueError, match="archive"):
        prepare.prepare(tmp_path / ".cache/broker")
    assert not (tmp_path / "outside").exists()


def test_immutable_existing_file_is_never_replaced(tmp_path):
    path = tmp_path / "binary"
    prepare.immutable(path, b"original", tmp_path, 0o755)
    before = path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns
    with pytest.raises(ValueError, match="preserving"):
        prepare.immutable(path, b"changed", tmp_path, 0o755)
    assert (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns) == before


def synthetic_build_information():
    text = "fixture: go1.27.5\n\tpath\tgithub.com/nats-io/nats-server/v2\n"
    text += "\tmod\tgithub.com/nats-io/nats-server/v2\t(devel)\t\n"
    for name, version in build.EXPECTED_DEPENDENCIES.items():
        text += f"\tdep\t{name}\t{version}\th1:fixture\n"
    return text + "\tbuild\tCGO_ENABLED=0\n\tbuild\t-trimpath=true\n"


@pytest.fixture
def fixed_cache(tmp_path, monkeypatch):
    """Small protocol fixture; it never compiles or claims to be a real broker."""
    monkeypatch.setattr(build, "ROOT", tmp_path)
    cache = tmp_path / ".cache/broker-build"
    directory = cache / "darwin-arm64"
    directory.mkdir(parents=True)
    before_mod = b"module github.com/nats-io/nats-server/v2\nrequire golang.org/x/crypto v0.58.0\n"
    before_sum = b"existing fixture h1:retained\n"
    source_files = {"go.mod": (before_mod, 0o644), "go.sum": (before_sum, 0o644)}
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for name, (content, mode) in source_files.items():
            member = tarfile.TarInfo("nats-server-" + build.SOURCE_COMMIT + "/" + name)
            member.size, member.mode = len(content), mode
            archive.addfile(member, io.BytesIO(content))
    source = output.getvalue()
    (cache / "source.tar.gz").write_bytes(source)
    monkeypatch.setattr(build, "SOURCE_BYTES", len(source))
    monkeypatch.setattr(build, "SOURCE_HASH", build.digest(source))
    monkeypatch.setattr(build, "SOURCE_TREE", build.git_tree(source_files))
    tool = b"synthetic toolchain archive; never executed"
    target = {"platform": "darwin-arm64", "bytes": len(tool), "sha256": build.digest(tool)}
    monkeypatch.setattr(build, "target_platform", lambda: target)
    (cache / "go1.27.5.darwin-arm64.tar.gz").write_bytes(tool)
    binary = b"synthetic broker; never executed"
    files = {
        "nats-server": binary,
        "inventory.json": build.json_bytes(
            build.linked_inventory(synthetic_build_information(), build.digest(binary))
        ),
        "go.mod.before": before_mod,
        "go.mod.after": before_mod.replace(b"v0.58.0", b"v0.59.0"),
        "go.sum.before": before_sum,
        "go.sum.after": before_sum + b"\n".join(sorted(build.CRYPTO_SUM_LINES)) + b"\n",
        "dependency-diffs.json": b"{}",
    }
    for name, raw in files.items():
        (directory / name).write_bytes(raw)
    provenance = {
        "status": "PASS",
        "version": build.VERSION,
        "source_commit": build.SOURCE_COMMIT,
        "source_tree": build.SOURCE_TREE,
        "source_files_verified": len(source_files),
        "toolchain_version": build.GO_VERSION,
        "crypto_override": build.CRYPTO_VERSION,
        "platform": "darwin-arm64",
        "binary": str(directory / "nats-server"),
        "binary_sha256": build.digest(binary),
        "inventory_path": str(directory / "inventory.json"),
        "temporary_build_state_removed": True,
        "commands": [{"exit_code": 0, "owned_process_group_stopped": True} for _ in range(7)],
        "bound_files": [
            {
                "relative_path": "darwin-arm64/" + name,
                "bytes": len(raw),
                "sha256": build.digest(raw),
            }
            for name, raw in files.items()
        ],
    }
    path = directory / "provenance.json"
    path.write_bytes(build.json_bytes(provenance))
    return path, provenance


def test_fixed_provenance_verifies_from_another_cwd_without_writes(
    fixed_cache, tmp_path, monkeypatch
):
    path, _ = fixed_cache
    other = tmp_path / ".scratch/runtime/nested"
    other.mkdir(parents=True)
    monkeypatch.chdir(other)
    before = {
        str(p): (p.read_bytes(), p.stat().st_mtime_ns)
        for p in path.parent.rglob("*")
        if p.is_file()
    }
    result = build.verify_provenance(path)
    assert result["cache_revalidated"] and result["provenance_path"] == str(path)
    assert before == {
        str(p): (p.read_bytes(), p.stat().st_mtime_ns)
        for p in path.parent.rglob("*")
        if p.is_file()
    }
    native = audit.fixed_inventory((path.parent / "inventory.json").read_bytes(), result)
    assert native["kind"] == "actual_linked_go_build_information"
    assert native["queries"][-1]["query"]["version"] == "1.27.5"


def test_fixed_audit_uses_supplied_provenance_without_building(fixed_cache, tmp_path, monkeypatch):
    path, _ = fixed_cache
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(audit, "verify_provenance", build.verify_provenance)
    monkeypatch.setattr(
        audit, "build", lambda _: pytest.fail("supplied provenance must not compile")
    )
    result = audit.audit(
        path.parent.parent,
        tmp_path / "evidence/patched.json",
        provenance_path=path,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=Chunks([b"{}"]))),
    )
    assert result["status"] == "PASS" and result["broker_variant"] == "owned_patched_build"
    assert result["scan_complete"] and not result["actual_osv_queries"]
    assert result["inventory"]["kind"] == "actual_linked_go_build_information"


@pytest.mark.parametrize("corruption", ["binary", "inventory_list", "cleanup", "extra_dependency"])
def test_fixed_cache_corruption_never_reuses_a_pass(fixed_cache, corruption):
    path, provenance = fixed_cache
    if corruption == "binary":
        (path.parent / "nats-server").write_bytes(b"changed")
    elif corruption == "inventory_list":
        provenance["bound_files"] = []
    elif corruption == "cleanup":
        provenance["commands"][0]["owned_process_group_stopped"] = False
    else:
        changed = path.parent / "go.mod.after"
        changed.write_bytes(changed.read_bytes() + b"require unapproved.example/module v1.0.0\n")
        record = next(
            row
            for row in provenance["bound_files"]
            if row["relative_path"].endswith("go.mod.after")
        )
        record.update(bytes=changed.stat().st_size, sha256=build.digest(changed.read_bytes()))
    path.write_bytes(build.json_bytes(provenance))
    with pytest.raises(ValueError):
        build.verify_provenance(path)


def test_build_info_rejects_unapproved_versions_and_toolchains():
    raw = synthetic_build_information()
    for modified in [
        raw.replace("go1.27.5", "go1.27.4"),
        raw.replace("v0.59.0", "v0.61.0"),
        raw.replace("CGO_ENABLED=0", "CGO_ENABLED=1"),
        raw + "\t=>\telsewhere\n",
    ]:
        with pytest.raises(ValueError):
            build.linked_inventory(modified, "0" * 64)


def test_build_environment_is_owned_and_preserves_home(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "ROOT", tmp_path)
    original_home = os.environ.get("HOME")
    monkeypatch.setenv("GOAUTH", "git credential")
    cache = tmp_path / ".cache/build"
    cache.mkdir(parents=True)
    env = build.build_environment(
        cache, cache / "go", tmp_path / ".scratch/tmp", {"goos": "linux", "goarch": "amd64"}
    )
    assert env.get("HOME") == original_home and env["GOAUTH"] == "off"
    assert env["GOENV"] == "off" and env["GOTOOLCHAIN"] == "local" and env["GOVCS"] == "off"
    assert env["GOPROXY"] == "https://proxy.golang.org" and env["GOSUMDB"] == "sum.golang.org"
    assert (cache / "telemetry/mode").read_bytes() == b"off\n"
    for key in ["GOCACHE", "GOMODCACHE", "GOPATH", "TMPDIR", "TEST_TELEMETRY_DIR"]:
        assert Path(env[key]).is_relative_to(tmp_path)


def test_owned_command_timeout_retains_partial_output_and_cleans_group(tmp_path):
    records = []
    with pytest.raises(TimeoutError):
        build.command(
            [sys.executable, "-c", "import time; print('partial',flush=True); time.sleep(10)"],
            tmp_path,
            dict(os.environ),
            time.monotonic() + 0.1,
            records,
        )
    assert records[0]["timed_out"] and records[0]["owned_process_group_stopped"]
    assert "partial" in records[0]["stdout"] and records[0]["exit_code"] != 0
