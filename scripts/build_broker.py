"""Build a locally owned NATS 2.15.3 derivative with a pinned patched Go toolchain.

No Git checkout, global Go configuration, compiler auto-download or broker startup.
The retained official binary remains separate. Only go.mod/go.sum may change.
"""

import argparse
import difflib
import hashlib
import importlib.util
import io
import json
import os
import platform
import signal
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
SOURCE_COMMIT = "2a9066eb57ff4aa50d8e6a979bdfbd6a8b9db251"
SOURCE_TREE = "8284e5b53cafdfa0a1c1f135bbc80ce780939555"
SOURCE_HASH = "82a7b50d5a49e385177ad4c0d05f6e5a8fd423df2026d9162a7f718398689b79"
SOURCE_BYTES = 3349478
VERSION = "2.15.3"
GO_VERSION = "go1.27.5"
CRYPTO_VERSION = "v0.59.0"
CRYPTO_SUM_LINES = {
    b"golang.org/x/crypto v0.59.0 h1:xS2jhqYbzNrpvkWP2YTDf4TJwBy3ykR03i8vFDxEc7c=",
    b"golang.org/x/crypto v0.59.0/go.mod h1:veDyUwATGs3c+vN3VfTbzViMGXeTBk3WyhBOkn+F/4U=",
}
BUILD_SECONDS = 600
TOOLCHAINS = {
    ("Darwin", "arm64"): {
        "platform": "darwin-arm64",
        "goos": "darwin",
        "goarch": "arm64",
        "bytes": 68324942,
        "sha256": "fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0",
    },
    ("Linux", "x86_64"): {
        "platform": "linux-amd64",
        "goos": "linux",
        "goarch": "amd64",
        "bytes": 70771336,
        "sha256": "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91",
    },
}
EXPECTED_DEPENDENCIES = {
    "github.com/antithesishq/antithesis-sdk-go": "v0.9.0-default-no-op",
    "github.com/klauspost/compress": "v1.20.4",
    "github.com/minio/highwayhash": "v1.0.4",
    "github.com/nats-io/jwt/v2": "v2.8.3",
    "github.com/nats-io/nkeys": "v0.4.17",
    "github.com/nats-io/nuid": "v1.0.1",
    "golang.org/x/crypto": CRYPTO_VERSION,
    "golang.org/x/sys": "v0.50.0",
    "golang.org/x/time": "v0.16.0",
}

# A fixed sibling import also works under `python -I scripts/build_broker.py`.
_spec = importlib.util.spec_from_file_location(
    "project082_official_artifacts", ROOT / "scripts/prepare_broker.py"
)
_artifacts = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_artifacts)
guarded, immutable, download = _artifacts.guarded, _artifacts.immutable, _artifacts.download


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def owned(path, directory=False):
    path = Path(path).absolute()
    if not any(path.is_relative_to(ROOT / area) for area in (".cache", ".scratch")):
        raise ValueError("broker build artifacts must remain in owned project storage")
    return guarded(path, ROOT, directory=directory)


def read(path, maximum=4_000_000):
    path = owned(path)
    if path.stat().st_size > maximum:
        raise ValueError("broker build input exceeds bound")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        raise ValueError("broker build input grew beyond bound")
    return raw


def json_bytes(value):
    return (json.dumps(value, indent=2, allow_nan=False) + "\n").encode()


def archive_files(raw, top, maximum, count_limit):
    """Reject links, traversal, duplicate paths and decompression excess before extraction."""
    result, total = {}, 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as bundle:
        for count, member in enumerate(bundle, 1):
            parts = PurePosixPath(member.name).parts
            if (
                count > count_limit
                or not parts
                or parts[0] != top
                or PurePosixPath(member.name).is_absolute()
                or ".." in parts
                or not (member.isdir() or member.isfile())
            ):
                raise ValueError("unsafe or excessive broker build archive")
            if member.isdir():
                continue
            relative = str(PurePosixPath(*parts[1:]))
            if relative in result or relative == "." or not 0 <= member.size <= 80_000_000:
                raise ValueError("invalid broker archive file")
            total += member.size
            if total > maximum:
                raise ValueError("broker archive uncompressed limit exceeded")
            with bundle.extractfile(member) as stream:
                content = stream.read(member.size + 1)
            if len(content) != member.size:
                raise ValueError("incomplete broker archive member")
            result[relative] = (content, 0o755 if member.mode & 0o111 else 0o644)
    return result


def git_tree(files):
    """Compute Git's tree identity directly, without creating or operating a Git repository."""
    tree = {}
    for path, (raw, mode) in files.items():
        parts = PurePosixPath(path).parts
        node = tree
        for part in parts[:-1]:
            node = node.setdefault(part, {})
            if not isinstance(node, dict):
                raise ValueError("file/directory collision")
        if parts[-1] in node:
            raise ValueError("duplicate source tree path")
        node[parts[-1]] = (raw, mode)

    def object_hash(kind, raw):
        return hashlib.sha1(kind + b" " + str(len(raw)).encode() + b"\0" + raw).digest()

    def descend(node):
        output = bytearray()
        for name, value in sorted(
            node.items(), key=lambda item: item[0] + ("/" if isinstance(item[1], dict) else "")
        ):
            if isinstance(value, dict):
                mode, sha = "40000", descend(value)
            else:
                raw, permissions = value
                mode, sha = (
                    ("100755" if permissions == 0o755 else "100644"),
                    object_hash(b"blob", raw),
                )
            output.extend(mode.encode() + b" " + name.encode() + b"\0" + sha)
        return object_hash(b"tree", bytes(output))

    return descend(tree).hex()


def materialize(files, directory):
    owned(directory, True)
    if directory.exists():
        if not directory.is_dir():
            raise ValueError("archive destination is not a directory")
        actual = {str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()}
        if actual != set(files):
            raise ValueError("cached toolchain file inventory differs")
        for name, (raw, _mode) in files.items():
            if read(directory / name, 80_000_000) != raw:
                raise ValueError("cached toolchain file differs")
        return
    directory.mkdir()
    for name, (raw, mode) in files.items():
        path = directory / name
        owned(path.parent, True).mkdir(parents=True, exist_ok=True)
        immutable(path, raw, ROOT, mode)


def build_environment(cache, toolchain, temporary, target):
    # Keep HOME unchanged. Exact Go1.27.5 telemetry code supports this test-directory
    # override; its precreated off mode prevents global counters/config writes.
    telemetry = owned(cache / "telemetry", True)
    telemetry.mkdir(exist_ok=True)
    immutable(telemetry / "mode", b"off\n", ROOT)
    paths = {
        "GOCACHE": cache / "go-cache",
        "GOMODCACHE": cache / "go-modules",
        "GOPATH": cache / "go-path",
        "TMPDIR": temporary,
    }
    for path in paths.values():
        owned(path, True).mkdir(parents=True, exist_ok=True)
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("GO", "GIT_"))
        and key not in {"CGO_ENABLED", "TEST_TELEMETRY_DIR", "TMPDIR", "TEMP", "TMP"}
    }
    environment.update({key: str(value) for key, value in paths.items()})
    environment.update(
        {
            "GOROOT": str(toolchain),
            "GOTOOLCHAIN": "local",
            "GOENV": "off",
            "GOAUTH": "off",
            "GOPROXY": "https://proxy.golang.org",
            "GOSUMDB": "sum.golang.org",
            "GOVCS": "off",
            "GONOPROXY": "",
            "GONOSUMDB": "",
            "GOPRIVATE": "",
            "GOFLAGS": "",
            "CGO_ENABLED": "0",
            "GOMAXPROCS": "2",
            "GOOS": target["goos"],
            "GOARCH": target["goarch"],
            "TEST_TELEMETRY_DIR": str(telemetry),
        }
    )
    return environment


def group_alive(pid):
    try:
        os.killpg(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def command(arguments, cwd, environment, deadline, records):
    budget = min(300, deadline - time.monotonic())
    if budget <= 0:
        raise TimeoutError("owned broker build deadline exceeded")
    record = {
        "arguments": arguments,
        "exit_code": None,
        "timed_out": False,
        "owned_process_group_stopped": False,
    }
    records.append(record)
    started = time.monotonic()
    process = subprocess.Popen(
        arguments,
        cwd=cwd,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    try:
        try:
            output, _ = process.communicate(timeout=budget)
        except subprocess.TimeoutExpired as error:
            record["timed_out"] = True
            record["stdout"] = (error.output or b"")[:4_000_000].decode("utf-8", errors="replace")
            raise TimeoutError("owned broker command exceeded deadline") from None
    finally:
        for sig, wait in ((signal.SIGTERM, 3), (signal.SIGKILL, 2)):
            process.poll()
            if not group_alive(process.pid):
                break
            os.killpg(process.pid, sig)
            until = time.monotonic() + wait
            while group_alive(process.pid) and time.monotonic() < until:
                process.poll()
                time.sleep(0.02)
        process.wait(timeout=1)
        record.update(
            exit_code=process.returncode,
            observed_seconds=time.monotonic() - started,
            owned_process_group_stopped=not group_alive(process.pid),
        )
    if len(output) > 4_000_000:
        raise ValueError("broker command output exceeds bound")
    record["stdout"] = output.decode("utf-8", errors="replace")
    if record["exit_code"] or not record["owned_process_group_stopped"]:
        raise RuntimeError("owned broker command failed; inspect retained receipt")
    return output.decode()


def linked_inventory(text, binary_sha):
    lines = text.splitlines()
    if not lines or not lines[0].endswith(": " + GO_VERSION):
        raise ValueError("built executable toolchain differs")
    dependencies, main, settings = {}, None, {}
    for line in lines[1:]:
        fields = line.strip().split("\t")
        if fields[0] == "mod":
            if main is not None or fields[1:3] != ["github.com/nats-io/nats-server/v2", "(devel)"]:
                raise ValueError("unexpected main module")
            main = fields[1]
        elif fields[0] == "dep":
            if len(fields) != 4 or fields[1] in dependencies or not fields[3].startswith("h1:"):
                raise ValueError("unexpected dependency build information")
            dependencies[fields[1]] = (fields[2], fields[3])
        elif fields[0] == "build":
            key, value = fields[1].split("=", 1)
            settings[key] = value
        elif fields[0] not in {"path"}:
            raise ValueError("unexpected replacement or build-information record")
    if (
        main is None
        or {name: value[0] for name, value in dependencies.items()} != EXPECTED_DEPENDENCIES
    ):
        raise ValueError("linked dependency versions differ from the approved minimal patch")
    if settings.get("CGO_ENABLED") != "0" or settings.get("-trimpath") != "true":
        raise ValueError("binary build settings differ")
    modules = [
        {"name": name, "version": version, "go_sum": checksum}
        for name, (version, checksum) in sorted(dependencies.items())
    ]
    return {
        "schema_version": 1,
        "method": "Verified Go toolchain: go version -m on actual executable",
        "binary_sha256": binary_sha,
        "toolchain": GO_VERSION,
        "build_settings": settings,
        "main_module": {
            "name": main,
            "build_info_version": "(devel)",
            "source_version": "v" + VERSION,
            "source_commit": SOURCE_COMMIT,
            "qualification": (
                "Owned build; source tree bound independently, dependency override declared"
            ),
        },
        "modules": modules,
        "stdlib": {"name": "stdlib", "version": GO_VERSION.removeprefix("go")},
        "raw_build_information": text,
    }


def target_platform():
    target = TOOLCHAINS.get((platform.system(), platform.machine()))
    if target is None:
        raise ValueError("only pinned Darwin arm64 and Linux amd64 builds are supported")
    return target


def verify_provenance(path):
    path = owned(path)
    result = json.loads(read(path))
    target = target_platform()
    if any(
        result.get(key) != value
        for key, value in {
            "status": "PASS",
            "version": VERSION,
            "source_commit": SOURCE_COMMIT,
            "source_tree": SOURCE_TREE,
            "toolchain_version": GO_VERSION,
            "crypto_override": CRYPTO_VERSION,
            "platform": target["platform"],
        }.items()
    ):
        raise ValueError("cached broker provenance identity differs")
    directory, cache = path.parent, path.parent.parent
    if path.name != "provenance.json" or directory.name != target["platform"]:
        raise ValueError("cached broker manifest location differs")
    expected_binary, expected_inventory = directory / "nats-server", directory / "inventory.json"
    if result.get("binary") != str(expected_binary) or result.get("inventory_path") != str(
        expected_inventory
    ):
        raise ValueError("cached broker paths differ")
    expected_files = {
        "nats-server",
        "inventory.json",
        "go.mod.before",
        "go.mod.after",
        "go.sum.before",
        "go.sum.after",
        "dependency-diffs.json",
    }
    expected_relative = {str(directory.relative_to(cache) / name) for name in expected_files}
    if (
        not isinstance(result.get("bound_files"), list)
        or len(result["bound_files"]) != len(expected_relative)
        or {item.get("relative_path") for item in result["bound_files"]} != expected_relative
    ):
        raise ValueError("cached broker bound file inventory differs")
    for artifact in result["bound_files"]:
        file = owned(cache / artifact["relative_path"])
        raw = read(file, 100_000_000)
        if len(raw) != artifact["bytes"] or digest(raw) != artifact["sha256"]:
            raise ValueError("cached broker bound artifact differs")
    source = read(cache / "source.tar.gz", SOURCE_BYTES)
    if len(source) != SOURCE_BYTES or digest(source) != SOURCE_HASH:
        raise ValueError("source archive differs from pin")
    source_files = archive_files(source, "nats-server-" + SOURCE_COMMIT, 100_000_000, 5000)
    if git_tree(source_files) != SOURCE_TREE or result.get("source_files_verified") != len(
        source_files
    ):
        raise ValueError("cached source tree proof differs")
    before_mod, before_sum = source_files["go.mod"][0], source_files["go.sum"][0]
    after_mod, after_sum = read(directory / "go.mod.after"), read(directory / "go.sum.after")
    if (
        read(directory / "go.mod.before") != before_mod
        or read(directory / "go.sum.before") != before_sum
        or after_mod
        != before_mod.replace(b"golang.org/x/crypto v0.58.0", b"golang.org/x/crypto v0.59.0")
        or set(after_sum.splitlines()) != set(before_sum.splitlines()) | CRYPTO_SUM_LINES
    ):
        raise ValueError("cached dependency change exceeds the approved patch")
    tool_name = f"{GO_VERSION}.{target['platform']}.tar.gz"
    tool = read(cache / tool_name, target["bytes"])
    if len(tool) != target["bytes"] or digest(tool) != target["sha256"]:
        raise ValueError("toolchain archive differs from pin")
    inventory = json.loads(read(expected_inventory))
    binary = read(expected_binary, 64_000_000)
    if digest(binary) != result["binary_sha256"] or inventory["binary_sha256"] != digest(binary):
        raise ValueError("binary differs from bound inventory")
    if linked_inventory(inventory["raw_build_information"], digest(binary)) != inventory:
        raise ValueError("linked inventory contract differs")
    if (
        not result.get("temporary_build_state_removed")
        or len(result.get("commands", [])) != 7
        or not all(
            row.get("exit_code") == 0 and row.get("owned_process_group_stopped")
            for row in result["commands"]
        )
    ):
        raise ValueError("successful command/cleanup evidence is missing")
    return {
        **result,
        "provenance_path": str(path),
        "cache_revalidated": True,
        "validation_scope": (
            "Byte-bound trusted local build receipt; not an adversarial OS-owner attestation"
        ),
    }


def build(cache):
    cache = owned(cache, True)
    cache.mkdir(parents=True, exist_ok=True)
    target = target_platform()
    directory = owned(cache / target["platform"], True)
    provenance = directory / "provenance.json"
    if provenance.exists():
        return verify_provenance(provenance)
    directory.mkdir(exist_ok=True)
    if any(directory.iterdir()):
        raise ValueError(
            "incomplete build directory preserved; inspect before choosing a new cache"
        )
    started, records, temporary = time.monotonic(), [], None
    result = {
        "status": "FAIL",
        "version": VERSION,
        "source_commit": SOURCE_COMMIT,
        "source_tree": SOURCE_TREE,
        "toolchain_version": GO_VERSION,
        "crypto_override": CRYPTO_VERSION,
        "platform": target["platform"],
        "commands": records,
        "source_tag": "v" + VERSION,
        "source_tag_object": "6a8f5dcdd7af46123e5974c5da8cadf21083e646",
        "source_tag_proof_url": "https://api.github.com/repos/nats-io/nats-server/git/tags/6a8f5dcdd7af46123e5974c5da8cadf21083e646",
        "qualification": "Project-owned patched build, not the upstream release binary",
    }
    try:
        source = download(
            cache / "source.tar.gz",
            "https://codeload.github.com/nats-io/nats-server/tar.gz/" + SOURCE_COMMIT,
            SOURCE_BYTES,
            SOURCE_HASH,
            ROOT,
        )
        source_files = archive_files(source, "nats-server-" + SOURCE_COMMIT, 100_000_000, 5000)
        if git_tree(source_files) != SOURCE_TREE:
            raise ValueError("source archive does not reconstruct the pinned Git tree")
        result["source_files_verified"] = len(source_files)
        tool_name = f"{GO_VERSION}.{target['platform']}.tar.gz"
        tool_raw = download(
            cache / tool_name,
            "https://go.dev/dl/" + tool_name,
            target["bytes"],
            target["sha256"],
            ROOT,
        )
        tool_files = archive_files(tool_raw, "go", 800_000_000, 40000)
        toolchain = cache / (GO_VERSION + "-" + target["platform"])
        materialize(tool_files, toolchain)
        del tool_files, tool_raw
        scratch = owned(ROOT / ".scratch", True)
        scratch.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="broker-build-", dir=scratch) as temporary_name:
            temporary = Path(temporary_name)
            source_dir = temporary / "source"
            materialize(source_files, source_dir)
            environment = build_environment(cache, toolchain, temporary / "tmp", target)
            go = str(toolchain / "bin/go")
            deadline = started + BUILD_SECONDS
            observed = command([go, "version"], source_dir, environment, deadline, records)
            if not observed.startswith("go version " + GO_VERSION + " "):
                raise ValueError("toolchain version differs")
            before = {name: (source_dir / name).read_bytes() for name in ("go.mod", "go.sum")}
            original = before["go.mod"].decode()
            if original.count("golang.org/x/crypto v0.58.0") != 1:
                raise ValueError("upstream dependency contract differs")
            expected_mod = original.replace(
                "golang.org/x/crypto v0.58.0", "golang.org/x/crypto " + CRYPTO_VERSION
            ).encode()
            (source_dir / "go.mod").write_bytes(expected_mod)
            command([go, "mod", "download"], source_dir, environment, deadline, records)
            command(
                [go, "mod", "download", "golang.org/x/crypto"],
                source_dir,
                environment,
                deadline,
                records,
            )
            command([go, "mod", "verify"], source_dir, environment, deadline, records)
            output = temporary / "nats-server"
            command(
                [
                    go,
                    "build",
                    "-p=1",
                    "-trimpath",
                    "-mod=readonly",
                    "-buildvcs=false",
                    "-ldflags",
                    "-w -X github.com/nats-io/nats-server/v2/server.gitCommit="
                    + SOURCE_COMMIT[:7]
                    + " -X github.com/nats-io/nats-server/v2/server.serverVersion=v"
                    + VERSION,
                    "-o",
                    str(output),
                    ".",
                ],
                source_dir,
                environment,
                deadline,
                records,
            )
            if (source_dir / "go.mod").read_bytes() != expected_mod:
                raise ValueError("unexpected extra go.mod change")
            for name, (raw, _mode) in source_files.items():
                if name not in {"go.mod", "go.sum"} and (source_dir / name).read_bytes() != raw:
                    raise ValueError("upstream source changed beyond approved dependency files")
            after = {name: (source_dir / name).read_bytes() for name in before}
            if set(before["go.sum"].splitlines()) - set(after["go.sum"].splitlines()):
                raise ValueError("unexpected removal of existing module checksums")
            raw_binary = read(output, 64_000_000)
            build_info = command(
                [go, "version", "-m", str(output)], source_dir, environment, deadline, records
            )
            inventory = linked_inventory(build_info, digest(raw_binary))
            for module in inventory["modules"]:
                checksum = f"{module['name']} {module['version']} {module['go_sum']}".encode()
                if checksum not in after["go.sum"].splitlines():
                    raise ValueError("linked module checksum is absent from authenticated go.sum")
            version_output = command(
                [str(output), "--version"], source_dir, environment, deadline, records
            )
            if version_output.strip() != "nats-server: v" + VERSION:
                raise ValueError("rebuilt broker reported unexpected version")
            immutable(directory / "nats-server", raw_binary, ROOT, 0o755)
            immutable(directory / "inventory.json", json_bytes(inventory), ROOT)
            diffs = {}
            for name in before:
                immutable(directory / (name + ".before"), before[name], ROOT)
                immutable(directory / (name + ".after"), after[name], ROOT)
                diffs[name] = "".join(
                    difflib.unified_diff(
                        before[name].decode().splitlines(True),
                        after[name].decode().splitlines(True),
                        fromfile=name + ".before",
                        tofile=name + ".after",
                    )
                )
            immutable(directory / "dependency-diffs.json", json_bytes(diffs), ROOT)
            result.update(
                binary=str(directory / "nats-server"),
                binary_sha256=digest(raw_binary),
                inventory_path=str(directory / "inventory.json"),
                provenance_path=str(provenance),
                dependency_diffs=diffs,
                binary_version_output=version_output.strip(),
                environment={
                    key: environment[key]
                    for key in [
                        "GOENV",
                        "GOAUTH",
                        "GOTOOLCHAIN",
                        "GOVCS",
                        "GOPROXY",
                        "GOSUMDB",
                        "CGO_ENABLED",
                        "GOMAXPROCS",
                        "GOCACHE",
                        "GOMODCACHE",
                        "GOPATH",
                        "TMPDIR",
                        "TEST_TELEMETRY_DIR",
                    ]
                },
            )
        result["temporary_build_state_removed"] = not temporary.exists()
        result["bound_files"] = []
        for path in sorted(directory.iterdir()):
            raw = read(path, 64_000_000)
            result["bound_files"].append(
                {
                    "relative_path": str(path.relative_to(cache)),
                    "bytes": len(raw),
                    "sha256": digest(raw),
                }
            )
        result["status"] = "PASS"
        result["elapsed_seconds"] = time.monotonic() - started
        immutable(provenance, json_bytes(result), ROOT)
        return verify_provenance(provenance)
    finally:
        result["temporary_build_state_removed"] = temporary is None or not temporary.exists()
        result["elapsed_seconds"] = time.monotonic() - started
        if result["status"] != "PASS":
            failure = cache / ("failed-build-" + str(time.time_ns()) + ".json")
            immutable(failure, json_bytes(result), ROOT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=ROOT / ".cache/broker-build")
    parser.add_argument("--verify-provenance", type=Path)
    args = parser.parse_args()

    def interrupted(_signum, _frame):
        raise InterruptedError("owned broker build interrupted")

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupted)
    result = (
        verify_provenance(args.verify_provenance) if args.verify_provenance else build(args.cache)
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
