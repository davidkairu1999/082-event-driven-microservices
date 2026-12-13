"""Verify a built wheel outside the source tree and retain distinct runtime evidence."""

import hashlib
import json
import os
import platform
import re
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import venv
from pathlib import Path, PurePosixPath


def guarded(path, root, *, directory=False):
    """Reject redirected output/source paths without changing interpreter symlinks."""
    path = Path(path)
    if path.resolve() != path or not path.is_relative_to(root) or path.is_symlink():
        raise ValueError("redirected verification path")
    if path.exists():
        info = path.stat()
        if directory:
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError("verification directory is not a directory")
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("verification file is not a single-link regular file")
    return path


def read_bounded(path, root, limit=32_000_000):
    path = guarded(path, root)
    if path.stat().st_size > limit:
        raise ValueError("verification input exceeds bound")
    with path.open("rb") as stream:
        content = stream.read(limit + 1)
    if len(content) > limit:
        raise ValueError("verification input exceeds bound")
    return content


def write_json(path, value, root):
    path = guarded(path, root)
    guarded(path.parent, root, directory=True)
    descriptor, name = tempfile.mkstemp(prefix=".verification-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(value, stream, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        guarded(path, root)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def group_exists(pid):
    try:
        os.killpg(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # EPERM cannot establish that an owned process group has disappeared.
        return True


def stop_group(process):
    """Terminate only the group created for this exact owned Popen child."""
    # The wrapper may itself be unwinding an owned demo with child processes.
    for sig, budget in ((signal.SIGTERM, 20), (signal.SIGKILL, 3)):
        process.poll()
        if not group_exists(process.pid):
            break
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            break
        except PermissionError:
            pass
        deadline = time.monotonic() + budget
        while group_exists(process.pid) and time.monotonic() < deadline:
            process.poll()
            time.sleep(0.05)
    process.wait(timeout=1)
    if group_exists(process.pid):
        raise RuntimeError("owned command process group did not stop")


def run_owned(arguments, *, cwd, env, root, log, check, timeout):
    """Retain full logs, bounded deadlines and observed command-group cleanup."""
    guarded(log, root)
    guarded(log.parent, root, directory=True)
    check.update(started=False, timed_out=False, owned_process_group_stopped=False)
    started = time.monotonic()
    process = None
    try:
        with log.open("w") as stream:
            process = subprocess.Popen(
                arguments,
                cwd=cwd,
                env=env,
                stdout=stream,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            check["started"] = True
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                check["timed_out"] = True
            finally:
                handlers = {
                    sig: signal.signal(sig, signal.SIG_IGN)
                    for sig in (signal.SIGINT, signal.SIGTERM)
                }
                try:
                    stop_group(process)
                    check["owned_process_group_stopped"] = True
                finally:
                    check["exit_code"] = process.returncode
                    check["process_exited"] = process.poll() is not None
                    for sig, handler in handlers.items():
                        signal.signal(sig, handler)
    finally:
        check["observed_seconds"] = time.monotonic() - started
    if check["timed_out"] or check.get("exit_code") != 0:
        raise RuntimeError(f"verification command failed: {log.name}; retained log")
    return read_bounded(log, root)


def interrupted(signum, _frame):
    raise InterruptedError(f"verification interrupted by signal {signum}")


def source_archive_check(archive_path, root):
    required = {
        "README.md",
        "scripts/demo.py",
        "scripts/verify_wheel.py",
        "docs/architecture.md",
        "docs/learning-guide.md",
        "docs/verification.md",
        "docs/project-report.md",
        "requirements-runtime.txt",
        "requirements-dev.txt",
    }
    for optional in ("compose.yaml", "Dockerfile", ".dockerignore"):
        if (root / optional).is_file():
            required.add(optional)
    fixtures = root / "fixtures"
    if fixtures.exists():
        guarded(fixtures, root, directory=True)
        for fixture in fixtures.rglob("*"):
            guarded(fixture, root, directory=fixture.is_dir())
            if fixture.is_file():
                required.add(str(fixture.relative_to(root)))
    with tarfile.open(guarded(archive_path, root)) as archive:
        names = set()
        prefixes = set()
        for member in archive:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or not path.parts:
                raise ValueError("unsafe source archive member")
            if not (member.isfile() or member.isdir()):
                raise ValueError("source archive contains a nonregular member")
            prefixes.add(path.parts[0])
            if len(path.parts) > 1:
                names.add(str(PurePosixPath(*path.parts[1:])))
        if len(prefixes) != 1 or not required <= names:
            raise ValueError("source archive is missing required independent-project files")


def main():
    root = Path(__file__).resolve().parents[1]
    guarded(root, root, directory=True)
    for name in (".scratch", ".cache", "evidence", "dist"):
        guarded(root / name, root, directory=True).mkdir(exist_ok=True)
    evidence = root / "evidence"
    destination = evidence / "installed-wheel.json"
    result = {
        "status": "PENDING",
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "checks": {},
        "temporary_environment_removed": False,
    }
    # An unsuccessful rerun must not inherit any older installed-package PASS.
    write_json(destination, result, root)
    for name in ("installed-runtime.json", "installed-demo.txt", "wheel-demo.log"):
        guarded(evidence / name, root).unlink(missing_ok=True)
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, interrupted)
    temporary = None
    direct_paths = [evidence / "runtime.json", evidence / "demo.txt"]
    direct_before = {}
    try:
        direct_before = {
            str(path): hashlib.sha256(read_bounded(path, root)).hexdigest()
            for path in direct_paths
            if path.exists()
        }
        config = tomllib.loads(read_bounded(root / "pyproject.toml", root).decode())
        package = config["tool"]["project100"]["package"]
        name = config["project"]["name"]
        if not re.fullmatch(r"[a-z][a-z0-9_]*", package):
            raise ValueError("invalid package identifier")
        wheels = list((root / "dist").glob("*.whl"))
        archives = list((root / "dist").glob("*.tar.gz"))
        if len(wheels) != 1 or len(archives) != 1:
            raise ValueError("require exactly one wheel and one source archive")
        wheel, archive = wheels[0], archives[0]
        result["wheel_sha256"] = hashlib.sha256(read_bounded(wheel, root)).hexdigest()
        result["source_archive_sha256"] = hashlib.sha256(read_bounded(archive, root)).hexdigest()
        source_archive_check(archive, root)
        result["source_archive_contents_verified"] = True
        environment = {
            key: value
            for key, value in os.environ.items()
            if key not in {"PYTHONPATH", "PYTHONHOME"}
        }
        guarded(root / ".cache/pip", root, directory=True).mkdir(exist_ok=True)
        environment.update(
            PYTHONNOUSERSITE="1",
            PIP_DISABLE_PIP_VERSION_CHECK="1",
            PIP_CACHE_DIR=str(root / ".cache/pip"),
        )
        with tempfile.TemporaryDirectory(prefix="wheel-", dir=root / ".scratch") as directory:
            temporary = Path(directory)
            target = temporary / "venv"
            temporary_evidence = temporary / "evidence"
            temporary_evidence.mkdir()
            environment["PROJECT100_EVIDENCE_DIR"] = str(temporary_evidence)
            environment["TMPDIR"] = str(temporary)
            venv.EnvBuilder(with_pip=False).create(target)
            python = target / "bin/python"

            def run(label, arguments, timeout=180):
                check = result["checks"].setdefault(label, {})
                write_json(destination, result, root)
                try:
                    return run_owned(
                        arguments,
                        cwd=temporary,
                        env=environment,
                        root=root,
                        log=evidence / f"wheel-{label}.log",
                        check=check,
                        timeout=timeout,
                    )
                finally:
                    write_json(destination, result, root)

            run(
                "runtime-install",
                [
                    sys.executable,
                    "-m",
                    "pip",
                    "--python",
                    str(python),
                    "install",
                    "--require-hashes",
                    "-r",
                    str(root / "requirements-runtime.txt"),
                ],
            )
            run(
                "wheel-install",
                [
                    sys.executable,
                    "-m",
                    "pip",
                    "--python",
                    str(python),
                    "install",
                    "--no-index",
                    "--no-deps",
                    str(wheel),
                ],
            )
            run(
                "dependency-consistency",
                [sys.executable, "-m", "pip", "--python", str(python), "check"],
            )
            probe = run(
                "import",
                [
                    str(python),
                    "-I",
                    "-c",
                    (
                        f"import {package}, importlib.metadata as m, json; "
                        f"print(json.dumps({{'file': {package}.__file__, "
                        f"'version':m.version({name!r})}}))"
                    ),
                ],
            )
            metadata = json.loads(probe)
            if not Path(metadata["file"]).resolve().is_relative_to(target):
                raise ValueError("package was not imported from isolated installed environment")
            if metadata["version"] != config["project"]["version"]:
                raise ValueError("installed version differs from built project")
            result["imported_from_installed_environment"] = True
            run("cli-help", [str(target / "bin" / package), "--help"], timeout=15)
            runtime_path = temporary_evidence / "runtime.json"
            try:
                demo = run(
                    "demo",
                    [str(python), "-I", str(root / "scripts/demo.py")],
                    timeout=300,
                )
                actual = json.loads(read_bounded(runtime_path, root))
                printed = json.loads(demo)
                if actual != printed or actual.get("status") != "PASS":
                    raise ValueError(
                        "installed demo receipt/stdout mismatch or unsuccessful runtime"
                    )
                result["demo_passed"] = True
                result["runtime_receipt_matches_stdout"] = True
            finally:
                # Preserve partial FAIL evidence before removing the isolated workspace.
                if runtime_path.exists():
                    raw = read_bounded(runtime_path, root)
                    # Keep even malformed partial evidence without masking the
                    # original failure with a second JSON decoding exception.
                    guarded(evidence / "installed-runtime.json", root).write_bytes(raw)
                    result["installed_runtime_sha256"] = hashlib.sha256(
                        read_bounded(evidence / "installed-runtime.json", root)
                    ).hexdigest()
                demo_log = evidence / "wheel-demo.log"
                if demo_log.exists():
                    guarded(evidence / "installed-demo.txt", root).write_bytes(
                        read_bounded(demo_log, root)
                    )
        if hashlib.sha256(read_bounded(wheel, root)).hexdigest() != result["wheel_sha256"]:
            raise ValueError("wheel bytes changed during verification")
        if (
            hashlib.sha256(read_bounded(archive, root)).hexdigest()
            != result["source_archive_sha256"]
        ):
            raise ValueError("source archive bytes changed during verification")
        result["status"] = "PASS"
    except BaseException as error:
        result["status"] = "FAIL"
        result["error"] = {"type": type(error).__name__, "message": str(error)[:500]}
        raise
    finally:
        result["temporary_environment_removed"] = temporary is None or not temporary.exists()
        try:
            direct_after = {
                str(path): hashlib.sha256(read_bounded(path, root)).hexdigest()
                for path in direct_paths
                if path.exists()
            }
            result["direct_demo_evidence_preserved"] = direct_after == direct_before
        except (OSError, ValueError) as error:
            result["direct_demo_evidence_preserved"] = False
            result["preservation_error"] = type(error).__name__
        result["all_started_process_groups_stopped"] = all(
            check.get("owned_process_group_stopped", False)
            for check in result["checks"].values()
            if check.get("started")
        )
        if not all(
            result[key]
            for key in (
                "temporary_environment_removed",
                "direct_demo_evidence_preserved",
                "all_started_process_groups_stopped",
            )
        ):
            result["status"] = "FAIL"
        write_json(destination, result, root)
    if result["status"] != "PASS":
        raise RuntimeError("installed-package preservation or cleanup failed")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
