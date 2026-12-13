"""Fetch and verify one pinned official NATS artifact inside the current workspace."""

import argparse
import asyncio
import hashlib
import io
import json
import os
import platform
import ssl
import stat
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

import certifi
import httpx

VERSION = "2.15.3"
BASE = f"https://github.com/nats-io/nats-server/releases/download/v{VERSION}/"
ARTIFACTS = {
    ("Darwin", "arm64"): {
        "platform": "darwin-arm64",
        "archive_bytes": 6864921,
        "archive_sha256": "a7e25e32247024449e32dcb7129ff416dca3a2cd569fe3c205603ecf8fe5f810",
        "sbom_sha256": "68f672cc5d4600981a66e51c00f9517fbc3f0e842e3227064cc7514395803fef",
    },
    ("Linux", "x86_64"): {
        "platform": "linux-amd64",
        "archive_bytes": 7379211,
        "archive_sha256": "32e18c1e78d7ef4f86e483070eef3abb2647c3d4d67e29668077c7ad81da0797",
        "sbom_sha256": "177283e8e5fb20c2102add1e11557039f962f1e80ba5f4a65646148c8e1abe55",
    },
}


def guarded(path, root, directory=False):
    if path.resolve() != path or not path.is_relative_to(root) or path.is_symlink():
        raise ValueError("redirected broker artifact path")
    if path.exists():
        info = path.stat()
        if directory:
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError("artifact directory type differs")
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("artifact must be a single-link regular file")
    return path


def immutable(path, data, root, mode=0o644):
    guarded(path, root)
    if path.exists():
        if path.stat().st_size != len(data) or path.read_bytes() != data:
            raise ValueError("existing artifact differs; preserving it for inspection")
        return
    descriptor, name = tempfile.mkstemp(prefix=".broker-artifact-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.chmod(mode)
        # Hard-link publication refuses replacement, including a racing symlink.
        os.link(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def download(path, url, size, digest, root):
    guarded(path, root)
    if path.exists():
        if path.stat().st_size != size:
            raise ValueError("existing download has unexpected size")
        content = path.read_bytes()
    else:

        async def fetch():
            context = ssl.create_default_context(cafile=certifi.where())

            async def secure(request):
                if request.url.scheme != "https":
                    raise ValueError("insecure artifact redirect")

            async with asyncio.timeout(60):
                async with httpx.AsyncClient(
                    verify=context,
                    trust_env=False,
                    timeout=10,
                    follow_redirects=True,
                    max_redirects=3,
                    event_hooks={"request": [secure]},
                    headers={
                        "User-Agent": "Project100-082-verifier",
                        "Accept-Encoding": "identity",
                    },
                ) as client:
                    async with client.stream("GET", url) as response:
                        response.raise_for_status()
                        if response.headers.get("content-encoding", "identity") != "identity":
                            raise ValueError("unexpected encoded artifact response")
                        output = bytearray()
                        async for chunk in response.aiter_raw():
                            if len(output) + len(chunk) > size:
                                raise ValueError("artifact download exceeds expected size")
                            output.extend(chunk)
                        return bytes(output)

        content = asyncio.run(fetch())
    if len(content) != size or hashlib.sha256(content).hexdigest() != digest:
        raise ValueError("official artifact size or SHA256 mismatch")
    immutable(path, content, root)
    return content


def prepare(cache: Path):
    root = Path.cwd().resolve()
    cache = cache.absolute()
    guarded(cache, root, directory=True).mkdir(parents=True, exist_ok=True)
    target = ARTIFACTS.get((platform.system(), platform.machine()))
    if target is None:
        raise ValueError("only verified macOS arm64 and Linux amd64 artifacts are supported")
    name = f"nats-server-v{VERSION}-{target['platform']}"
    directory = guarded(cache / name, root, directory=True)
    directory.mkdir(exist_ok=True)
    archive_url = BASE + name + ".tar.gz"
    archive = download(
        directory / "archive.tar.gz",
        archive_url,
        target["archive_bytes"],
        target["archive_sha256"],
        root,
    )
    sbom_url = BASE + name + ".sbom.spdx.json"
    download(directory / "sbom.spdx.json", sbom_url, 18617, target["sbom_sha256"], root)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
        members = bundle.getmembers()
        if not 2 <= len(members) <= 16:
            raise ValueError("unexpected official archive layout")
        for member in members:
            member_path = PurePosixPath(member.name)
            if (
                member_path.is_absolute()
                or ".." in member_path.parts
                or member_path.parts[0] != name
            ):
                raise ValueError("unsafe official archive member path")
            if not (member.isfile() or member.isdir()):
                raise ValueError("archive links and special files are not accepted")
        for filename, maximum, mode in [
            ("nats-server", 64000000, 0o755),
            ("LICENSE", 32000, 0o644),
        ]:
            member = bundle.getmember(name + "/" + filename)
            if not member.isfile() or not 1 <= member.size <= maximum:
                raise ValueError("unexpected artifact size or type")
            with bundle.extractfile(member) as stream:
                content = stream.read(maximum + 1)
            if len(content) != member.size:
                raise ValueError("incomplete extracted artifact")
            immutable(directory / filename, content, root, mode)
    binary = directory / "nats-server"
    result = {
        "status": "PASS",
        "version": VERSION,
        "platform": target["platform"],
        "archive_url": archive_url,
        "archive_sha256": target["archive_sha256"],
        "archive_bytes": target["archive_bytes"],
        "sbom_url": sbom_url,
        "sbom_sha256": target["sbom_sha256"],
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "binary_bytes": binary.stat().st_size,
        "binary": str(binary),
        "license": "Apache-2.0; verified upstream archive LICENSE retained",
        "scope": "Provenance and byte integrity only; no vulnerability or runtime claim.",
    }
    immutable(directory / "provenance.json", (json.dumps(result, indent=2) + "\n").encode(), root)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=Path.cwd() / ".cache/broker")
    args = parser.parse_args()
    print(json.dumps(prepare(args.cache), indent=2))


if __name__ == "__main__":
    main()
