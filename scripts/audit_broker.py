"""Audit the pinned broker's SPDX Go inventory using live, bounded OSV queries.

API contract: https://google.github.io/osv.dev/post-v1-query/
This package/version check is not a native OS, configuration or reachability scan.
"""

import argparse
import asyncio
import hashlib
import importlib.util
import json
import math
import os
import re
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote

import httpx


def _sibling(name):
    path = Path(__file__).resolve().with_name(name + ".py")
    spec = importlib.util.spec_from_file_location("project082_" + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_official, _builder = _sibling("prepare_broker"), _sibling("build_broker")
VERSION, guarded, prepare = _official.VERSION, _official.guarded, _official.prepare
build, verify_provenance = _builder.build, _builder.verify_provenance

OSV_URL = "https://api.osv.dev/v1/query"
REQUEST_SECONDS = 20
AUDIT_SECONDS = 120
MAX_RESPONSE_BYTES = 2_000_000
MAX_TOTAL_RESPONSE_BYTES = 8_000_000
MAX_PAGES = 4
MAX_PACKAGES = 64
SCOPE = {
    "method": "Byte-bound Go package/version inventory queried against OSV",
    "included": ["Go modules in the selected verified broker inventory", "Go stdlib version"],
    "not_covered": [
        "Host/native operating-system packages and shared libraries",
        "Broker or deployment configuration",
        "Call-graph/symbol reachability and exploitability",
        "Undeclared dependencies, unknown vulnerabilities and runtime behavior",
    ],
    "interpretation": "Zero returned advisories is not a blanket clean-binary claim.",
}


def sha256(value):
    return hashlib.sha256(value).hexdigest()


def bounded_read(path, root, maximum):
    guarded(path, root)
    if path.stat().st_size > maximum:
        raise ValueError("audit input exceeds byte bound")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        raise ValueError("audit input grew beyond byte bound")
    return raw


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _constant(_value):
    raise ValueError("nonfinite JSON value")


def _float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("nonfinite JSON value")
    return number


def decode(raw):
    try:
        return json.loads(
            raw, object_pairs_hook=_pairs, parse_constant=_constant, parse_float=_float
        )
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ValueError("invalid bounded audit JSON") from error


def inventory(raw, provenance):
    """Validate each record; never silently omit an unrecognized package."""
    if sha256(raw) != provenance["sbom_sha256"]:
        raise ValueError("SBOM differs from verified provenance")
    document = decode(raw)
    if not isinstance(document, dict) or document.get("spdxVersion") != "SPDX-2.3":
        raise ValueError("unsupported SPDX document")
    packages = document.get("packages")
    if not isinstance(packages, list) or not 2 <= len(packages) <= MAX_PACKAGES:
        raise ValueError("invalid bounded SPDX package inventory")
    queries, excluded, identifiers, names = [], [], set(), set()
    for package in packages:
        if not isinstance(package, dict):
            raise ValueError("invalid SPDX package record")
        identifier, name = package.get("SPDXID"), package.get("name")
        version = package.get("versionInfo")
        if (
            not isinstance(identifier, str)
            or not 1 <= len(identifier) <= 300
            or identifier in identifiers
            or not isinstance(name, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._~+/-]{0,199}", name)
            or name in names
            or not isinstance(version, str)
        ):
            raise ValueError("missing, duplicate or malformed package identity")
        identifiers.add(identifier)
        names.add(name)
        if package.get("primaryPackagePurpose") == "FILE":
            checksums = package.get("checksums", [])
            if (
                name != "nats-server"
                or version != "sha256:" + provenance["binary_sha256"]
                or not isinstance(checksums, list)
                or {"algorithm": "SHA256", "checksumValue": provenance["binary_sha256"]}
                not in checksums
            ):
                raise ValueError("SBOM file record is not bound to the prepared binary")
            excluded.append({"spdx_id": identifier, "reason": "Binary identity, not a Go module"})
            continue
        normalized = version.removeprefix("go") if name == "stdlib" else version
        pattern = r"\d+\.\d+\.\d+" if name == "stdlib" else r"v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?"
        if not re.fullmatch(pattern, normalized) or (
            name == "stdlib" and not version.startswith("go")
        ):
            raise ValueError("missing exact Go module or stdlib version")
        references = package.get("externalRefs")
        if not isinstance(references, list) or any(not isinstance(ref, dict) for ref in references):
            raise ValueError("invalid package references")
        purls = [
            ref.get("referenceLocator") for ref in references if ref.get("referenceType") == "purl"
        ]
        expected = f"pkg:golang/{name}@{normalized}"
        if len(purls) != 1 or not isinstance(purls[0], str) or unquote(purls[0]) != expected:
            raise ValueError("package name/version and Go purl disagree")
        queries.append(
            {
                "spdx_id": identifier,
                "sbom_version": version,
                "query": {"package": {"ecosystem": "Go", "name": name}, "version": normalized},
            }
        )
    by_name = {item["query"]["package"]["name"]: item for item in queries}
    if (
        len(excluded) != 1
        or "stdlib" not in by_name
        or by_name.get("github.com/nats-io/nats-server/v2", {}).get("sbom_version") != "v" + VERSION
    ):
        raise ValueError("broker module, standard library or binary binding is missing")
    return {"source_packages": len(packages), "queries": queries, "excluded_records": excluded}


def fixed_inventory(raw, provenance):
    value = decode(raw)
    if value.get("binary_sha256") != provenance["binary_sha256"]:
        raise ValueError("native inventory binary binding differs")
    if (
        _builder.linked_inventory(value["raw_build_information"], provenance["binary_sha256"])
        != value
    ):
        raise ValueError("native inventory differs from its build information")
    packages = [
        {"name": value["main_module"]["name"], "version": value["main_module"]["source_version"]},
        *value["modules"],
        value["stdlib"],
    ]
    return {
        "source_packages": len(packages),
        "kind": "actual_linked_go_build_information",
        "inventory_sha256": sha256(raw),
        "main_module_qualification": value["main_module"]["qualification"],
        "queries": [
            {
                "inventory_id": "go:" + item["name"],
                "inventory_version": item["version"],
                "query": {
                    "package": {"ecosystem": "Go", "name": item["name"]},
                    "version": item["version"],
                },
            }
            for item in packages
        ],
        "excluded_records": [],
    }


def write_report(path, result, root):
    guarded(path, root)
    guarded(path.parent, root, directory=True)
    raw = (json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()
    descriptor, name = tempfile.mkstemp(prefix=".broker-audit-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        guarded(path, root)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def response_records(value):
    if not isinstance(value, dict) or set(value) - {"vulns", "next_page_token"}:
        raise ValueError("unexpected OSV response shape")
    records = value.get("vulns", [])
    token = value.get("next_page_token")
    if (
        not isinstance(records, list)
        or len(records) > 2000
        or (token is not None and (not isinstance(token, str) or not 1 <= len(token) <= 4096))
    ):
        raise ValueError("invalid bounded OSV page")
    for record in records:
        if (
            not isinstance(record, dict)
            or not isinstance(record.get("id"), str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", record["id"])
            or not isinstance(record.get("aliases", []), list)
            or any(not isinstance(alias, str) for alias in record.get("aliases", []))
            or ("withdrawn" in record and not isinstance(record["withdrawn"], str))
        ):
            raise ValueError("invalid OSV vulnerability record")
    return records, token


async def query_all(result, save, *, transport=None):
    """Injected transport is for deterministic tests; CLI always uses live HTTPS."""
    total_bytes = 0
    async with asyncio.timeout(AUDIT_SECONDS):
        async with httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=10,
            transport=transport,
            headers={"Accept-Encoding": "identity", "User-Agent": "Project100-082-OSV-audit"},
        ) as client:
            for target in result["inventory"]["queries"]:
                item = {**target, "complete": False, "pages": [], "advisories": []}
                result["results"].append(item)
                next_token, tokens, by_id = None, set(), {}
                for _page in range(MAX_PAGES):
                    payload = {**target["query"]}
                    if next_token is not None:
                        payload["page_token"] = next_token
                    page = {"request": payload, "complete": False}
                    item["pages"].append(page)
                    body = bytearray()
                    started = time.monotonic()
                    try:
                        async with asyncio.timeout(REQUEST_SECONDS):
                            page["request_started"] = True
                            async with client.stream("POST", OSV_URL, json=payload) as response:
                                page["http_status"] = response.status_code
                                if (
                                    response.headers.get("content-encoding", "identity")
                                    != "identity"
                                ):
                                    raise ValueError("encoded OSV response is unsupported")
                                async for chunk in response.aiter_raw():
                                    if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                                        raise ValueError("OSV response exceeds byte bound")
                                    if total_bytes + len(chunk) > MAX_TOTAL_RESPONSE_BYTES:
                                        raise ValueError("OSV aggregate response limit exceeded")
                                    body.extend(chunk)
                                    total_bytes += len(chunk)
                                response.raise_for_status()
                        value = decode(bytes(body))
                        records, next_token = response_records(value)
                        for record in records:
                            previous = by_id.get(record["id"])
                            if previous is not None and previous != record:
                                raise ValueError("OSV returned conflicting records for one ID")
                            by_id[record["id"]] = record
                        item["advisories"] = list(by_id.values())
                        page["complete"] = True
                        if next_token is None:
                            item["complete"] = True
                            break
                        if next_token in tokens:
                            raise ValueError("OSV repeated a pagination token")
                        tokens.add(next_token)
                    finally:
                        page["observed_seconds"] = time.monotonic() - started
                        page["response_bytes"] = len(body)
                        page["response_sha256"] = sha256(bytes(body))
                        page["response_utf8"] = bytes(body).decode("utf-8", errors="replace")
                        result["retained_response_bytes"] = total_bytes
                        save()
                if not item["complete"]:
                    raise ValueError("OSV pagination exceeds the bounded page budget")
    return result


def summarize(result):
    active, withdrawn = [], []
    for item in result["results"]:
        for record in item["advisories"]:
            finding = {"package": item["query"], "advisory": record}
            (withdrawn if record.get("withdrawn") else active).append(finding)
    ids = sorted({item["advisory"]["id"] for item in active})
    aliases = sorted({alias for item in active for alias in item["advisory"].get("aliases", [])})
    result.update(
        actual_osv_queries=result["query_mode"] == "live_https"
        and any(
            page.get("request_started", False)
            for item in result["results"]
            for page in item["pages"]
        ),
        queries_completed=sum(item["complete"] for item in result["results"]),
        finding_instances=len(active),
        unique_advisory_ids=ids,
        unique_aliases=aliases,
        unique_cve_ids=[alias for alias in aliases if alias.startswith("CVE-")],
        withdrawn_instances=len(withdrawn),
        findings=active,
    )


def audit(cache, output, *, transport=None, baseline=False, provenance_path=None):
    root = Path.cwd().resolve()
    output = Path(output).absolute()
    if not output.is_relative_to(root / "evidence") or output.suffix != ".json":
        raise ValueError("audit output must be JSON under this repository's evidence directory")
    guarded(output.parent, root, directory=True).mkdir(parents=True, exist_ok=True)
    result = {
        "schema_version": 1,
        "status": "PENDING",
        "scan_complete": False,
        "observed_at_utc": datetime.now(UTC).isoformat(),
        "scope": SCOPE,
        "endpoint": OSV_URL,
        "api_documentation": "https://google.github.io/osv.dev/post-v1-query/",
        "query_mode": "live_https" if transport is None else "injected_test_transport",
        "broker_variant": "official_baseline" if baseline else "owned_patched_build",
        "results": [],
    }

    def save():
        summarize(result)
        write_report(output, result, root)

    save()  # A failing rerun must not leave an older PASS receipt in place.
    started = time.monotonic()
    try:
        if baseline and provenance_path:
            raise ValueError("baseline and patched provenance cannot be combined")
        provenance = (
            prepare(Path(cache))
            if baseline
            else verify_provenance(provenance_path)
            if provenance_path
            else build(Path(cache))
        )
        if provenance.get("status") != "PASS":
            raise ValueError("broker artifact preparation did not pass")
        binary = Path(provenance["binary"])
        if sha256(bounded_read(binary, root, 64_000_000)) != provenance["binary_sha256"]:
            raise ValueError("prepared binary changed before audit")
        if baseline:
            raw = bounded_read(binary.parent / "sbom.spdx.json", root, 256_000)
            result["provenance"] = {
                key: value for key, value in provenance.items() if key != "binary"
            }
            result["inventory"] = inventory(raw, provenance)
        else:
            raw = bounded_read(Path(provenance["inventory_path"]), root, 256_000)
            result["provenance"] = {
                key: value
                for key, value in provenance.items()
                if key
                in {
                    "status",
                    "version",
                    "source_commit",
                    "source_tree",
                    "toolchain_version",
                    "crypto_override",
                    "platform",
                    "binary_sha256",
                    "qualification",
                    "source_tag",
                    "source_files_verified",
                    "temporary_build_state_removed",
                }
            }
            result["inventory"] = fixed_inventory(raw, provenance)
        result["limits"] = {
            "request_seconds": REQUEST_SECONDS,
            "all_queries_seconds": AUDIT_SECONDS,
            "response_bytes": MAX_RESPONSE_BYTES,
            "total_response_bytes": MAX_TOTAL_RESPONSE_BYTES,
            "pages_per_package": MAX_PAGES,
        }
        asyncio.run(query_all(result, save, transport=transport))
        summarize(result)
        result["scan_complete"] = True
        result["status"] = "FINDINGS" if result["finding_instances"] else "PASS"
    except Exception as error:
        result["status"] = "FAIL"
        result["error"] = {"type": type(error).__name__, "scope": "Preparation or audit incomplete"}
    finally:
        if result["status"] == "PENDING":
            result["status"] = "FAIL"
        result["elapsed_seconds"] = time.monotonic() - started
        save()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--baseline", action="store_true")
    parser.add_argument(
        "--provenance", type=Path, default=os.environ.get("PROJECT100_BROKER_PROVENANCE")
    )
    args = parser.parse_args()
    cache = args.cache or Path.cwd() / (".cache/broker" if args.baseline else ".cache/broker-build")
    output = args.output or Path.cwd() / "evidence" / (
        "broker-audit-official-current.json" if args.baseline else "broker-audit.json"
    )
    result = audit(cache, output, baseline=args.baseline, provenance_path=args.provenance)
    print(
        json.dumps(
            {
                key: result[key]
                for key in (
                    "status",
                    "scan_complete",
                    "queries_completed",
                    "finding_instances",
                    "unique_advisory_ids",
                )
            },
            indent=2,
        )
    )
    return 0 if result["status"] == "PASS" else (1 if result["status"] == "FINDINGS" else 2)


if __name__ == "__main__":
    raise SystemExit(main())
