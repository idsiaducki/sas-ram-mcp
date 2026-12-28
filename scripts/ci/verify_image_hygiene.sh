#!/usr/bin/env bash
set -euo pipefail

image_ref="${1:?Usage: verify_image_hygiene.sh <image_ref>}"

uid_out="$(docker run --rm --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m --cap-drop=ALL --security-opt=no-new-privileges --entrypoint python "${image_ref}" -c '
import importlib.util, os, pathlib, ssl, sys
assert os.getuid() == 10001 and os.getgid() == 10001, (os.getuid(), os.getgid())
assert sys.version_info[:2] == (3, 12), sys.version_info
for forbidden in (
    "/app/.git",
    "/app/.env",
    "/app/tests",
    "/app/spec",
    "/app/.venv",
    "/tmp/.sas-ram-mcp",
    "/tmp/.sas",
    "/tmp/.kube",
    "/tmp/.ssh",
    "/bin/sh",
    "/bin/bash",
    "/usr/bin/sh",
    "/usr/bin/apt",
    "/usr/bin/apt-get",
    "/usr/bin/dpkg",
    "/usr/bin/perl",
):
    assert not pathlib.Path(forbidden).exists(), f"Forbidden path present: {forbidden}"
assert importlib.util.find_spec("sqlite3") is None, "sqlite3 stdlib module must be absent"
assert importlib.util.find_spec("_sqlite3") is None, "_sqlite3 extension must be absent"
stats = ssl.create_default_context().cert_store_stats()
ca_count = stats["x509_ca"]
assert ca_count > 50, f"Unexpectedly low CA count: {stats}"
status_dir = pathlib.Path("/var/lib/dpkg/status.d")
for pkg in ("libffi8", "zlib1g", "libbz2-1.0", "liblzma5", "libzstd1", "libcrypt1"):
    assert (status_dir / pkg).is_file() and (status_dir / pkg).stat().st_size > 0, (
        f"Missing dpkg status metadata for {pkg}"
    )
print(
    f"OK: uid={os.getuid()} gid={os.getgid()} python={sys.version.split()[0]} "
    f"ca_certs={ca_count} distroless_hardened=true"
)
')"

echo "${uid_out}"
