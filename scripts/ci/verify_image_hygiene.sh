#!/usr/bin/env bash
set -euo pipefail

image_ref="${1:?Usage: verify_image_hygiene.sh <image_ref>}"

uid_out="$(docker run --rm --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m --entrypoint python "${image_ref}" -c '
import os, pathlib, sys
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
):
    assert not pathlib.Path(forbidden).exists(), f"Forbidden path present: {forbidden}"
print(f"OK: uid={os.getuid()} gid={os.getgid()} python={sys.version.split()[0]}")
')"

echo "${uid_out}"
