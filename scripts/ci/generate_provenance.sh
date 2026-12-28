#!/usr/bin/env bash
set -euo pipefail

out_file="${1:-_build/provenance.json}"
image_ref="${IMAGE_REF:-local/sas-ram-mcp}"
image_digest="${IMAGE_DIGEST:-unknown}"
commit_sha="${CI_COMMIT_SHA:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
sbom_sha256="${SBOM_SHA256:-unknown}"
builder_id="${CI_RUNNER_DESCRIPTION:-local}"
build_time="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

mkdir -p "$(dirname "${out_file}")"

python3 - "${out_file}" "${image_ref}" "${image_digest}" "${commit_sha}" "${sbom_sha256}" "${builder_id}" "${build_time}" <<'PY'
import json
import sys
from pathlib import Path

out_path, image_ref, image_digest, commit_sha, sbom_sha256, builder_id, build_time = sys.argv[1:8]
payload = {
    "schema": "slsa-compatible-provenance-metadata/v1",
    "subject": {
        "name": image_ref,
        "digest": {"sha256": image_digest.removeprefix("sha256:")},
    },
    "buildDefinition": {
        "buildType": "https://slsa.dev/container-based-build/v1",
        "externalParameters": {
            "source_commit_sha": commit_sha,
            "dockerfile": "Dockerfile",
            "lockfile": "requirements.lock",
        },
    },
    "runDetails": {
        "builder": {"id": builder_id},
        "metadata": {"finishedOn": build_time},
    },
    "materials": [
        {"uri": "requirements.lock"},
        {"uri": "sbom-image.cdx.json", "digest": {"sha256": sbom_sha256}},
    ],
}
Path(out_path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
print(f"OK: Wrote SLSA-compatible provenance metadata to {out_path}")
PY
