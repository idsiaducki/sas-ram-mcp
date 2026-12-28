#!/usr/bin/env bash
# Read-only helper to check whether any official OCI base image tag pinned in
# Dockerfile has published a newer multi-arch index digest.
# Never modifies Dockerfile, never prints credentials, and never commits.
set -euo pipefail

dockerfile="${1:-Dockerfile}"
fail_on_update="false"
if [[ "${2:-}" == "--fail-on-update" ]]; then
  fail_on_update="true"
fi

if [[ ! -f "${dockerfile}" ]]; then
  echo "STATUS=ERROR" >&2
  echo "DETAIL=Dockerfile not found at '${dockerfile}'" >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "STATUS=ERROR" >&2
  echo "DETAIL=docker CLI is required to inspect official OCI metadata" >&2
  exit 1
fi

mapfile -t from_lines < <(grep -E '^[[:space:]]*FROM[[:space:]]+' "${dockerfile}")
if [[ "${#from_lines[@]}" -eq 0 ]]; then
  echo "STATUS=ERROR" >&2
  echo "DETAIL=No FROM instructions found in '${dockerfile}'" >&2
  exit 1
fi

declare -A seen_digests=()
declare -a unique_tags=()

for line in "${from_lines[@]}"; do
  stage_ref="$(printf '%s\n' "${line}" | awk '{print $2}')"
  if ! [[ "${stage_ref}" =~ ^([^@]+)@(sha256:[0-9a-f]{64})$ ]]; then
    echo "STATUS=ERROR" >&2
    echo "DETAIL=FROM reference is not pinned by immutable @sha256 digest: ${stage_ref}" >&2
    exit 1
  fi
  base_tag="${BASH_REMATCH[1]}"
  committed_digest="${BASH_REMATCH[2]}"
  if [[ -n "${seen_digests[${base_tag}]:-}" ]]; then
    if [[ "${seen_digests[${base_tag}]}" != "${committed_digest}" ]]; then
      echo "STATUS=ERROR" >&2
      echo "DETAIL=Dockerfile stages use inconsistent digests for '${base_tag}' (${seen_digests[${base_tag}]} vs ${committed_digest})" >&2
      exit 1
    fi
  else
    seen_digests["${base_tag}"]="${committed_digest}"
    unique_tags+=("${base_tag}")
  fi
done

any_update="false"
for base_tag in "${unique_tags[@]}"; do
  committed_digest="${seen_digests[${base_tag}]}"
  if ! inspect_out="$(docker buildx imagetools inspect "${base_tag}" 2>/dev/null)"; then
    echo "STATUS=ERROR" >&2
    echo "DETAIL=Failed to inspect remote OCI index for '${base_tag}' via docker buildx imagetools" >&2
    exit 1
  fi

  official_digest="$(printf '%s\n' "${inspect_out}" | awk '/^Digest:/{print $2; exit}')"
  if ! [[ "${official_digest}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "STATUS=ERROR" >&2
    echo "DETAIL=Could not parse multi-arch index digest for '${base_tag}'" >&2
    exit 1
  fi

  echo "BASE_TAG=${base_tag}"
  echo "COMMITTED_DIGEST=${committed_digest}"
  echo "OFFICIAL_DIGEST=${official_digest}"

  if [[ "${committed_digest}" != "${official_digest}" ]]; then
    any_update="true"
  fi
done

if [[ "${any_update}" == "false" ]]; then
  echo "STATUS=UNCHANGED"
  echo "ACTION=No official base refresh available; Dockerfile remains current."
  exit 0
fi

echo "STATUS=UPDATE_AVAILABLE"
echo "ACTION=Official base digest changed. Review release notes, test candidate build + Trivy scan, and update Dockerfile manually (never auto-merge)."
if [[ "${fail_on_update}" == "true" ]]; then
  exit 2
fi
exit 0
