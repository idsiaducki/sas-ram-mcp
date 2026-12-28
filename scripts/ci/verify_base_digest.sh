#!/usr/bin/env bash
set -euo pipefail

dockerfile="${1:-Dockerfile}"

if [[ ! -f "${dockerfile}" ]]; then
  echo "ERROR: Dockerfile not found at '${dockerfile}'." >&2
  exit 1
fi

if grep -qE ':latest([[:space:]]|$)' "${dockerfile}"; then
  echo "ERROR: Mutable ':latest' tag is forbidden in '${dockerfile}'." >&2
  exit 1
fi

mapfile -t from_lines < <(grep -E '^[[:space:]]*FROM[[:space:]]+' "${dockerfile}")
if [[ "${#from_lines[@]}" -eq 0 ]]; then
  echo "ERROR: No FROM instructions found in '${dockerfile}'." >&2
  exit 1
fi

declare -A tag_digests=()
for line in "${from_lines[@]}"; do
  ref="$(printf '%s\n' "${line}" | awk '{print $2}')"
  if ! [[ "${ref}" =~ ^([^@]+)@sha256:([0-9a-f]{64})$ ]]; then
    echo "ERROR: FROM instruction lacks immutable @sha256 digest: ${line}" >&2
    exit 1
  fi
  base_tag="${BASH_REMATCH[1]}"
  digest="${BASH_REMATCH[2]}"
  if [[ -n "${tag_digests[${base_tag}]:-}" && "${tag_digests[${base_tag}]}" != "${digest}" ]]; then
    echo "ERROR: Base image '${base_tag}' drifted across stages (${tag_digests[${base_tag}]} vs ${digest})." >&2
    exit 1
  fi
  tag_digests["${base_tag}"]="${digest}"
done

echo "OK: All ${#from_lines[@]} FROM stages pinned by immutable @sha256 digest (${#tag_digests[@]} unique base image(s))."
