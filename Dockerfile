# syntax=docker/dockerfile:1.7

# Multi-stage hardened Distroless runtime (Candidate B):
# - Builder: official python:3.12-slim-trixie (CPython 3.12.16, Debian 13.8)
# - Runtime: gcr.io/distroless/cc-debian13:nonroot (Debian 13.8, no shell, no apt/dpkg)
# Both multi-arch OCI index digests (linux/amd64, linux/arm64) verified via
# `docker buildx imagetools inspect`. Update intentionally per docs/security-gate.md.

# Stage 1: Install hash-verified runtime dependencies, build wheel, stage pruned CPython
# and architecture-independent shared libraries with complete dpkg metadata for Trivy.
FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS builder

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

COPY requirements.lock ./
RUN pip install --no-cache-dir --require-hashes --no-deps -r requirements.lock

COPY pyproject.toml README.md ./
COPY src ./src

# Build wheel locally without resolving/fetching any additional dependencies, then strip pip
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /wheels . \
    && pip install --no-cache-dir --no-deps /wheels/*.whl \
    && rm -rf /opt/venv/lib/python3.12/site-packages/pip* /opt/venv/bin/pip*

# Stage pruned official CPython 3.12.16 runtime + architecture-independent shared libraries
# and fail-closed metadata/linkage assertions (zero Trivy blind spots).
RUN set -euo pipefail \
    && mkdir -p /opt/python-runtime/bin /opt/python-runtime/lib /opt/extra-rootfs /opt/dpkg-status.d \
    && cp -a /usr/local/bin/python3.12 /usr/local/bin/python3 /usr/local/bin/python /opt/python-runtime/bin/ \
    && cp -a /usr/local/lib/libpython3.12.so* /opt/python-runtime/lib/ \
    && cp -a /usr/local/lib/python3.12 /opt/python-runtime/lib/ \
    && rm -rf \
       /opt/python-runtime/lib/python3.12/sqlite3 \
       /opt/python-runtime/lib/python3.12/tkinter \
       /opt/python-runtime/lib/python3.12/idlelib \
       /opt/python-runtime/lib/python3.12/ensurepip \
       /opt/python-runtime/lib/python3.12/turtledemo \
       /opt/python-runtime/lib/python3.12/curses \
       /opt/python-runtime/lib/python3.12/lib-dynload/_sqlite3*.so \
       /opt/python-runtime/lib/python3.12/lib-dynload/_tkinter*.so \
       /opt/python-runtime/lib/python3.12/lib-dynload/_curses*.so \
       /opt/python-runtime/lib/python3.12/lib-dynload/_dbm*.so \
       /opt/python-runtime/lib/python3.12/lib-dynload/_gdbm*.so \
       /opt/python-runtime/lib/python3.12/lib-dynload/readline*.so \
       /opt/python-runtime/lib/python3.12/lib-dynload/_uuid*.so \
    && find /opt/python-runtime /opt/venv -type d -name '__pycache__' -exec rm -rf {} + \
    && EXTRA_PKGS="libffi8 zlib1g libbz2-1.0 liblzma5 libzstd1 libcrypt1" \
    && for pkg in ${EXTRA_PKGS}; do \
         dpkg-query -s "${pkg}" > "/opt/dpkg-status.d/${pkg}"; \
         grep -q "^Package: ${pkg}$" "/opt/dpkg-status.d/${pkg}"; \
         grep -q "^Version: " "/opt/dpkg-status.d/${pkg}"; \
         copied=0; \
         while IFS= read -r f; do \
           case "${f}" in \
             /lib/*.so*|/usr/lib/*.so*) \
               if [ -e "${f}" ] || [ -L "${f}" ]; then \
                 cp -a --parents "${f}" /opt/extra-rootfs/; \
                 copied=$((copied + 1)); \
               fi ;; \
           esac; \
         done < <(dpkg -L "${pkg}"); \
         test "${copied}" -gt 0 || { echo "ERROR: No shared libraries copied for ${pkg}" >&2; exit 1; }; \
       done \
    && while IFS= read -r staged_so; do \
         orig_path="${staged_so#/opt/extra-rootfs}"; \
         owner_pkg="$(dpkg -S "${orig_path}" 2>/dev/null | head -n 1 | cut -d: -f1)"; \
         test -n "${owner_pkg}" || { echo "ERROR: Unowned shared library ${orig_path}" >&2; exit 1; }; \
         test -s "/opt/dpkg-status.d/${owner_pkg}" || { echo "ERROR: Missing dpkg metadata for ${owner_pkg} (${orig_path})" >&2; exit 1; }; \
       done < <(find /opt/extra-rootfs \( -type f -o -type l \) -name '*.so*') \
    && for forbidden in \
         /opt/python-runtime/lib/python3.12/sqlite3 \
         /opt/python-runtime/lib/python3.12/tkinter \
         /opt/python-runtime/lib/python3.12/idlelib \
         /opt/python-runtime/lib/python3.12/ensurepip; do \
         test ! -e "${forbidden}" || { echo "ERROR: Forbidden stdlib component present: ${forbidden}" >&2; exit 1; }; \
       done

RUN python3 - <<'PY'
import pathlib, re, subprocess, sys

# Libraries provided natively by gcr.io/distroless/cc-debian13:nonroot or the kernel/CPython itself
DISTROLESS_CC_LIBS = {
    "libc.so.6",
    "libm.so.6",
    "libdl.so.2",
    "libpthread.so.0",
    "librt.so.1",
    "libresolv.so.2",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "libssl.so.3",
    "libcrypto.so.3",
    "libpython3.12.so.1.0",
    "linux-vdso.so.1",
}
STAGED_LIBS = {p.name for p in pathlib.Path("/opt/extra-rootfs").rglob("*.so*")}
targets = [
    pathlib.Path("/opt/python-runtime/bin/python3.12"),
    pathlib.Path("/opt/python-runtime/lib/libpython3.12.so.1.0"),
    *sorted(pathlib.Path("/opt/python-runtime/lib/python3.12/lib-dynload").glob("*.so")),
    *sorted(pathlib.Path("/opt/venv").rglob("*.so")),
]
missing = []
unaccounted = []
for bin_path in targets:
    out = subprocess.check_output(["ldd", str(bin_path)], text=True)
    for line in out.splitlines():
        if "statically linked" in line:
            continue
        if "not found" in line:
            missing.append((str(bin_path), line.strip()))
            continue
        m = re.match(r"^\s*([^\s=>]+)\s*(?:=>\s*(\S+))?", line)
        if not m:
            continue
        soname = pathlib.Path(m.group(1)).name
        if soname.startswith("ld-linux"):
            continue
        if soname not in DISTROLESS_CC_LIBS and soname not in STAGED_LIBS:
            unaccounted.append((str(bin_path), soname))

if missing or unaccounted:
    print(f"ERROR: Missing libs: {missing}; Unaccounted libs: {unaccounted}", file=sys.stderr)
    sys.exit(1)
print(f"OK: Verified {len(targets)} runtime ELF binaries against {len(STAGED_LIBS)} staged libs + distroless cc-debian13 base.")
PY


# Stage 2: Minimal hardened Distroless non-root runtime image (no shell, no apt/dpkg)
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS runtime

ARG SOURCE_COMMIT_SHA=unknown

LABEL org.opencontainers.image.source="https://github.com/idsiaducki/sas-ram-mcp" \
      org.opencontainers.image.description="Model Context Protocol (MCP) server for SAS Retrieval Agent Manager (SAS RAM)" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.revision="${SOURCE_COMMIT_SHA}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:/usr/local/bin:/usr/bin:/bin" \
    LD_LIBRARY_PATH="/usr/local/lib" \
    HOME="/tmp" \
    TMPDIR="/tmp" \
    XDG_CACHE_HOME="/tmp/.cache" \
    XDG_DATA_HOME="/tmp/.local/share"

WORKDIR /app

COPY --from=builder /opt/python-runtime/bin /usr/local/bin
COPY --from=builder /opt/python-runtime/lib /usr/local/lib
COPY --from=builder /opt/extra-rootfs/ /
COPY --from=builder /opt/dpkg-status.d/ /var/lib/dpkg/status.d/
COPY --from=builder --chown=10001:10001 /opt/venv /opt/venv

USER 10001:10001

EXPOSE 8000

ENTRYPOINT ["sas-ram-mcp", "--transport", "streamable-http"]
