# syntax=docker/dockerfile:1.7

# Base image: python:3.12-slim-trixie (3.12.16-slim-trixie, Debian 13.8)
# Multi-arch OCI index digest verified 2026-11-25 via `docker buildx imagetools inspect python:3.12-slim-trixie`.
# Update intentionally per docs/security-gate.md (refresh digest + requirements.lock + CVE/SBOM gates).

# Stage 1: Install hash-verified runtime dependencies and build isolated wheel
FROM python:3.12-slim-trixie@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b AS builder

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

# Build wheel locally without resolving/fetching any additional dependencies
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /wheels . \
    && pip install --no-cache-dir --no-deps /wheels/*.whl


# Stage 2: Minimal non-root runtime image
FROM python:3.12-slim-trixie@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b AS runtime

ARG SOURCE_COMMIT_SHA=unknown

LABEL org.opencontainers.image.source="https://github.com/idsiaducki/sas-ram-mcp" \
      org.opencontainers.image.description="Model Context Protocol (MCP) server for SAS Retrieval Agent Manager (SAS RAM)" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.revision="${SOURCE_COMMIT_SHA}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    HOME="/tmp" \
    TMPDIR="/tmp" \
    XDG_CACHE_HOME="/tmp/.cache" \
    XDG_DATA_HOME="/tmp/.local/share"

WORKDIR /app

# Temporary surgical remediation for CVE-2026-124851 (libzstd1),
# CVE-2026-107494 / CVE-2026-124709 (openssl, DSA-6682-1),
# CVE-2026-136270 (glibc, DSA-6693-1), and
# CVE-2026-150246 (shadow, DSA-6714-1) until official python:3.12-slim-trixie
# base digest includes all four fixes.
# Uses HTTPS Debian Security (trixie-security/main) with standard APT GPG
# signature verification, exact version pins, and post-install version assertions.
ARG LIBZSTD1_VERSION=1.5.7+dfsg-1+deb13u1
ARG OPENSSL_VERSION=3.5.10-1~deb13u1
ARG GLIBC_VERSION=2.41-12+deb13u6
ARG SHADOW_VERSION=1:4.17.5-0+deb13u1
RUN tmp_sources="$(mktemp -d)" \
    && printf 'Types: deb\nURIs: https://deb.debian.org/debian-security\nSuites: trixie-security\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\n' \
       > "${tmp_sources}/debian-security.sources" \
    && DEBIAN_FRONTEND=noninteractive apt-get -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts="${tmp_sources}" update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts="${tmp_sources}" install -y --no-install-recommends \
       "libzstd1=${LIBZSTD1_VERSION}" \
       "openssl=${OPENSSL_VERSION}" \
       "libssl3t64=${OPENSSL_VERSION}" \
       "openssl-provider-legacy=${OPENSSL_VERSION}" \
       "libc6=${GLIBC_VERSION}" \
       "libc-bin=${GLIBC_VERSION}" \
       "passwd=${SHADOW_VERSION}" \
       "login.defs=${SHADOW_VERSION}" \
    && test "$(dpkg-query -W -f='${Version}' libzstd1)" = "${LIBZSTD1_VERSION}" \
    && test "$(dpkg-query -W -f='${Version}' openssl)" = "${OPENSSL_VERSION}" \
    && test "$(dpkg-query -W -f='${Version}' libssl3t64)" = "${OPENSSL_VERSION}" \
    && test "$(dpkg-query -W -f='${Version}' openssl-provider-legacy)" = "${OPENSSL_VERSION}" \
    && test "$(dpkg-query -W -f='${Version}' libc6)" = "${GLIBC_VERSION}" \
    && test "$(dpkg-query -W -f='${Version}' libc-bin)" = "${GLIBC_VERSION}" \
    && test "$(dpkg-query -W -f='${Version}' passwd)" = "${SHADOW_VERSION}" \
    && test "$(dpkg-query -W -f='${Version}' login.defs)" = "${SHADOW_VERSION}" \
    && rm -rf "${tmp_sources}" /var/lib/apt/lists/*

# Create a dedicated numeric non-root user/group (UID/GID 10001)
RUN groupadd --gid 10001 --system appgroup \
    && useradd --uid 10001 --gid 10001 --system --home-dir /tmp --shell /usr/sbin/nologin appuser

COPY --from=builder --chown=10001:10001 /opt/venv /opt/venv

USER 10001:10001

EXPOSE 8000

ENTRYPOINT ["sas-ram-mcp", "--transport", "streamable-http"]
