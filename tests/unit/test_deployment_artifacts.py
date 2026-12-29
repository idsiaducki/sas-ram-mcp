"""Offline static security and consistency tests for container and Kubernetes artifacts."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from sas_ram_mcp.tools import MILESTONE_1_TOOLS

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY_K8S_DIR = REPO_ROOT / "deploy" / "kubernetes"
DEPLOY_K8S_BASE_DIR = DEPLOY_K8S_DIR / "base"
DOCKERFILE = REPO_ROOT / "Dockerfile"
DOCKERIGNORE = REPO_ROOT / ".dockerignore"

FORBIDDEN_SYNTHETIC_HOST = "internal-environment.example.invalid"
FORBIDDEN_SYNTHETIC_CLUSTER = "internal-cluster-01-prod-k8s"

EXPECTED_PUBLIC_PATH = "/sas-ram-mcp"
EXPECTED_LANDING_PATH = "/ram-mcp"
EXPECTED_CALLBACK_PATH = "/sas-ram-mcp/auth/callback"
EXPECTED_METADATA_PATH = "/.well-known/oauth-protected-resource/sas-ram-mcp"
FORBIDDEN_SHARED_ROOT_ROUTES = (
    "/",
    "/mcp",
    "/mcp/auth/callback",
    "/.well-known/oauth-protected-resource/mcp",
    "/.well-known/oauth-authorization-server",
    "/.well-known/openid-configuration",
    "/authorize",
    "/token",
    "/register",
    "/consent",
    "/auth/callback",
)


def _load_yaml(filename: str) -> dict[str, Any]:
    base_candidate = DEPLOY_K8S_BASE_DIR / filename
    path = base_candidate if base_candidate.exists() else DEPLOY_K8S_DIR / filename
    assert path.exists(), f"Missing Kubernetes manifest: {path}"
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict), f"Expected YAML mapping in {filename}"
    return loaded


def test_dockerfile_security_and_runtime_contract() -> None:
    content = DOCKERFILE.read_text(encoding="utf-8")
    assert "FROM python:3.12-slim-trixie@sha256:" in content
    assert "FROM gcr.io/distroless/cc-debian13:nonroot@sha256:" in content
    from_lines = [line.strip() for line in content.splitlines() if re.match(r"^\s*FROM\s+", line)]
    assert len(from_lines) == 2
    for line in from_lines:
        assert re.search(r"@sha256:[0-9a-f]{64}\b", line), (
            f"FROM stage must be pinned by immutable @sha256 digest: {line!r}"
        )
    assert "apt-get" not in content
    for pkg in ("libffi8", "zlib1g", "libbz2-1.0", "liblzma5", "libzstd1", "libcrypt1"):
        assert pkg in content, f"Missing required runtime library package {pkg}"
    assert "dpkg-query -s" in content
    assert "/var/lib/dpkg/status.d/" in content
    assert "dpkg -L" in content
    assert "dpkg -S" in content
    assert "ldd" in content
    assert "/opt/python-runtime/lib/python3.12/sqlite3" in content
    assert "_sqlite3*.so" in content
    for insecure_apt in (
        "trusted=yes",
        "--allow-unauthenticated",
        "Acquire::AllowInsecureRepositories",
        "Check-Valid-Until=false",
        "--no-check-certificate",
    ):
        assert insecure_apt not in content, f"Insecure APT/TLS flag in Dockerfile: {insecure_apt}"
    assert ":latest" not in content
    assert "--require-hashes" in content
    assert "--no-deps" in content
    assert "requirements.lock" in content
    assert "PYTHONDONTWRITEBYTECODE=1" in content
    assert "PYTHONUNBUFFERED=1" in content
    # Image-level non-root default: USER must be numeric and non-zero (not a fixed k8s UID)
    user_lines = [line.strip() for line in content.splitlines() if re.match(r"^\s*USER\s+", line)]
    assert user_lines, "Dockerfile must declare a non-root numeric USER directive"
    final_user = user_lines[-1].split(None, 1)[1].strip()
    user_match = re.fullmatch(r"(\d+)(?::(\d+))?", final_user)
    assert user_match is not None, (
        f"Dockerfile USER must be numeric (uid or uid:gid): {final_user!r}"
    )
    uid = int(user_match.group(1))
    assert uid > 0, f"Dockerfile USER UID must be non-zero: {uid}"
    if user_match.group(2) is not None:
        gid = int(user_match.group(2))
        assert gid > 0, f"Dockerfile USER GID must be non-zero: {gid}"
    assert "EXPOSE 8000" in content
    assert 'ENTRYPOINT ["sas-ram-mcp", "--transport", "streamable-http"]' in content
    assert "WORKDIR /app" in content
    assert ".venv" not in content
    assert FORBIDDEN_SYNTHETIC_HOST not in content.lower()
    assert FORBIDDEN_SYNTHETIC_CLUSTER not in content.lower()
    assert "SAS_RAM_ACCESS_TOKEN" not in content
    assert "verify=False" not in content
    assert "curl -k" not in content


def test_requirements_lock_reproducibility_and_hygiene() -> None:
    lock_path = REPO_ROOT / "requirements.lock"
    assert lock_path.exists()
    raw = lock_path.read_text(encoding="utf-8")
    lower = raw.lower()
    assert "http://" not in lower
    assert "--index-url" not in lower
    assert "--extra-index-url" not in lower
    assert "--trusted-host" not in lower
    assert FORBIDDEN_SYNTHETIC_HOST not in lower
    assert "/home/" not in raw
    assert "file://" not in lower
    assert "-e " not in raw

    # Join line continuations to inspect every logical package requirement
    logical_lines: list[str] = []
    buf = ""
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            logical_lines.append((buf + stripped).strip())
            buf = ""
    if buf:
        logical_lines.append(buf.strip())

    assert len(logical_lines) >= 4
    pkgs: set[str] = set()
    for entry in logical_lines:
        pkg_part = entry.split("--hash=", 1)[0].strip()
        assert "==" in pkg_part, f"Unpinned package in requirements.lock: {pkg_part}"
        assert "--hash=sha256:" in entry, f"Missing SHA-256 hash for: {pkg_part}"
        pkgs.add(pkg_part.split("==", 1)[0].lower().replace("_", "-"))

    for direct in ("fastmcp", "httpx", "pydantic", "pydantic-settings"):
        assert direct in pkgs, f"Missing direct runtime dependency in lock: {direct}"
    for dev_only in ("pytest", "mypy", "ruff", "respx"):
        assert dev_only not in pkgs, f"Dev-only dependency leaked into runtime lock: {dev_only}"


def test_dockerignore_excludes_sensitive_and_dev_paths() -> None:
    lines = {
        line.strip()
        for line in DOCKERIGNORE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for required in (
        ".git",
        ".venv",
        ".env",
        ".env.*",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "*.py[cod]",
        ".coverage",
        "credentials.json",
        ".sas",
        ".sas-ram-mcp",
        "kubeconfig",
        "tests",
        "spec",
    ):
        assert required in lines, f"Missing .dockerignore entry: {required}"


def test_configmap_defaults_and_secret_separation() -> None:
    cm = _load_yaml("configmap.yaml")
    assert cm["kind"] == "ConfigMap"
    data = cm["data"]
    assert data["SAS_RAM_VERIFY_SSL"] == "true"
    assert data["SAS_RAM_REQUEST_TIMEOUT"] == "30"
    assert data["SAS_RAM_QUERY_TIMEOUT"] == "120"
    assert data["SAS_RAM_MCP_ENABLE_WRITE"] == "false"
    assert data["SAS_RAM_MCP_ENABLE_DESTRUCTIVE"] == "false"
    assert data["SAS_RAM_MCP_MAX_QUERY_CHARS"] == "16000"
    assert data["SAS_RAM_MCP_MAX_CONCURRENT_QUERIES"] == "4"
    assert data["SAS_RAM_MCP_HOST"] == "0.0.0.0"
    assert data["SAS_RAM_MCP_PORT"] == "8000"
    assert data["SAS_RAM_MCP_HTTP_PATH"] == EXPECTED_PUBLIC_PATH
    assert data["SAS_RAM_MCP_LANDING_PAGE_ENABLED"] == "true"
    assert data["SAS_RAM_MCP_BASE_URL"] == f"https://<SAS_VIYA_HOST>{EXPECTED_PUBLIC_PATH}"
    assert data["SAS_RAM_MCP_AUTH_MODE"] == "resource-server"
    assert data["SAS_RAM_MCP_ALLOW_RAW_BEARER"] == "false"
    assert data["SAS_RAM_MCP_LOG_CLIENT_IDENTITY"] == "false"
    assert data["SAS_RAM_MCP_LOG_AUTH_DIAGNOSTICS"] == "false"
    assert "<SAS_VIYA_HOST>" in data["SAS_RAM_BASE_URL"]
    assert data["SAS_RAM_MCP_TOKEN_ISSUER"].startswith("<")
    assert data["SAS_RAM_MCP_JWKS_URI"] == "https://<SAS_VIYA_HOST>/SASLogon/token_keys"

    for forbidden_key in (
        "SAS_RAM_MCP_JWT_SIGNING_KEY",
        "SAS_RAM_ACCESS_TOKEN",
        "SAS_RAM_CREDENTIALS_FILE",
        "SAS_CLI_CREDENTIALS_FILE",
    ):
        assert forbidden_key not in data


def test_secret_and_networkpolicy_excluded_from_default_kustomization() -> None:
    secret = _load_yaml("secret.example.yaml")
    assert secret["kind"] == "Secret"
    string_data = secret["stringData"]
    assert set(string_data.keys()) == {"SAS_RAM_MCP_JWT_SIGNING_KEY"}
    assert string_data["SAS_RAM_MCP_JWT_SIGNING_KEY"].startswith("<REPLACE_")
    assert "SAS_RAM_ACCESS_TOKEN" not in string_data

    # NetworkPolicy remains available as an optional post-deployment hardening file,
    # but MUST NOT be included in default kustomization.yaml resources.
    assert (DEPLOY_K8S_DIR / "networkpolicy.yaml").exists()
    kustom = _load_yaml("kustomization.yaml")
    assert "secret.example.yaml" not in kustom["resources"]
    assert "networkpolicy.yaml" not in kustom["resources"]
    assert set(kustom["resources"]) == {
        "configmap.yaml",
        "deployment.yaml",
        "service.yaml",
        "httpproxy.yaml",
    }
    assert kustom["namespace"] == "<NAMESPACE>"


def test_deployment_security_context_probes_resources_and_single_replica() -> None:
    dep = _load_yaml("deployment.yaml")
    assert dep["kind"] == "Deployment"
    assert dep["spec"]["replicas"] == 1

    pod_spec = dep["spec"]["template"]["spec"]
    assert pod_spec["automountServiceAccountToken"] is False
    assert "serviceAccountName" not in pod_spec
    assert "imagePullSecrets" not in pod_spec
    assert pod_spec.get("hostNetwork") is not True
    assert pod_spec["terminationGracePeriodSeconds"] >= 15

    pod_sc = pod_spec["securityContext"]
    assert pod_sc["runAsNonRoot"] is True
    assert pod_sc["seccompProfile"]["type"] == "RuntimeDefault"
    assert "runAsUser" not in pod_sc
    assert "runAsGroup" not in pod_sc
    assert "fsGroup" not in pod_sc

    volumes = pod_spec.get("volumes", [])
    assert all("hostPath" not in vol for vol in volumes)
    assert all("persistentVolumeClaim" not in vol for vol in volumes)
    assert any(vol["name"] == "tmp" and "emptyDir" in vol for vol in volumes)

    containers = pod_spec["containers"]
    assert len(containers) == 1
    c = containers[0]
    assert c["image"] == "<IMAGE_REFERENCE>"
    assert ":latest" not in c["image"]
    assert c["ports"][0]["containerPort"] == 8000
    # Recommended base resource-server profile must NOT depend on a signing-key Secret.
    assert c["envFrom"] == [{"configMapRef": {"name": "sas-ram-mcp-config"}}]

    sc = c["securityContext"]
    assert sc["runAsNonRoot"] is True
    assert sc["allowPrivilegeEscalation"] is False
    assert sc["readOnlyRootFilesystem"] is True
    assert sc.get("privileged") is not True
    assert sc["capabilities"]["drop"] == ["ALL"]
    assert "runAsUser" not in sc
    assert "runAsGroup" not in sc

    resources = c["resources"]
    assert resources["requests"] == {"cpu": "250m", "memory": "256Mi"}
    assert resources["limits"] == {"cpu": "500m", "memory": "512Mi"}

    assert c["startupProbe"]["httpGet"]["path"] == "/health/ready"
    assert c["readinessProbe"]["httpGet"]["path"] == "/health/ready"
    assert c["livenessProbe"]["httpGet"]["path"] == "/health/live"


def test_no_serviceaccount_or_rbac_manifests_in_deploy_templates() -> None:
    forbidden_kinds = {
        "ServiceAccount",
        "Role",
        "ClusterRole",
        "RoleBinding",
        "ClusterRoleBinding",
    }
    for path in sorted(DEPLOY_K8S_DIR.rglob("*.yaml")):
        docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d is not None]
        assert docs, f"Expected at least one YAML document in {path.name}"
        for doc in docs:
            assert isinstance(doc, dict)
            assert doc.get("kind") not in forbidden_kinds, (
                f"Unexpected {doc.get('kind')} in {path.name}"
            )


def test_service_is_clusterip_port_8000() -> None:
    svc = _load_yaml("service.yaml")
    assert svc["kind"] == "Service"
    assert svc["spec"]["type"] == "ClusterIP"
    assert svc["spec"]["type"] not in {"NodePort", "LoadBalancer"}
    ports = svc["spec"]["ports"]
    assert len(ports) == 1
    assert ports[0]["port"] == 8000


def test_child_httpproxy_routes_contour_class_and_excludes_shared_root_oauth_routes() -> None:
    proxy = _load_yaml("httpproxy.yaml")
    assert proxy["kind"] == "HTTPProxy"
    spec = proxy["spec"]
    assert spec["ingressClassName"] == "contour"
    # Child HTTPProxy MUST NOT own virtualhost or TLS
    assert "virtualhost" not in spec
    assert "tls" not in spec

    routes = spec["routes"]
    prefixes = [cond["prefix"] for r in routes for cond in r["conditions"]]
    # Resource-server profile routes /sas-ram-mcp, RFC 9728 metadata, and opt-in /ram-mcp.
    assert set(prefixes) == {
        EXPECTED_PUBLIC_PATH,
        EXPECTED_METADATA_PATH,
        EXPECTED_LANDING_PATH,
    }
    landing_route = next(
        r for r in routes if any(c["prefix"] == EXPECTED_LANDING_PATH for c in r["conditions"])
    )
    assert "pathRewritePolicy" not in landing_route
    assert landing_route["timeoutPolicy"] == {"response": "15s", "idle": "30s"}
    assert EXPECTED_CALLBACK_PATH not in prefixes
    assert "/health/live" not in prefixes
    assert "/health/ready" not in prefixes
    for forbidden in FORBIDDEN_SHARED_ROOT_ROUTES:
        assert forbidden not in prefixes, f"Child HTTPProxy must not claim {forbidden}"

    mcp_route = next(
        r for r in routes if any(c["prefix"] == EXPECTED_PUBLIC_PATH for c in r["conditions"])
    )
    assert mcp_route["timeoutPolicy"]["response"] == "180s"
    assert all(r["services"] == [{"name": "sas-ram-mcp", "port": 8000}] for r in routes)


def test_oauth_proxy_overlay_retains_signing_secret_and_callback_without_root_routes() -> None:
    overlay_dir = DEPLOY_K8S_DIR / "overlays" / "oauth-proxy"
    cm = yaml.safe_load((overlay_dir / "configmap-patch.yaml").read_text(encoding="utf-8"))
    assert cm["data"]["SAS_RAM_MCP_AUTH_MODE"] == "oauth-proxy"
    assert cm["data"]["SAS_RAM_MCP_OAUTH_CLIENT_ID"] == "sas-ram-mcp"
    assert cm["data"]["SAS_RAM_MCP_OAUTH_TOKEN_AUTH_METHOD"] == "none"

    dep = yaml.safe_load((overlay_dir / "deployment-patch.yaml").read_text(encoding="utf-8"))
    container = dep["spec"]["template"]["spec"]["containers"][0]
    env_from = container.get("envFrom", [])
    assert all(
        entry.get("secretRef", {}).get("name") != "sas-ram-mcp-secrets" for entry in env_from
    )
    assert container["env"] == [
        {
            "name": "SAS_RAM_MCP_JWT_SIGNING_KEY",
            "valueFrom": {
                "secretKeyRef": {
                    "name": "sas-ram-mcp-secrets",
                    "key": "SAS_RAM_MCP_JWT_SIGNING_KEY",
                }
            },
        },
        {
            "name": "FASTMCP_HOME",
            "value": "/var/lib/sas-ram-mcp",
        },
    ]

    proxy = yaml.safe_load((overlay_dir / "httpproxy-patch.yaml").read_text(encoding="utf-8"))
    routes = proxy["spec"]["routes"]
    prefixes = [cond["prefix"] for r in routes for cond in r["conditions"]]
    expected_rewrites = {
        f"{EXPECTED_PUBLIC_PATH}/authorize": "/authorize",
        f"{EXPECTED_PUBLIC_PATH}/token": "/token",
        f"{EXPECTED_PUBLIC_PATH}/register": "/register",
        f"{EXPECTED_PUBLIC_PATH}/consent": "/consent",
        EXPECTED_CALLBACK_PATH: "/auth/callback",
        f"/.well-known/oauth-authorization-server{EXPECTED_PUBLIC_PATH}": (
            "/.well-known/oauth-authorization-server"
        ),
    }
    assert set(prefixes) == {
        EXPECTED_PUBLIC_PATH,
        EXPECTED_METADATA_PATH,
        EXPECTED_LANDING_PATH,
        *expected_rewrites.keys(),
    }
    route_by_prefix = {r["conditions"][0]["prefix"]: r for r in routes}
    # Main MCP endpoint, RFC 9728 PRM, and /ram-mcp landing route must NOT be rewritten
    assert "pathRewritePolicy" not in route_by_prefix[EXPECTED_PUBLIC_PATH]
    assert "pathRewritePolicy" not in route_by_prefix[EXPECTED_METADATA_PATH]
    assert "pathRewritePolicy" not in route_by_prefix[EXPECTED_LANDING_PATH]
    assert route_by_prefix[EXPECTED_LANDING_PATH]["timeoutPolicy"] == {
        "response": "15s",
        "idle": "30s",
    }
    assert route_by_prefix[EXPECTED_PUBLIC_PATH]["timeoutPolicy"] == {
        "response": "infinity",
        "idle": "240s",
    }
    assert route_by_prefix[EXPECTED_METADATA_PATH]["timeoutPolicy"] == {
        "response": "15s",
        "idle": "30s",
    }
    # Exactly the 6 OAuth/AS-metadata routes use Contour pathRewritePolicy -> stock OAuthProxy paths
    for ext_prefix, int_path in expected_rewrites.items():
        route = route_by_prefix[ext_prefix]
        assert route["pathRewritePolicy"] == {
            "replacePrefix": [{"prefix": ext_prefix, "replacement": int_path}]
        }
        if ext_prefix.startswith("/.well-known/"):
            assert route["timeoutPolicy"] == {"response": "15s", "idle": "30s"}
        else:
            assert route["timeoutPolicy"] == {"response": "30s", "idle": "60s"}
    for forbidden in FORBIDDEN_SHARED_ROOT_ROUTES:
        assert forbidden not in prefixes


def test_oauth_proxy_overlay_persistence_pvc_and_cloud_portability_invariants() -> None:
    """Stage 10B: cloud-neutral RWO PVC in oauth-proxy overlay only; base stays PVC-independent."""
    overlay_dir = DEPLOY_K8S_DIR / "overlays" / "oauth-proxy"
    base_dep = _load_yaml("deployment.yaml")
    base_kustom = _load_yaml("kustomization.yaml")

    # Base resource-server deployment remains strictly PVC-independent
    base_pod_spec = base_dep["spec"]["template"]["spec"]
    base_volumes = base_pod_spec.get("volumes", [])
    assert all("persistentVolumeClaim" not in vol for vol in base_volumes)
    assert "pvc.yaml" not in base_kustom["resources"]
    assert base_dep["spec"]["replicas"] == 1
    assert base_dep["spec"]["strategy"] == {"type": "Recreate"}
    assert base_volumes == [{"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}}]

    # Overlay kustomization includes ../../base (no ancestor cycle) and the RWO PVC
    overlay_kustom = yaml.safe_load(
        (overlay_dir / "kustomization.yaml").read_text(encoding="utf-8")
    )
    assert "../../base" in overlay_kustom["resources"]
    assert "../.." not in overlay_kustom["resources"]
    assert "pvc.yaml" in overlay_kustom["resources"]

    # Generic PVC contract: cloud-neutral, no storageClassName, RWO, 1Gi, no backup annotations
    pvc_path = overlay_dir / "pvc.yaml"
    assert pvc_path.exists()
    pvc = yaml.safe_load(pvc_path.read_text(encoding="utf-8"))
    assert pvc["apiVersion"] == "v1"
    assert pvc["kind"] == "PersistentVolumeClaim"
    assert pvc["metadata"]["name"] == "sas-ram-mcp-oauth-state"
    assert pvc["metadata"]["labels"] == {
        "app.kubernetes.io/name": "sas-ram-mcp",
        "app.kubernetes.io/component": "mcp-server",
    }
    assert "annotations" not in pvc["metadata"]
    assert "storageClassName" not in pvc["spec"]
    assert pvc["spec"]["accessModes"] == ["ReadWriteOnce"]
    assert pvc["spec"]["resources"] == {"requests": {"storage": "1Gi"}}

    # Overlay deployment patch wires fsGroup=10001, fsGroupChangePolicy, FASTMCP_HOME, and PVC mount
    dep_patch = yaml.safe_load((overlay_dir / "deployment-patch.yaml").read_text(encoding="utf-8"))
    patch_pod_spec = dep_patch["spec"]["template"]["spec"]
    assert patch_pod_spec["securityContext"] == {
        "fsGroup": 10001,
        "fsGroupChangePolicy": "OnRootMismatch",
    }
    patch_container = patch_pod_spec["containers"][0]
    assert {"name": "FASTMCP_HOME", "value": "/var/lib/sas-ram-mcp"} in patch_container["env"]
    assert patch_container["volumeMounts"] == [
        {"name": "oauth-state", "mountPath": "/var/lib/sas-ram-mcp"}
    ]
    assert patch_pod_spec["volumes"] == [
        {
            "name": "oauth-state",
            "persistentVolumeClaim": {"claimName": "sas-ram-mcp-oauth-state"},
        }
    ]

    # Simulated Kustomize strategic merge of base + overlay Deployment invariants
    merged_pod_sc = {
        **base_pod_spec["securityContext"],
        **patch_pod_spec["securityContext"],
    }
    assert merged_pod_sc["runAsNonRoot"] is True
    assert merged_pod_sc["seccompProfile"] == {"type": "RuntimeDefault"}
    assert merged_pod_sc["fsGroup"] == 10001
    assert merged_pod_sc["fsGroupChangePolicy"] == "OnRootMismatch"
    assert "runAsUser" not in merged_pod_sc
    assert "runAsGroup" not in merged_pod_sc

    base_container = base_pod_spec["containers"][0]
    merged_container_sc = {
        **base_container["securityContext"],
        **patch_container.get("securityContext", {}),
    }
    assert merged_container_sc["runAsNonRoot"] is True
    assert merged_container_sc["allowPrivilegeEscalation"] is False
    assert merged_container_sc["readOnlyRootFilesystem"] is True
    assert merged_container_sc["capabilities"] == {"drop": ["ALL"]}
    assert "runAsUser" not in merged_container_sc
    assert "runAsGroup" not in merged_container_sc
    merged_mounts = {m["mountPath"]: m for m in base_container["volumeMounts"]}
    for m in patch_container["volumeMounts"]:
        merged_mounts[m["mountPath"]] = m
    assert set(merged_mounts.keys()) == {"/tmp", "/var/lib/sas-ram-mcp"}
    assert merged_mounts["/tmp"] == {"name": "tmp", "mountPath": "/tmp"}
    assert merged_mounts["/var/lib/sas-ram-mcp"] == {
        "name": "oauth-state",
        "mountPath": "/var/lib/sas-ram-mcp",
    }

    merged_volumes = {v["name"]: v for v in base_volumes}
    for v in patch_pod_spec["volumes"]:
        merged_volumes[v["name"]] = v
    assert merged_volumes["tmp"] == {"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}}
    assert merged_volumes["oauth-state"] == {
        "name": "oauth-state",
        "persistentVolumeClaim": {"claimName": "sas-ram-mcp-oauth-state"},
    }

    # Cloud-neutrality: generic Kubernetes YAML must not contain provider-specific storage names
    forbidden_provider_tokens = (
        "managed-csi",
        "disk.csi.azure.com",
        "azurefile",
        "standardssd_lrs",
        "ebs.csi.aws.com",
        "pd.csi.storage.gke.io",
        "openshift-storage",
        "ceph-rbd",
        "<oauth_state_storage_class>",
    )
    for yaml_path in sorted(DEPLOY_K8S_DIR.rglob("*.yaml")):
        lower = yaml_path.read_text(encoding="utf-8").lower()
        for token in forbidden_provider_tokens:
            assert token not in lower, (
                f"Provider-specific or placeholder storage token {token!r} found in {yaml_path}"
            )

    # Documentation describes a portable Kubernetes RWO filesystem storage contract
    storage_contract = (
        "Use a Kubernetes RWO filesystem-backed StorageClass with atomic rename/fsync semantics "
        "appropriate for FastMCP `FileTreeStore`."
    )
    for rel_doc in (
        "deploy/kubernetes/overlays/oauth-proxy/README.md",
        "docs/container-and-kubernetes.md",
        "docs/remote-deployment-runbook.md",
        "docs/architecture.md",
    ):
        doc_text = (REPO_ROOT / rel_doc).read_text(encoding="utf-8")
        assert storage_contract in doc_text, f"Missing storage contract in {rel_doc}"


def test_client_compatibility_matrix_uses_explicit_unverified_states() -> None:
    doc = (REPO_ROOT / "docs" / "client-compatibility.md").read_text(encoding="utf-8")
    lower = doc.lower()
    assert FORBIDDEN_SYNTHETIC_HOST not in lower
    assert FORBIDDEN_SYNTHETIC_CLUSTER not in lower
    assert "curl -k" not in lower
    assert "verify=false" not in lower
    assert "bearer eyj" not in lower
    assert "| **Google Antigravity** | `VERIFIED` |" in doc
    assert "| **Visual Studio Code** | `DOCUMENTED` |" in doc
    assert "| **Claude Code** | `DOCUMENTED` |" in doc
    assert "UNVERIFIED" in doc
    assert "Resource-Server Acceptance Test Plan" in doc
    assert "Evidence Recording Template" in doc
    for required in (
        "1. **Google Antigravity**",
        "2. **Visual Studio Code**",
        "3. **Claude Code**",
        "persistent=false",
        "persistent=true",
        "query_session_id",
        "SAS_RAM_MCP_MAX_QUERY_CHARS",
        "overload_error",
        "VERIFIED",
        "PARTIAL",
        "FAILED",
    ):
        assert required in doc, f"Missing expected compatibility item: {required}"


def test_remote_deployment_runbook_governance_and_hygiene_invariants() -> None:
    runbook_path = REPO_ROOT / "docs" / "remote-deployment-runbook.md"
    assert runbook_path.exists()
    text = runbook_path.read_text(encoding="utf-8")
    lower = text.lower()

    # Hygiene: no environment-specific hostnames, cluster context, tokens, or insecure TLS flags
    for forbidden in (
        FORBIDDEN_SYNTHETIC_HOST,
        FORBIDDEN_SYNTHETIC_CLUSTER,
        "curl -k",
        "verify=false",
        "bearer eyj",
        "vscode-mcp",
        "antigravity-mcp",
        "claude-code-mcp",
    ):
        assert forbidden not in lower, (
            f"Forbidden token in remote-deployment-runbook.md: {forbidden}"
        )

    # Required operational, security, and portability contracts
    for required in (
        "SAS_RAM_MCP_AUTH_MODE",
        "resource-server",
        "SAS_RAM_MCP_MAX_QUERY_CHARS",
        "SAS_RAM_MCP_MAX_CONCURRENT_QUERIES",
        "SAS_RAM_MCP_ALLOW_RAW_BEARER",
        "SAS_RAM_MCP_ENABLE_WRITE",
        "SAS_RAM_MCP_ENABLE_DESTRUCTIVE",
        "SAS_RAM_MCP_ALLOWED_CLIENT_IDS",
        "SAS_RAM_MCP_LOG_CLIENT_IDENTITY=true",
        "SAS_RAM_MCP_LOG_CLIENT_IDENTITY=false",
        "Zero Kubernetes `Secret`s required",
        "128 KiB",
        "128 KiB`–`256 KiB",
        "does **not** expose a per-route `maxRequestBodySize`",
        "NEVER key on raw bearer tokens",
        "Temporary Issuer-Trust Compatibility Mode",
        "Hardened Production Allowlist Transition",
        "Deployment Preflight Checklist",
        "@sha256:",
        "Rollout Procedure",
        "Rollback Strategy",
        "Minimal Production Observability Requirements",
        "Portability Boundary",
    ):
        assert required in text, f"Missing required runbook section/contract: {required}"

    # Onboarding temporarily enables diagnostic identity logging; hardened transition disables it
    assert "SAS_RAM_MCP_LOG_CLIENT_IDENTITY=true" in text
    assert "SAS_RAM_MCP_ALLOWED_CLIENT_IDS=" in text
    assert "SAS_RAM_MCP_LOG_CLIENT_IDENTITY=false" in text

    # ConfigMap placeholder comment must not invent real client IDs
    cm_text = (DEPLOY_K8S_BASE_DIR / "configmap.yaml").read_text(encoding="utf-8").lower()
    for invented in ("vscode-mcp", "antigravity-mcp", "claude-code-mcp"):
        assert invented not in cm_text


def test_networkpolicy_enforces_stage8_ingress_and_egress_invariants() -> None:
    path = DEPLOY_K8S_DIR / "networkpolicy.yaml"
    assert path.exists()
    docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d is not None]
    assert len(docs) == 2
    assert all(isinstance(d, dict) and d.get("kind") == "NetworkPolicy" for d in docs)

    by_name = {d["metadata"]["name"]: d for d in docs}
    assert set(by_name.keys()) == {"sas-ram-mcp-ingress", "sas-ram-mcp-egress"}

    for policy in by_name.values():
        assert policy["spec"]["podSelector"] == {
            "matchLabels": {"app.kubernetes.io/name": "sas-ram-mcp"}
        }

    # Ingress policy: Ingress only, single from-entry combining namespaceSelector + podSelector,
    # TCP port 8000 only.
    ingress_np = by_name["sas-ram-mcp-ingress"]["spec"]
    assert ingress_np["policyTypes"] == ["Ingress"]
    assert "egress" not in ingress_np
    assert len(ingress_np["ingress"]) == 1
    ingress_rule = ingress_np["ingress"][0]
    assert len(ingress_rule["from"]) == 1
    from_entry = ingress_rule["from"][0]
    assert from_entry == {
        "namespaceSelector": {
            "matchLabels": {"kubernetes.io/metadata.name": "<ingress-namespace>"}
        },
        "podSelector": {
            "matchLabels": {
                "app.kubernetes.io/name": "contour",
                "app.kubernetes.io/component": "envoy",
            }
        },
    }
    assert ingress_rule["ports"] == [{"protocol": "TCP", "port": 8000}]

    # Egress policy: Egress only, DNS (UDP+TCP 53 to kube-dns) and a single /32 on TCP 443.
    egress_np = by_name["sas-ram-mcp-egress"]["spec"]
    assert egress_np["policyTypes"] == ["Egress"]
    assert "ingress" not in egress_np
    assert len(egress_np["egress"]) == 2

    dns_rule, https_rule = egress_np["egress"]
    assert dns_rule["to"] == [
        {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
            "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
        }
    ]
    assert {(p["protocol"], p["port"]) for p in dns_rule["ports"]} == {("UDP", 53), ("TCP", 53)}
    assert len(dns_rule["ports"]) == 2

    assert len(https_rule["to"]) == 1
    https_peer = https_rule["to"][0]
    assert set(https_peer.keys()) == {"ipBlock"}
    assert https_peer["ipBlock"]["cidr"].endswith("/32")
    assert https_peer["ipBlock"]["cidr"] == "<viya-public-ip>/32"
    assert https_rule["ports"] == [{"protocol": "TCP", "port": 443}]


def test_generic_manifests_have_no_fixed_identity_or_permissive_scc_requirements() -> None:
    """Generic manifests stay UID/GID-neutral and allow fsGroup=10001 only in oauth-proxy patch."""
    oauth_proxy_dep_patch = (
        DEPLOY_K8S_DIR / "overlays" / "oauth-proxy" / "deployment-patch.yaml"
    ).resolve()

    def _walk_keys(obj: Any, path: Path) -> None:
        if isinstance(obj, dict):
            for key, value in obj.items():
                assert key not in {"runAsUser", "runAsGroup"}, (
                    f"Fixed security identity key {key!r} forbidden in generic manifest {path}"
                )
                if key == "fsGroup":
                    assert path.resolve() == oauth_proxy_dep_patch and value == 10001, (
                        f"Unexpected fsGroup={value!r} in {path} "
                        "(only 10001 allowed in oauth-proxy PVC patch)"
                    )
                assert key != "hostPath", f"hostPath forbidden in generic manifest {path}"
                if key == "privileged":
                    assert value is not True, f"privileged=true forbidden in {path}"
                _walk_keys(value, path)
        elif isinstance(obj, list):
            for item in obj:
                _walk_keys(item, path)

    yaml_files = sorted(DEPLOY_K8S_DIR.rglob("*.yaml"))
    assert len(yaml_files) >= 6

    for yaml_path in yaml_files:
        text = yaml_path.read_text(encoding="utf-8")
        lower = text.lower()
        assert "anyuid" not in lower, f"anyuid SCC reference forbidden in {yaml_path}"
        assert "securitycontextconstraints" not in lower, (
            f"SCC manifest/reference forbidden in {yaml_path}"
        )
        assert "privileged scc" not in lower, f"privileged SCC reference forbidden in {yaml_path}"
        assert "privileged=true" not in lower, f"privileged=true forbidden in {yaml_path}"
        assert "privileged: true" not in lower, f"privileged: true forbidden in {yaml_path}"
        assert "hostpath:" not in lower, f"hostPath forbidden in {yaml_path}"
        for doc in yaml.safe_load_all(text):
            if doc is not None:
                _walk_keys(doc, yaml_path)


def test_no_deploy_artifact_uses_conflicting_mcp_route_or_forbidden_patterns() -> None:
    conflicting_route_re = re.compile(r'(["\s:]|^)/mcp(/auth/callback)?(["\s]|$)')
    yaml_files = sorted(DEPLOY_K8S_DIR.rglob("*.yaml"))
    assert len(yaml_files) >= 6

    for path in yaml_files:
        text = path.read_text(encoding="utf-8")
        assert FORBIDDEN_SYNTHETIC_HOST not in text.lower(), path.name
        assert FORBIDDEN_SYNTHETIC_CLUSTER not in text.lower(), path.name
        assert "curl -k" not in text.lower(), path.name
        assert "verify=false" not in text.lower(), path.name
        assert "SAS_RAM_ACCESS_TOKEN" not in text, path.name
        assert "privileged: true" not in text.lower(), path.name
        assert "hostNetwork: true" not in text, path.name
        assert "hostPath:" not in text, path.name
        assert "NodePort" not in text, path.name
        assert "LoadBalancer" not in text, path.name
        assert ":latest" not in text, path.name
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            assert not conflicting_route_re.search(line), (
                f"Conflicting /mcp route found in {path.name}:{lineno}: {line}"
            )


def test_milestone_1_tool_set_remains_exact_five_tools() -> None:
    assert set(MILESTONE_1_TOOLS) == {
        "ram_status",
        "ram_list_agents",
        "ram_list_collections",
        "ram_query_agent",
        "ram_query_collections",
    }


def test_remote_oauth_registration_runbook_contract_and_sanitization() -> None:
    runbook = (REPO_ROOT / "docs" / "remote-oauth-registration.md").read_text(encoding="utf-8")
    assert FORBIDDEN_SYNTHETIC_HOST not in runbook.lower()
    assert FORBIDDEN_SYNTHETIC_CLUSTER not in runbook.lower()
    assert '"client_id": "sas-ram-mcp"' in runbook
    assert '"allowpublic": true' in runbook
    assert '"scope": ["openid"]' in runbook
    assert '"authorized_grant_types": ["authorization_code", "refresh_token"]' in runbook
    assert '"redirect_uri": ["https://<SAS_VIYA_HOST>/sas-ram-mcp/auth/callback"]' in runbook
    assert '"autoapprove": true' in runbook
    assert '"access_token_validity": 36000' in runbook
    assert '"client_secret":' not in runbook
    assert '"resource_ids":' not in runbook
    assert '"authorities":' not in runbook
    assert "SAS_RAM_MCP_ALLOW_RAW_BEARER=false" in runbook
    for line in runbook.splitlines():
        if "curl -k" in line.lower():
            assert "prohibited" in line.lower() or "never" in line.lower()


def test_security_baseline_documents_exist_and_are_sanitized() -> None:
    for rel in (
        "SECURITY.md",
        "docs/threat-model.md",
        "docs/security-gate.md",
    ):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert FORBIDDEN_SYNTHETIC_HOST not in text.lower(), rel
        assert FORBIDDEN_SYNTHETIC_CLUSTER not in text.lower(), rel
        assert "SAS_RAM_VERIFY_SSL=true" in text or "CRITICAL" in text, rel

    remote_review = (REPO_ROOT / "docs" / "security" / "remote-exposure-review.md").read_text(
        encoding="utf-8"
    )
    assert FORBIDDEN_SYNTHETIC_HOST not in remote_review.lower()
    assert FORBIDDEN_SYNTHETIC_CLUSTER not in remote_review.lower()
    for token in (
        "TM-02",
        "TM-03",
        "TM-04",
        "PARTIALLY_MITIGATED",
        "issuer-trust compatibility mode",
        "SAS_RAM_MCP_MAX_QUERY_CHARS",
        "SAS_RAM_MCP_MAX_CONCURRENT_QUERIES",
    ):
        assert token in remote_review, token


def test_no_unapproved_vex_or_trivy_suppression_files_in_repo() -> None:
    """Repository must not ship unapproved VEX JSON files or .trivyignore suppressions."""
    assert list(REPO_ROOT.rglob("*.vex.json")) == []
    assert not (REPO_ROOT / ".trivyignore").exists()


def test_container_security_policy_and_base_image_pinning_invariants() -> None:
    """Generic container vulnerability policy and multi-stage Dockerfile pinning stay valid."""
    policy_path = REPO_ROOT / "security" / "container-vulnerability-policy.json"
    evaluator_path = REPO_ROOT / "scripts" / "ci" / "evaluate_container_vulnerabilities.py"
    assert policy_path.exists()
    assert evaluator_path.exists()

    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    base_image = policy["base_image"]
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", base_image["digest"])

    dockerfile_text = DOCKERFILE.read_text(encoding="utf-8")
    from_lines = [
        line.strip() for line in dockerfile_text.splitlines() if re.match(r"^\s*FROM\s+", line)
    ]
    assert len(from_lines) == 2
    for line in from_lines:
        assert re.search(r"@sha256:[0-9a-f]{64}\b", line)
    assert "--ignore-unfixed" not in dockerfile_text
    assert FORBIDDEN_SYNTHETIC_HOST not in dockerfile_text.lower()
    assert FORBIDDEN_SYNTHETIC_CLUSTER not in dockerfile_text.lower()


def test_kustomize_base_and_oauth_proxy_overlay_structure_and_fsgroup_alignment() -> None:
    """Base lives in base/, overlay references ../../base (no cycle), fsGroup matches image GID."""
    base_files = (
        "kustomization.yaml",
        "configmap.yaml",
        "deployment.yaml",
        "service.yaml",
        "httpproxy.yaml",
    )
    for name in base_files:
        assert (DEPLOY_K8S_BASE_DIR / name).is_file(), f"Missing base manifest: base/{name}"
        assert not (DEPLOY_K8S_DIR / name).exists(), (
            f"Duplicate base manifest left at deploy/kubernetes/{name}"
        )

    overlay_dir = DEPLOY_K8S_DIR / "overlays" / "oauth-proxy"
    base_kustom = yaml.safe_load((DEPLOY_K8S_BASE_DIR / "kustomization.yaml").read_text("utf-8"))
    overlay_kustom = yaml.safe_load((overlay_dir / "kustomization.yaml").read_text("utf-8"))

    # Every base resource exists and parses cleanly as YAML
    for res in base_kustom["resources"]:
        res_path = (DEPLOY_K8S_BASE_DIR / res).resolve()
        assert res_path.is_file(), f"Missing base kustomization resource: {res}"
        docs = [d for d in yaml.safe_load_all(res_path.read_text("utf-8")) if d is not None]
        assert docs

    # Overlay references ../../base (not an ancestor containing overlay_dir -> zero Kustomize cycle)
    assert overlay_kustom["resources"] == ["../../base", "pvc.yaml"]
    resolved_base = (overlay_dir / "../../base").resolve()
    assert resolved_base == DEPLOY_K8S_BASE_DIR.resolve()
    assert not overlay_dir.resolve().is_relative_to(resolved_base)

    # Every overlay patch exists, parses cleanly, and targets an existing base resource
    base_identities = set()
    for res in base_kustom["resources"]:
        doc = yaml.safe_load((DEPLOY_K8S_BASE_DIR / res).read_text("utf-8"))
        base_identities.add((doc["kind"], doc["metadata"]["name"]))

    for patch in overlay_kustom["patches"]:
        patch_path = (overlay_dir / patch["path"]).resolve()
        assert patch_path.is_file(), f"Missing overlay patch: {patch['path']}"
        patch_doc = yaml.safe_load(patch_path.read_text("utf-8"))
        assert (patch_doc["kind"], patch_doc["metadata"]["name"]) in base_identities

    # fsGroup in oauth-proxy deployment patch matches Dockerfile numeric GID (10001)
    dockerfile_text = DOCKERFILE.read_text(encoding="utf-8")
    user_lines = [
        line.strip() for line in dockerfile_text.splitlines() if line.strip().startswith("USER ")
    ]
    final_user = user_lines[-1].split(None, 1)[1].strip()
    expected_gid = int(final_user.split(":")[1])
    dep_patch = yaml.safe_load((overlay_dir / "deployment-patch.yaml").read_text("utf-8"))
    assert dep_patch["spec"]["template"]["spec"]["securityContext"]["fsGroup"] == expected_gid
    assert dep_patch["spec"]["template"]["spec"]["securityContext"]["fsGroupChangePolicy"] == (
        "OnRootMismatch"
    )


def test_base_manifest_comments_distinguish_base_profile_from_oauth_proxy() -> None:
    """Base Kubernetes manifest comments must not call resource-server recommended for SASLogon."""
    for rel in ("deployment.yaml", "httpproxy.yaml"):
        text = (DEPLOY_K8S_BASE_DIR / rel).read_text(encoding="utf-8")
        lower = text.lower()
        assert "recommended resource-server profile" not in lower
        assert "oauth-proxy overlay" in lower
        assert "generic base resource-server profile" in lower
