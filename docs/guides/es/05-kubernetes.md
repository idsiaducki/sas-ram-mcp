# 05 — Despliegue en Kubernetes

- **Language**: Español
- **Locale**: `es`
- **Canonical source**: No
- **Canonical file**: [`../en/05-kubernetes.md`](../en/05-kubernetes.md)
- **Translation key**: `guide-05-kubernetes`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-01

Esta guía secuencial para administradores explica el despliegue de MCPRAM (`sas-ram-mcp`) en Kubernetes mediante los manifiestos genéricos en `deploy/kubernetes/` y el overlay recomendado `oauth-proxy` (`deploy/kubernetes/overlays/oauth-proxy/`).

> **Advertencia**: Nunca aplique manifiestos renderizados a ciegas sin inspeccionarlos primero. Siga siempre el flujo seguro de esta guía: **snapshot -> renderizar -> diff -> `--dry-run=server` -> aplicar -> estado del rollout -> validar**.

## 1. Qué recursos de Kubernetes utiliza MCPRAM

Para el perfil recomendado `oauth-proxy` (`deploy/kubernetes/overlays/oauth-proxy/`), MCPRAM utiliza:

| Recurso | Nombre | Propósito |
| --- | --- | --- |
| `ConfigMap` | `sas-ram-mcp-config` | Configuración no secreta en tiempo de ejecución (`SAS_RAM_BASE_URL`, valores de descubrimiento OIDC, timeouts, compuertas de seguridad) |
| `Secret` | `sas-ram-mcp-secrets` | Únicamente `SAS_RAM_MCP_JWT_SIGNING_KEY` (creado fuera de Git; nunca versionado) |
| `PersistentVolumeClaim` | `sas-ram-mcp-oauth-state` | **PVC** `ReadWriteOnce` (**RWO**) de `1Gi` que almacena el estado cifrado de FastMCP `OAuthProxy` |
| `Deployment` | `sas-ram-mcp` | Contenedor sin root de réplica única (`replicas: 1`, `strategy: Recreate`) en el puerto `8000` |
| `Service` | `sas-ram-mcp` | Servicio interno `ClusterIP` en el puerto TCP `8000` |
| `HTTPProxy` (o Ingress) | `sas-ram-mcp` | Enrutamiento HTTPS externo por ruta para `/sas-ram-mcp`, rutas OAuth y `/ram-mcp` opcional |
| `NetworkPolicy` (opcional) | `sas-ram-mcp-ingress`, `sas-ram-mcp-egress` | Restricción de tráfico posterior a la validación (excluida del `kustomization.yaml` predeterminado) |

No se requieren manifiestos personalizados de `ServiceAccount` ni RBAC (`automountServiceAccountToken: false`).

## 2. Elegir un namespace

Decida con el administrador del clúster si realizará el despliegue en un namespace dedicado (por ejemplo, `sas-ram-mcp`) o en un namespace existente de SAS Viya aprobado (consulte [deploy/kubernetes/namespace-or-existing-namespace.md](../../../deploy/kubernetes/namespace-or-existing-namespace.md)).

Verifique su contexto de `kubectl` y el namespace de destino antes de hacer cambios:

```bash
kubectl config current-context
kubectl get namespace "<NAMESPACE>"
```

**Resultado esperado**:

- `kubectl config current-context` imprime el clúster previsto.
- `kubectl get namespace "<NAMESPACE>"` muestra el estado `Active`.

**Si esto falla**:

- Cambie al contexto correcto de `kubectl` o solicite al administrador del clúster que cree `<NAMESPACE>`.

## 3. Preparar la imagen de contenedor por digest inmutable

Realice siempre el despliegue de MCPRAM utilizando un digest inmutable `@sha256:` (`<IMAGE_DIGEST>`), nunca `:latest` ni una etiqueta mutable. La imagen pública de contenedor `v1.0.0` está disponible en GitHub Container Registry (`https://github.com/idsiaducki/sas-ram-mcp/releases/tag/v1.0.0`):

```bash
export IMAGE_REF="ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184"
```

Para compilar localmente desde el `Dockerfile` del repositorio (que fija `python:3.12-slim-trixie` por digest e instala paquetes verificados por hash desde `requirements.lock`):

```bash
docker build -t sas-ram-mcp:local .
```

Publique la imagen verificada a través del pipeline de construcción de contenedores de su organización, registre el digest inmutable resultante (ejemplo: `registry.example.com/mcpram/sas-ram-mcp@sha256:<digest>`) y valide el formato del digest (`64` caracteres hexadecimales en minúsculas) con `scripts/validate_image_digest.py` antes del despliegue.

> **Regla de seguridad**: Prefiera autenticación OIDC o identidad federada de cargas de trabajo para el registro de contenedores en lugar de credenciales estáticas de larga duración siempre que su plataforma lo admita. Nunca pase secretos mediante `--build-arg`.

## 4. Preparar el `ConfigMap`

Revise `deploy/kubernetes/base/configmap.yaml` y `deploy/kubernetes/overlays/oauth-proxy/configmap-patch.yaml`.

Cree una copia local sin seguimiento en Git (o un overlay privado de entorno fuera de este repositorio) y reemplace cada marcador de posición:

- `SAS_RAM_BASE_URL`: `<SAS_RAM_BASE_URL>` (ejemplo: `https://viya.example.com/SASRetrievalAgentManager/api/v1`)
- `SAS_RAM_MCP_BASE_URL`: `<MCPRAM_URL>` (ejemplo: `https://mcp.example.com/sas-ram-mcp`)
- `SAS_RAM_MCP_HTTP_PATH`: `/sas-ram-mcp` (o la ruta que elija)
- `SAS_RAM_MCP_TOKEN_ISSUER`: `issuer` exacto copiado de `<VIYA_URL>/SASLogon/.well-known/openid-configuration`
- `SAS_RAM_MCP_JWKS_URI`: `jwks_uri` exacto copiado de `<VIYA_URL>/SASLogon/.well-known/openid-configuration`
- `SAS_RAM_VERIFY_SSL`: `"true"` (obligatorio en producción)
- `SAS_RAM_MCP_ENABLE_WRITE`: `"false"` (manténgalo deshabilitado salvo necesidad operativa)
- `SAS_RAM_MCP_ENABLE_DESTRUCTIVE`: `"false"`
- `SAS_RAM_MCP_LANDING_PAGE_ENABLED`: `"true"` (habilitada de forma predeterminada; establézcalo en `"false"` para deshabilitar la página `/ram-mcp`)

Si SAS Viya utiliza una CA corporativa, monte también el paquete PEM de la CA en modo solo lectura y defina `SAS_RAM_CA_BUNDLE`.

## 5. Preparar el `Secret` de la clave de firma

> **Advertencia**: Cree `Secret/sas-ram-mcp-secrets` directamente en Kubernetes (o mediante su gestor externo de secretos). Nunca haga commit de `SAS_RAM_MCP_JWT_SIGNING_KEY` en Git ni la coloque en un `ConfigMap`.

Genere una clave de firma aleatoria (`>=32` caracteres) y cree el `Secret` de Kubernetes sin escribirla en ningún archivo versionado:

```bash
KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
kubectl -n "<NAMESPACE>" create secret generic sas-ram-mcp-secrets \
  --from-literal=SAS_RAM_MCP_JWT_SIGNING_KEY="$KEY"
unset KEY
```

**Resultado esperado**:

- `secret/sas-ram-mcp-secrets created`

Verifique que el `Secret` existe (solo metadatos; no imprima valores secretos):

```bash
kubectl -n "<NAMESPACE>" get secret sas-ram-mcp-secrets
```

**Si esto falla**:

- Confirme que cuenta con permisos RBAC para crear objetos `Secret` en `<NAMESPACE>`.
- Si el `Secret` ya existe, compruebe si ya está activo antes de reemplazarlo; reemplazar `SAS_RAM_MCP_JWT_SIGNING_KEY` invalida las sesiones OAuth cifradas existentes.

## 6. Preparar el almacenamiento OAuth persistente

El overlay `oauth-proxy` incluye `deploy/kubernetes/overlays/oauth-proxy/pvc.yaml`, que solicita un **PVC** `ReadWriteOnce` (**RWO**) de `1Gi` denominado `sas-ram-mcp-oauth-state` montado en `/var/lib/sas-ram-mcp` (`FASTMCP_HOME=/var/lib/sas-ram-mcp`).

Consideraciones importantes para el operador:

- **`StorageClass` provisto por el operador**: `storageClassName` se omite intencionalmente en el PVC genérico. Materialice un `<STORAGE_CLASS>` de sistema de archivos RWO aprobado en su overlay de entorno que admita renombrado atómico y semántica `fsync`.
- **Por qué `replicas: 1` y `strategy: Recreate` son obligatorios**: los volúmenes RWO solo pueden montarse en un nodo a la vez y `FileTreeStore` admite un único escritor. `strategy: Recreate` detiene el pod anterior y libera el volumen antes de iniciar el pod nuevo.
- **Por qué la desconexión/conexión puede tardar**: cuando un pod cambia de nodo, el controlador de nube o almacenamiento debe desacoplar limpiamente el volumen RWO del nodo anterior antes de adjuntarlo al nuevo nodo. Una breve pausa es normal.
- **Configuración de `fsGroup`**: los manifiestos base (`deploy/kubernetes/base/`) son neutrales respecto a `fsGroup` (omiten `runAsUser`, `runAsGroup` y `fsGroup` fijos), mientras que el overlay `oauth-proxy` (`deploy/kubernetes/overlays/oauth-proxy/deployment-patch.yaml`) define explícitamente `fsGroup: 10001` y `fsGroupChangePolicy: OnRootMismatch` para que el PVC `ReadWriteOnce` de estado OAuth sea escribible por el contenedor no root (`10001:10001`):

```yaml
spec:
  template:
    spec:
      securityContext:
        fsGroup: 10001
```

- **Nota sobre OpenShift**: `deploy/kubernetes/base/` es neutral respecto a UID/GID/`fsGroup` por diseño, mientras que el overlay `oauth-proxy` fija `fsGroup: 10001` para escritura estándar en PVCs RWO en Kubernetes. Los entornos OpenShift con SCC `restricted` / `restricted-v2` pueden requerir adaptar o eliminar el `fsGroup: 10001` fijo en un overlay de entorno para coincidir con el rango `fsGroup` asignado al namespace (nunca deshabilite controles de seguridad ni conceda SCC `anyuid` / `privileged`). La compatibilidad de diseño no equivale a validación en vivo (`LIVE-VALIDATION-PENDING`); valide la admisión con UID arbitrario, la persistencia de archivos `0600` entre reinicios y el etiquetado SELinux/MCS en un clúster OpenShift no productivo antes del despliegue en producción.
- **No realice copias de seguridad de este PVC**: el estado OAuth contiene registros de sesión cifrados recuperables mediante un nuevo inicio de sesión.

## 7. Configurar el `Deployment`

Revise `deploy/kubernetes/base/deployment.yaml` y `deploy/kubernetes/overlays/oauth-proxy/deployment-patch.yaml`:

- Establezca `image` en `<IMAGE_DIGEST>` (referencia inmutable `@sha256:`).
- Mantenga `replicas: 1` y `strategy.type: Recreate`.
- Mantenga intacto todo el endurecimiento de seguridad: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, `automountServiceAccountToken: false`.
- Mantenga `/tmp` montado como `emptyDir` (`64Mi`) y `/var/lib/sas-ram-mcp` montado desde `sas-ram-mcp-oauth-state`.
- Mantenga `SAS_RAM_MCP_JWT_SIGNING_KEY` inyectada mediante `secretKeyRef` (no `envFrom.secretRef`).

## 8. Configurar el `Service`

`deploy/kubernetes/base/service.yaml` define un `Service` interno `ClusterIP` denominado `sas-ram-mcp` en el puerto TCP `8000`. Manténgalo interno; el tráfico externo debe ingresar únicamente a través de su ingress o gateway con terminación TLS.

## 9. Configurar Ingress / `HTTPProxy`

`deploy/kubernetes/overlays/oauth-proxy/httpproxy-patch.yaml` define rutas Contour `HTTPProxy` acotadas por ruta para `/sas-ram-mcp`, las 6 rutas de reescritura OAuth/metadatos y `/ram-mcp` opcional (sin reescritura).

- Si su clúster utiliza un `HTTPProxy` raíz padre (por ejemplo, `sas-httpproxy-root`), inspeccione `spec.includes` antes de agregar `sas-ram-mcp`:

```bash
kubectl -n "<NAMESPACE>" get httpproxy sas-httpproxy-root -o jsonpath='{.spec.includes}'
```

- Si su clúster utiliza NGINX Ingress, Gateway API u OpenShift Route en lugar de Contour, configure reescrituras de ruta equivalentes que coincidan con la tabla de [deploy/kubernetes/overlays/oauth-proxy/README.md](../../../deploy/kubernetes/overlays/oauth-proxy/README.md).
- Los endpoints de estado (`/health/live`, `/health/ready`) deben permanecer únicamente internos.

## 10. Preparar `NetworkPolicy` (Endurecimiento posterior a la validación)

`deploy/kubernetes/networkpolicy.yaml` se excluye intencionalmente de `kustomization.yaml`. Prepare una copia local con `<ingress-namespace>` y `<viya-public-ip>/32` verificados (o una regla de salida por FQDN del CNI) y aplíquela **después** de confirmar que OAuth y la conectividad básica con SAS RAM funcionan.

- Si sus usuarios se conectan con VS Code CIMD nativo, asegúrese de que la salida permita TCP `443` hacia `<CLIENT_METADATA_HOST>` (consulte [06 — Configuración de Visual Studio Code](06-vscode.md)).
- No elimine `NetworkPolicy` como atajo informal de solución de problemas una vez endurecido; diagnostique el destino bloqueado o el selector específico.

## 11. Renderizar, revisar y ejecutar dry-run en el servidor

> **Advertencia**: Nunca ejecute `kubectl apply -k` directamente sobre manifiestos sin revisar. Renderice a un archivo, inspeccione el YAML, tome una instantánea de los recursos activos existentes y ejecute primero `--dry-run=server`.

1. Tome una instantánea de los recursos existentes (si está actualizando un despliegue existente):

```bash
mkdir -p /tmp/mcpram-snapshot
kubectl -n "<NAMESPACE>" get configmap sas-ram-mcp-config -o yaml > /tmp/mcpram-snapshot/configmap.yaml 2>/dev/null || true
kubectl -n "<NAMESPACE>" get deployment sas-ram-mcp -o yaml > /tmp/mcpram-snapshot/deployment.yaml 2>/dev/null || true
kubectl -n "<NAMESPACE>" get httpproxy sas-ram-mcp -o yaml > /tmp/mcpram-snapshot/httpproxy.yaml 2>/dev/null || true
```

2. Renderice su overlay materializado en un archivo e inspecciónelo cuidadosamente (confirme que no queden cadenas `<PLACEHOLDER>`):

```bash
kubectl kustomize "<PATH_TO_YOUR_OVERLAY>" > /tmp/mcpram-rendered.yaml
grep -n '<[A-Z_]*>' /tmp/mcpram-rendered.yaml || echo "No placeholders found"
```

3. Revise la diferencia frente al clúster activo:

```bash
kubectl -n "<NAMESPACE>" diff -f /tmp/mcpram-rendered.yaml
```

4. Ejecute un dry-run en el lado del servidor:

```bash
kubectl -n "<NAMESPACE>" apply --dry-run=server -f /tmp/mcpram-rendered.yaml
```

**Resultado esperado**:

- Cada recurso imprime `(server dry run)` sin errores de validación.

**Si esto falla**:

- Corrija el error de esquema, namespace o admisión en su overlay y repita los pasos 2–4 antes de aplicar.

## 12. Aplicar en orden seguro

Aplique los manifiestos renderizados y verificados:

```bash
kubectl -n "<NAMESPACE>" apply -f /tmp/mcpram-rendered.yaml
```

**Resultado esperado**:

- Se crean o configuran `configmap/sas-ram-mcp-config`, `persistentvolumeclaim/sas-ram-mcp-oauth-state`, `service/sas-ram-mcp`, `deployment.apps/sas-ram-mcp` y `httpproxy/sas-ram-mcp`.

## 13. Supervisar el rollout

Supervise el rollout del `Deployment` hasta que el pod esté listo:

```bash
kubectl -n "<NAMESPACE>" rollout status deployment/sas-ram-mcp --timeout=180s
kubectl -n "<NAMESPACE>" get pods,pvc -l app.kubernetes.io/name=sas-ram-mcp
```

**Resultado esperado**:

- `deployment "sas-ram-mcp" successfully rolled out`
- El pod muestra `1/1` `Running` y el PVC `sas-ram-mcp-oauth-state` muestra `Bound`.

El estado `READY 1/1` en Kubernetes confirma únicamente la salud del pod y **no** demuestra la disponibilidad del OAuth upstream en SASLogon. Verifique el cliente OAuth público upstream `sas-ram-mcp` en el Paso 15 antes de esperar que el inicio de sesión MCP externo funcione.

**Si esto falla**:

- Inspeccione los eventos con `kubectl -n "<NAMESPACE>" describe pod -l app.kubernetes.io/name=sas-ram-mcp` y los registros con `kubectl -n "<NAMESPACE>" logs deployment/sas-ram-mcp`. Consulte [07 — Solución de problemas](07-troubleshooting.md).

## 14. Validar sondas de estado

Confirme que las sondas internas de estado pasan en el pod en ejecución:

```bash
kubectl -n "<NAMESPACE>" get pod -l app.kubernetes.io/name=sas-ram-mcp \
  -o jsonpath='{.items[0].status.containerStatuses[0].ready}{"\n"}'
```

**Resultado esperado**:

- Imprime `true` (lo que indica que `/health/ready` y `/health/live` en el puerto `8000` responden correctamente).

## 15. Validar metadatos OAuth

Verifique tanto RFC 9728 Protected Resource Metadata como RFC 8414 Authorization Server Metadata por HTTPS verificado (reemplace `<MCPRAM_HOST>` por su host; ejemplo: `mcp.example.com`):

```bash
curl --fail --silent --show-error \
  "https://<MCPRAM_HOST>/.well-known/oauth-protected-resource/sas-ram-mcp" | jq .

curl --fail --silent --show-error \
  "https://<MCPRAM_HOST>/.well-known/oauth-authorization-server/sas-ram-mcp" | jq .
```

**Resultado esperado**:

- Ambas solicitudes devuelven JSON HTTP `200`.
- `authorization_servers[0]` en el primer documento coincide con `issuer` en el segundo documento (ambos iguales a `<MCPRAM_URL>`).

**Si esto falla**:

- Compruebe las reglas de reescritura del ingress para `/.well-known/oauth-authorization-server/sas-ram-mcp`.

### Cliente OAuth Upstream en SASLogon frente a DCR/CIMD Downstream en FastMCP

Mantenga diferenciadas las dos capas OAuth:

- **Registro de cliente upstream en SASLogon**: el cliente público `sas-ram-mcp` debe existir en SASLogon con el callback `https://<MCPRAM_HOST>/sas-ram-mcp/auth/callback` (`allowpublic: true`, `autoapprove: true`, `scope: ["openid"]`, `authorized_grant_types: ["authorization_code", "refresh_token"]`; consulte [docs/remote-oauth-registration.md](../../remote-oauth-registration.md)). No se requiere configuración manual en SAS Environment Manager.
- **DCR / CIMD downstream en FastMCP**: los clientes MCP (como `mcp-remote` mediante DCR o Visual Studio Code mediante CIMD) se registran en el `OAuthProxy` de MCPRAM, nunca directamente en SASLogon.

Mantenga separados los dos flujos de instalación en Kubernetes — **no** los combine:

- **Instalación automatizada (`scripts/install_k8s.py`)**: siga [docs/quickstart/02-kubernetes-streamable-http.md](../../quickstart/02-kubernetes-streamable-http.md). El instalador gestiona preflight, dry-run en el servidor, `--apply`, verificación del cliente OAuth upstream (`SAS_ADMIN_TOKEN`) y registro opcional `--register-oauth-client`. Requiere `VIYA_HOST` e `IMAGE_REF`, usa `NS` (predeterminado `viya`) y `KUBECONFIG` según sea necesario, y preserva `READ_ONLY` por defecto, `WRITE` por habilitación explícita y `DESTRUCTIVE` deshabilitado. Sus estados `SASLOGON_CLIENT_VERIFICATION` son `VERIFIED`, `REGISTERED`, `MISSING`, `INVALID` y `SKIPPED`.
- **Instalación manual con Kustomize (esta guía)**: **no** ejecute `scripts/install_k8s.py --apply` después del Paso 12, ya que volvería a renderizar y aplicar el overlay estándar. En su lugar, verifique el cliente SASLogon upstream `sas-ram-mcp` directamente sobre HTTPS verificado usando un `SAS_ADMIN_TOKEN` efímero (y regístrelo según [docs/remote-oauth-registration.md](../../remote-oauth-registration.md) si se devuelve HTTP `404`):

```bash
export SAS_ADMIN_TOKEN="<EPHEMERAL_SAS_ADMIN_TOKEN>"
curl --fail --silent --show-error \
  -H "Authorization: Bearer ${SAS_ADMIN_TOKEN}" \
  -H "Accept: application/json" \
  "<VIYA_URL>/SASLogon/oauth/clients/sas-ram-mcp" | jq .
unset SAS_ADMIN_TOKEN
```

El estado `READY 1/1` en Kubernetes no demuestra que la autenticación OAuth funcione; una instalación exitosa requiere completar una llamada de herramienta MCP autenticada (`ram_status` en el Paso 17). Si el inicio de sesión en el navegador falla con `"The application is not authorized to use SAS Logon Manager."` mientras el pod está `READY 1/1`, consulte [07 — Solución de problemas](07-troubleshooting.md).

## 16. Validar `/ram-mcp` (si está habilitado)

De forma predeterminada (`SAS_RAM_MCP_LANDING_PAGE_ENABLED="true"`), abra `https://<MCPRAM_HOST>/ram-mcp` en un navegador o compruebe los encabezados con `curl`:

```bash
curl --fail --silent --show-error --head "https://<MCPRAM_HOST>/ram-mcp"
```

**Resultado esperado**:

- HTTP `200` con `content-type: text/html; charset=utf-8` de forma predeterminada (o HTTP `404` cuando se deshabilita explícitamente con `SAS_RAM_MCP_LANDING_PAGE_ENABLED="false"`).
- Abrir `https://mcp.example.com/ram-mcp` (URL de ejemplo) confirma el endpoint MCP configurado, el modo de autenticación, la cantidad activa de herramientas (`16` predeterminadas), el estado de `WRITE` y notas rápidas de compatibilidad de clientes.

> **Nota**: **No** considere `/ram-mcp` como prueba de que OAuth de SASLogon o la conectividad con SAS RAM funcionan. Complete siempre el Paso 17 y ejecute `ram_status` desde un cliente MCP.

## 17. Validar el endpoint MCP

Verifique que una solicitud sin autenticar al endpoint de protocolo MCP sea rechazada con HTTP `401`:

```bash
curl --silent --show-error --include --request POST \
  "https://<MCPRAM_HOST>/sas-ram-mcp" \
  --header "Content-Type: application/json" \
  --data '{}'
```

**Resultado esperado**:

- HTTP `401 Unauthorized` con un encabezado `WWW-Authenticate` que referencia Protected Resource Metadata.

A continuación, conecte un cliente MCP (consulte [03 — Configuración de Google Antigravity](03-antigravity.md) Opción B o [06 — Configuración de Visual Studio Code](06-vscode.md)), complete el inicio de sesión OAuth, ejecute `ram_status` (`Status: ok`, `API version: 1`) y confirme `16` herramientas predeterminadas.

Una vez validada la conectividad base, aplique sus manifiestos preparados de `NetworkPolicy` (`kubectl -n "<NAMESPACE>" apply --dry-run=server -f <networkpolicy.yaml>` y luego `apply`) y vuelva a ejecutar `ram_status` para confirmar que el tráfico sigue funcionando.

## 18. Rollback

Si un cambio de despliegue provoca una regresión, realice un rollback limpio **preservando** el PVC de estado OAuth (`sas-ram-mcp-oauth-state`) y `Secret/sas-ram-mcp-secrets` para mantener intactas las sesiones activas de los usuarios:

1. Valide la instantánea anterior (`ConfigMap`, `Deployment` con el digest inmutable `@sha256:` anterior y `HTTPProxy`) mediante dry-run en el servidor:

```bash
kubectl -n "<NAMESPACE>" apply --dry-run=server -f /tmp/mcpram-snapshot/configmap.yaml
kubectl -n "<NAMESPACE>" apply --dry-run=server -f /tmp/mcpram-snapshot/deployment.yaml
kubectl -n "<NAMESPACE>" apply --dry-run=server -f /tmp/mcpram-snapshot/httpproxy.yaml
```

2. Aplique la instantánea anterior:

```bash
kubectl -n "<NAMESPACE>" apply -f /tmp/mcpram-snapshot/configmap.yaml
kubectl -n "<NAMESPACE>" apply -f /tmp/mcpram-snapshot/deployment.yaml
kubectl -n "<NAMESPACE>" apply -f /tmp/mcpram-snapshot/httpproxy.yaml
```

3. Supervise el rollout del rollback y vuelva a validar las sondas, los metadatos OAuth y `ram_status`:

```bash
kubectl -n "<NAMESPACE>" rollout status deployment/sas-ram-mcp --timeout=180s
```

> **Advertencia**: Nunca elimine `PersistentVolumeClaim/sas-ram-mcp-oauth-state` ni rote `SAS_RAM_MCP_JWT_SIGNING_KEY` durante un rollback ordinario. Reinicie el estado OAuth deliberadamente solo al recuperarse de una corrupción de estado o al ejecutar una rotación planificada de clave de seguridad.
