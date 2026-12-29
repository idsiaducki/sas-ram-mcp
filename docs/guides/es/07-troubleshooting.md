# 07 — Solución de problemas

- **Language**: Español
- **Locale**: `es`
- **Canonical source**: No
- **Canonical file**: [`../en/07-troubleshooting.md`](../en/07-troubleshooting.md)
- **Translation key**: `guide-07-troubleshooting`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-01

Esta guía relaciona síntomas comunes de usuarios principiantes y operadores con causas probables, comprobaciones seguras, correcciones y acciones que deben evitarse. Para diagnósticos técnicos más profundos, consulte el documento raíz [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md).

> **Regla de seguridad**: Nunca pegue tokens bearer, tokens de actualización, encabezados `Authorization`, cookies, códigos de autorización, verificadores PKCE ni `SAS_RAM_MCP_JWT_SIGNING_KEY` en registros, mensajes de chat o sistemas de incidencias.

---

## Unauthorized durante `initialize`

- **Qué significa**: el cliente MCP recibió HTTP `401 Unauthorized` al enviar la solicitud inicial `initialize` de MCP. O bien el cliente no completó el inicio de sesión OAuth / Dynamic Client Registration (DCR) (por ejemplo, al usar `serverUrl` nativo no soportado en Google Antigravity), o el token presentado fue rechazado.
- **Comprobaciones seguras**:
  1. Confirme que `https://<MCPRAM_HOST>/.well-known/oauth-protected-resource/sas-ram-mcp` devuelve HTTP `200`.
  2. En modo `oauth-proxy`, confirme que `https://<MCPRAM_HOST>/.well-known/oauth-authorization-server/sas-ram-mcp` devuelve HTTP `200` con `issuer` coincidente.
  3. Confirme que Google Antigravity está usando `mcp-remote@0.17.1` fijado y no `serverUrl` nativo.
- **Cómo solucionarlo**: cambie Google Antigravity a `mcp-remote@0.17.1` fijado (consulte [03 — Configuración de Google Antigravity](03-antigravity.md)), o verifique que `SAS_RAM_MCP_TOKEN_ISSUER` y `SAS_RAM_MCP_JWKS_URI` coincidan exactamente con el descubrimiento OIDC de SASLogon.
- **No haga esto**: no habilite `SAS_RAM_MCP_ALLOW_RAW_BEARER=true` como solución alternativa y no pegue un token bearer estático en la configuración del cliente.
- **Referencia detallada**: [TROUBLESHOOTING.md §2](../../../TROUBLESHOOTING.md#2-unauthorized-during-initialize).

---

## `Client Not Registered`

- **Qué significa**: su cliente MCP envió un `client_id` DCR en caché que ya no existe en el almacén de estado OAuth de MCPRAM (por ejemplo, tras migrar a un PVC persistente, rotar `SAS_RAM_MCP_JWT_SIGNING_KEY` o después de 30 días de inactividad).
- **Comprobaciones seguras**: confirme si el servidor migró recientemente el almacenamiento, rotó `SAS_RAM_MCP_JWT_SIGNING_KEY` o venció un registro inactivo (`SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS`, predeterminado `2592000`).
- **Cómo solucionarlo**: cierre la sesión del cliente MCP, borre el caché local de `mcp-remote` (`rm -rf ~/.mcp-auth`) y vuelva a conectarse para realizar un nuevo registro DCR e inicio de sesión en SASLogon.
- **No haga esto**: no elimine el PVC de estado OAuth en Kubernetes para corregir el caché de un solo usuario; eso cierra la sesión de todos los usuarios del servidor.
- **Referencia detallada**: [TROUBLESHOOTING.md §4–5](../../../TROUBLESHOOTING.md#4-client-not-registered).

---

## El inicio de sesión en el navegador vuelve a aparecer

- **Qué significa**: su credencial local venció (en modo `stdio`), o el servidor remoto está perdiendo el estado OAuth entre reinicios (por ejemplo, ejecutando `oauth-proxy` sin PVC persistente o con un `SAS_RAM_MCP_JWT_SIGNING_KEY` cambiante).
- **Comprobaciones seguras**:
  1. En modo `stdio`, ejecute `.venv/bin/sas-ram-mcp auth status` y revise `expires_at` y `Endpoint compatibility`.
  2. En modo Kubernetes `oauth-proxy`, verifique que `PersistentVolumeClaim/sas-ram-mcp-oauth-state` esté `Bound`, montado en `/var/lib/sas-ram-mcp`, y que `FASTMCP_HOME=/var/lib/sas-ram-mcp` esté definido.
- **Cómo solucionarlo**: vuelva a autenticarse con `sas-ram-mcp-login` (`stdio` local), o asegúrese de que el overlay Kubernetes `oauth-proxy` monte el PVC RWO y utilice una clave estable en `Secret/sas-ram-mcp-secrets` entre reinicios.
- **No haga esto**: no pegue tokens de larga duración en perfiles de shell ni en archivos JSON de cliente para evitar iniciar sesión.
- **Referencia detallada**: [TROUBLESHOOTING.md §3 & §8](../../../TROUBLESHOOTING.md#3-dcr--client-cache-mismatch).

---

## Discrepancia de callback OAuth o `redirect_uri`

- **Qué significa**: SASLogon rechazó la solicitud de autorización con un error de `redirect_uri` inválido, o la URL de callback devolvió HTTP `404`.
- **Comprobaciones seguras**:
  1. Confirme que el cliente `sas-ram-mcp` en SASLogon tiene `redirect_uri` configurado estrictamente como `<MCPRAM_URL>/auth/callback` (ejemplo: `https://mcp.example.com/sas-ram-mcp/auth/callback`).
  2. Confirme que `SAS_RAM_MCP_BASE_URL` coincide exactamente con `<MCPRAM_URL>`.
  3. Confirme que su ingress reescribe `/sas-ram-mcp/auth/callback` a `/auth/callback` en `sas-ram-mcp:8000`.
- **Cómo solucionarlo**: alinee `SAS_RAM_MCP_BASE_URL`, el `redirect_uri` en SASLogon y la regla de reescritura del ingress para que los tres utilicen exactamente el mismo origen y ruta HTTPS públicos.
- **No haga esto**: nunca registre URIs de redirección `http://localhost` ni URIs con comodines en SASLogon.
- **Referencia detallada**: [TROUBLESHOOTING.md §6](../../../TROUBLESHOOTING.md#6-oauth-callback--redirect-mismatch).

### "The application is not authorized to use SAS Logon Manager."

- **Qué significa**: el cliente OAuth público upstream `sas-ram-mcp` en SASLogon falta (HTTP `404`) o no cumple el contrato requerido (`allowpublic: true`, `autoapprove: true`, `scope: ["openid"]`, `authorized_grant_types: ["authorization_code", "refresh_token"]`, callback `https://<MCPRAM_HOST>/sas-ram-mcp/auth/callback`). El estado `READY 1/1` en Kubernetes confirma únicamente la salud del contenedor y **no** demuestra la disponibilidad OAuth upstream en SASLogon.
- **Dos capas OAuth**: el **registro de cliente upstream en SASLogon** crea `sas-ram-mcp` en SASLogon una vez por host SAS Viya; el **DCR / CIMD downstream en FastMCP** registra clientes MCP individuales (como `mcp-remote` o Visual Studio Code) en el `OAuthProxy` de MCPRAM.
- **Comprobaciones seguras**: un administrador de SAS Viya debe proporcionar un `SAS_ADMIN_TOKEN` efímero (la consulta y el registro de clientes SASLogon requieren privilegios administrativos). Si realizó la instalación mediante el instalador automatizado ([docs/quickstart/02-kubernetes-streamable-http.md](../../quickstart/02-kubernetes-streamable-http.md)), ejecute un dry-run de solo lectura con `VIYA_HOST`, `IMAGE_REF`, `NS` y `SAS_ADMIN_TOKEN` definidos y compruebe `SASLOGON_CLIENT_VERIFICATION`:
  - `VERIFIED`: el cliente `sas-ram-mcp` existente cumple el contrato y se conserva.
  - `REGISTERED`: el cliente ausente se creó con `--apply --register-oauth-client` y se verificó mediante `GET`.
  - `MISSING`: el cliente devolvió HTTP `404` (use `--apply --register-oauth-client` únicamente cuando sea `MISSING` en la ruta del instalador automatizado; nunca sobrescribe un cliente existente).
  - `INVALID`: el cliente existente falló la validación de contrato o SASLogon devolvió un estado inesperado; falla de forma segura sin sobrescribir.
  - `SKIPPED`: `SAS_ADMIN_TOKEN` no estaba definido; no se verificó el cliente OAuth upstream.
- **Cómo solucionarlo**: verifique o registre `sas-ram-mcp` (instalador automatizado con `--apply --register-oauth-client` cuando sea `MISSING`, o según [docs/remote-oauth-registration.md](../../remote-oauth-registration.md) para Kustomize manual), ejecute de inmediato `unset SAS_ADMIN_TOKEN`, vuelva a conectar su cliente MCP, complete el inicio de sesión en el navegador y el consentimiento de FastMCP, y valide que `ram_status` devuelva `status: ok` y API `version: 1`.
- **No haga esto**: nunca pegue `SAS_ADMIN_TOKEN` en registros, configuraciones ni argumentos CLI, nunca deje `SAS_ADMIN_TOKEN` exportado tras la verificación y nunca ejecute `scripts/install_k8s.py --apply` sobre una instalación Kustomize manual independiente.
- **Referencia detallada**: [TROUBLESHOOTING.md §6a](../../../TROUBLESHOOTING.md#6a-the-application-is-not-authorized-to-use-sas-logon-manager).

---

## `mcp-remote` dejó de funcionar después de un despliegue

- **Qué significa**: un despliegue cambió de almacenamiento efímero a un PVC persistente, rotó `SAS_RAM_MCP_JWT_SIGNING_KEY` o modificó la ruta pública, dejando `~/.mcp-auth` desincronizado con el servidor.
- **Comprobaciones seguras**: verifique que el pod esté `Ready 1/1` y que `https://<MCPRAM_HOST>/.well-known/oauth-authorization-server/sas-ram-mcp` devuelva HTTP `200`.
- **Cómo solucionarlo**: cierre el cliente MCP, ejecute `rm -rf ~/.mcp-auth` y vuelva a conectarse usando `mcp-remote@0.17.1` fijado.
- **No haga esto**: no cambie a una etiqueta sin fijar como `mcp-remote@latest`.
- **Referencia detallada**: [TROUBLESHOOTING.md §5](../../../TROUBLESHOOTING.md#5-mcp-remote-cache-reset).

---

## VS Code CIMD nativo no completa la autenticación

- **Qué significa**: Visual Studio Code inició el login CIMD nativo, pero MCPRAM no pudo obtener el documento de metadatos del cliente desde `<CLIENT_METADATA_HOST>` por HTTPS saliente.
- **Comprobaciones seguras**: revise `NetworkPolicy/sas-ram-mcp-egress` en Kubernetes y las reglas de firewall del clúster para verificar si el tráfico saliente TCP `443` hacia `<CLIENT_METADATA_HOST>` está bloqueado.
- **Cómo solucionarlo**: permita explícitamente la salida HTTPS hacia `<CLIENT_METADATA_HOST>` en su política de salida (mediante una política por FQDN si su CNI lo admite), o conecte VS Code mediante `mcp-remote@0.17.1` fijado.
- **No haga esto**: no deshabilite la protección contra SSRF de FastMCP y no elimine su `NetworkPolicy` de forma global como atajo.
- **Referencia detallada**: [06 — Configuración de Visual Studio Code](06-vscode.md) y [TROUBLESHOOTING.md §7](../../../TROUBLESHOOTING.md#7-vs-code-native-cimd-fails).

---

## MCPRAM no puede verificar el certificado de SAS Viya

- **Qué significa**: SAS Viya utiliza una Autoridad Certificadora (CA) interna o corporativa que no está en el almacén de confianza predeterminado del sistema, o el nombre de host del certificado no coincide con `SAS_RAM_BASE_URL`.
- **Comprobaciones seguras**: confirme la cadena de certificados de `<VIYA_URL>` y verifique que `SAS_RAM_CA_BUNDLE` apunte a un paquete PEM legible con los certificados CA confiables.
- **Cómo solucionarlo**: mantenga `SAS_RAM_VERIFY_SSL=true` y configure `SAS_RAM_CA_BUNDLE=/path/to/ca-bundle.crt` (montado en modo solo lectura en despliegues Kubernetes).
- **No haga esto**: nunca deshabilite la verificación de certificados TLS en producción (nunca configure `SAS_RAM_VERIFY_SSL` en false y nunca omita la verificación de certificados en `curl` o `wget`).
- **Referencia detallada**: [TROUBLESHOOTING.md §13](../../../TROUBLESHOOTING.md#13-tls--certificate-failures).

---

## La página inicial `/ram-mcp` devuelve 404

- **Qué significa**: la página inicial de navegador se deshabilitó explícitamente (`SAS_RAM_MCP_LANDING_PAGE_ENABLED=false`; el valor predeterminado del producto es `true`), el pod no se reinició tras cambiarla, o el ingress no enruta `/ram-mcp`.
- **Comprobaciones seguras**:
  1. Compruebe `SAS_RAM_MCP_LANDING_PAGE_ENABLED` en `ConfigMap/sas-ram-mcp-config`.
  2. Compruebe que su `HTTPProxy` / Ingress enrute `/ram-mcp` (sin reescritura) a `sas-ram-mcp:8000`.
- **Cómo solucionarlo**: configure `SAS_RAM_MCP_LANDING_PAGE_ENABLED="true"` en el `ConfigMap`, realice un rollout o reinicie el pod y asegúrese de que `/ram-mcp` se enrute a `sas-ram-mcp:8000`.
- **No haga esto**: no reescriba `/ram-mcp` a `/sas-ram-mcp` ni a `/mcp`.
- **Referencia detallada**: [TROUBLESHOOTING.md §14](../../../TROUBLESHOOTING.md#14-browser-landing-page-get-ram-mcp).

---

## La página inicial funciona, pero el cliente MCP no

- **Qué significa**: `/ram-mcp` sirve únicamente metadatos HTML estáticos y realiza cero llamadas a SAS RAM u OAuth. Una página inicial funcional demuestra que el pod y la ruta `/ram-mcp` están activos, no que OAuth o `/sas-ram-mcp` funcionen.
- **Comprobaciones seguras**:
  1. Confirme que su cliente MCP está configurado con `<MCPRAM_URL>` (ejemplo: `https://mcp.example.com/sas-ram-mcp`), y **no** con `/ram-mcp`.
  2. Compruebe `/.well-known/oauth-protected-resource/sas-ram-mcp` y `/.well-known/oauth-authorization-server/sas-ram-mcp`.
  3. Pruebe `ram_status` después del inicio de sesión OAuth.
- **Cómo solucionarlo**: apunte su cliente MCP al endpoint de protocolo MCP (`/sas-ram-mcp`) y resuelva cualquier discrepancia de metadatos OAuth o reescritura de ingress.
- **No haga esto**: nunca configure `/ram-mcp` como URL del endpoint MCP en un cliente MCP.
- **Referencia detallada**: [TROUBLESHOOTING.md §14](../../../TROUBLESHOOTING.md#14-browser-landing-page-get-ram-mcp).

---

## Veo 16 herramientas, pero esperaba 21

- **Qué significa**: `SAS_RAM_MCP_ENABLE_WRITE` está en `false` (valor predeterminado seguro), o el servidor no se reinició y el cliente no actualizó `tools/list` después de habilitarla.
- **Comprobaciones seguras**: confirme si su equipo realmente necesita las `5` herramientas `WRITE` opcionales y luego verifique `SAS_RAM_MCP_ENABLE_WRITE` en el entorno del servidor o `ConfigMap`.
- **Cómo solucionarlo**: solo si es operativamente necesario, defina `SAS_RAM_MCP_ENABLE_WRITE=true`, reinicie o realice un rollout del servidor y vuelva a conectar el cliente MCP para que obtenga nuevamente `tools/list` (`21` herramientas en total; `0` herramientas `DESTRUCTIVE`).
- **No haga esto**: no deje `WRITE` habilitado permanentemente cuando solo se necesiten flujos de lectura/consulta, y nunca intente habilitar herramientas `DESTRUCTIVE` (no incluidas en la v1.0).
- **Referencia detallada**: [TROUBLESHOOTING.md §10](../../../TROUBLESHOOTING.md#10-tool-list-is-stale-after-changing-risk-gates).

---

## Veo 21 herramientas y quiero deshabilitar `WRITE` nuevamente

- **Qué significa**: `SAS_RAM_MCP_ENABLE_WRITE=true` está activo actualmente en el servidor, exponiendo las `5` herramientas `WRITE` opcionales junto con las `16` herramientas predeterminadas.
- **Comprobaciones seguras**: inspeccione `SAS_RAM_MCP_ENABLE_WRITE` en el bloque `env` de su cliente MCP local o en `ConfigMap/sas-ram-mcp-config` en Kubernetes.
- **Cómo solucionarlo**: defina `SAS_RAM_MCP_ENABLE_WRITE=false`, reinicie o realice un rollout del proceso/pod MCPRAM y vuelva a conectar su cliente MCP. Confirme que la lista vuelve a `16` herramientas.
- **No haga esto**: no confíe únicamente en los interruptores por herramienta del IDE/cliente para deshabilitar `WRITE`; los controles en el cliente son solo conveniencia local, no un límite de seguridad en el servidor.
- **Referencia detallada**: [TROUBLESHOOTING.md §10 & §12](../../../TROUBLESHOOTING.md#12-per-client-tool-disabling).

---

## Una herramienta `WRITE` agotó el tiempo de espera

> **Advertencia**: Un tiempo de espera agotado o un error de transporte tras invocar una herramienta `WRITE` (`ram_create_tag`, `ram_tag_source_file`, `ram_untag_source_file`, `ram_upload_source_file` o `ram_create_local_source`) significa que el **resultado es desconocido**. SAS RAM pudo haber completado la mutación aunque el cliente haya agotado el tiempo de espera.

- **Qué significa**: MCPRAM realiza intencionalmente **cero reintentos automáticos** en herramientas `WRITE` (y en `POST /query`) para evitar mutaciones duplicadas.
- **Comprobaciones seguras**: antes de hacer cualquier otra acción, inspeccione el estado actual en SAS RAM mediante la herramienta de solo lectura correspondiente:
  - `ram_list_tags` (después de `ram_create_tag`)
  - `ram_list_sources` o `ram_get_source` (después de `ram_create_local_source`)
  - `ram_list_source_files` o `ram_get_source_file` (después de `ram_upload_source_file`, `ram_tag_source_file` o `ram_untag_source_file`)
- **Cómo solucionarlo**: solo emita una nueva llamada `WRITE` si la comprobación de solo lectura confirma que el cambio no se aplicó.
- **No haga esto**: nunca reintente a ciegas una herramienta `WRITE` que agotó el tiempo de espera sin verificar primero el estado actual.
- **Referencia detallada**: [TROUBLESHOOTING.md §11](../../../TROUBLESHOOTING.md#11-write-calls-and-retry-safety).

---

## El pod de Kubernetes está esperando la desconexión del PVC

- **Qué significa**: durante un reinicio del pod o cambio de nodo, el controlador de almacenamiento está desacoplando el volumen `ReadWriteOnce` (**RWO**) `sas-ram-mcp-oauth-state` del nodo anterior antes de adjuntarlo al nuevo nodo.
- **Comprobaciones seguras**:
  ```bash
  kubectl -n "<NAMESPACE>" describe pod -l app.kubernetes.io/name=sas-ram-mcp
  kubectl -n "<NAMESPACE>" get deployment sas-ram-mcp -o jsonpath='{.spec.replicas}{" "}{.spec.strategy.type}{"\n"}'
  ```
- **Cómo solucionarlo**: confirme que `replicas` sea `1` y `strategy.type` sea `Recreate`, y espere a que el controlador de volumen complete el desacople/acople (una breve pausa es esperada en almacenamiento en bloque RWO).
- **No haga esto**: no incremente `replicas` por encima de `1`, no cambie a `RollingUpdate` y no elimine el PVC mientras espera.
- **Referencia detallada**: [TROUBLESHOOTING.md §9](../../../TROUBLESHOOTING.md#9-kubernetes-rwo-volume-waiting-for-detach).

---

## El pod inicia, pero falla la sonda de disponibilidad

- **Qué significa**: el contenedor inició, pero `/health/ready` está fallando — o, en modo `oauth-proxy`, la sonda de arranque fail-closed detectó que `/var/lib/sas-ram-mcp` no tiene permisos de escritura o que `SAS_RAM_MCP_JWT_SIGNING_KEY` falta o es demasiado corta (`<32` caracteres).
- **Comprobaciones seguras**:
  ```bash
  kubectl -n "<NAMESPACE>" logs deployment/sas-ram-mcp
  kubectl -n "<NAMESPACE>" get pvc sas-ram-mcp-oauth-state
  ```
- **Cómo solucionarlo**:
  1. Asegúrese de que `sas-ram-mcp-oauth-state` esté `Bound` y sea escribible por el usuario del contenedor (`deploy/kubernetes/overlays/oauth-proxy/deployment-patch.yaml` define `fsGroup: 10001`; adapte `fsGroup` en un overlay de entorno para los SCC `restricted` / `restricted-v2` de OpenShift si es necesario).
  2. Asegúrese de que `Secret/sas-ram-mcp-secrets` exista con una clave `SAS_RAM_MCP_JWT_SIGNING_KEY` de `>=32` caracteres.
  3. Asegúrese de que `SAS_RAM_BASE_URL`, `SAS_RAM_MCP_TOKEN_ISSUER` y `SAS_RAM_MCP_JWKS_URI` sean URLs HTTPS válidas sin valores `<PLACEHOLDER>` restantes.
- **No haga esto**: no ejecute el contenedor como `root` ni conceda SCC permisivos de OpenShift (`anyuid` / `privileged`) para eludir permisos de volumen.
- **Referencia detallada**: [TROUBLESHOOTING.md §8](../../../TROUBLESHOOTING.md#8-persistent-oauth-store-startup-failure).

---

## Las pruebas de contrato indican que el OpenAPI de SAS RAM no está inicializado

- **Qué significa**: ejecutó `tests/contract/` o `scripts/generate_openapi_coverage.py` en una copia local que aún no cuenta con una copia verificada de `spec/SASRetrievalAgentManager-v1-openapi.yml`. Las pruebas unitarias (`tests/unit/`) se ejecutan sin ella, mientras que las pruebas de contrato fallan de forma segura (fail-closed) hasta que descargue y verifique la especificación oficial.
- **Comprobaciones seguras**:
  ```bash
  ls -la spec/
  ```
- **Cómo solucionarlo**: descargue la especificación OpenAPI oficial de la API v1 de SAS RAM por HTTPS verificado desde el SAS Developer Portal y verifique su digest SHA-256 contra `spec/SASRetrievalAgentManager-v1-openapi.yml.sha256` siguiendo [spec/README.md](../../../spec/README.md):
  ```bash
  curl --fail --silent --show-error --proto '=https' --tlsv1.2 \
    https://developer.sas.com/api/apis/SASRetrievalAgentManager-v1/specifications/openapi.yml \
    -o spec/SASRetrievalAgentManager-v1-openapi.yml
  sha256sum -c spec/SASRetrievalAgentManager-v1-openapi.yml.sha256
  ```
- **No haga esto**: nunca deshabilite la verificación TLS durante la descarga y nunca sobrescriba `spec/SASRetrievalAgentManager-v1-openapi.yml.sha256` automáticamente si ocurre una discrepancia de suma de comprobación.
- **Referencia detallada**: [spec/README.md](../../../spec/README.md).
