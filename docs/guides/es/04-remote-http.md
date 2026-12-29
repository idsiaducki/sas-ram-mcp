# 04 — Arquitectura Streamable HTTP remota

- **Language**: Español
- **Locale**: `es`
- **Canonical source**: No
- **Canonical file**: [`../en/04-remote-http.md`](../en/04-remote-http.md)
- **Translation key**: `guide-04-remote-http`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-29

Esta guía explica cómo funciona MCPRAM como un servicio HTTPS remoto compartido para que un administrador de plataforma comprenda cada componente antes del despliegue en Kubernetes en [05 — Despliegue en Kubernetes](05-kubernetes.md).

## 1. Descripción general de la arquitectura

MCPRAM admite dos transportes:

- **`stdio` local**: se ejecuta en la estación de trabajo de un usuario como subproceso y lee credenciales locales en caché (`~/.sas-ram-mcp/credentials.json` o `~/.sas/credentials.json`).
- **Streamable HTTP remoto** (`--transport streamable-http`): se ejecuta como un servicio de red compartido (normalmente en Kubernetes) detrás de un ingress o gateway con terminación TLS.

En modo Streamable HTTP remoto:

- Cada invocador se autentica individualmente mediante OAuth 2.1 sobre HTTPS verificado.
- MCPRAM crea un cliente SAS RAM por solicitud que transporta únicamente el token bearer upstream verificado de ese invocador en un grupo HTTP sin cookies.
- El modo remoto **nunca** recurre a `SAS_RAM_ACCESS_TOKEN` ni a archivos locales de caché de credenciales.

## 2. URL pública de MCPRAM

`SAS_RAM_MCP_BASE_URL` es la URL HTTPS pública a la que acceden los clientes MCP a través de su ingress o proxy inverso.

- Ejemplo (solo ejemplo de documentación): `https://mcp.example.com/sas-ram-mcp`
- Marcador de posición: `<MCPRAM_URL>`

MCPRAM utiliza `SAS_RAM_MCP_BASE_URL` para construir los metadatos OAuth, las URLs de callback y (si está habilitada) las URLs de la página inicial. Ignora encabezados `Host` y `X-Forwarded-*` no confiables.

## 3. Ruta MCP

`SAS_RAM_MCP_HTTP_PATH` controla la ruta HTTP donde MCPRAM sirve el protocolo Streamable HTTP MCP:

- Valor predeterminado del producto: `/mcp`
- Ejemplo validado en host compartido: `/sas-ram-mcp` (por ejemplo, `https://mcp.example.com/sas-ram-mcp`)

En hosts SAS Viya compartidos, `/mcp` suele estar reservado para otro servicio MCP. Configurar `SAS_RAM_MCP_HTTP_PATH=/sas-ram-mcp` evita colisiones. La ruta es configurable; `/sas-ram-mcp` es una convención validada, no obligatoria en todo despliegue.

## 4. Modos de autenticación

El transporte Streamable HTTP remoto admite dos modos de autenticación configurados mediante `SAS_RAM_MCP_AUTH_MODE`:

| Modo | Recomendado para | Cómo funciona |
| --- | --- | --- |
| **`oauth-proxy`** | **SAS Viya / SASLogon (recomendado)** | Ejecuta el `OAuthProxy` estándar de FastMCP para ofrecer metadatos RFC 8414, RFC 7591 Dynamic Client Registration (DCR) y OAuth Client ID Metadata Documents (CIMD) frente a SASLogon. Reenvía únicamente el token de acceso upstream de SASLogon a SAS RAM (nunca el JWT de referencia de FastMCP). |
| **`resource-server`** | Servidores de autorización compatibles con RFC 8414 + DCR | Publica metadatos RFC 9728 Protected Resource Metadata y verifica JWTs `RS256` directamente mediante JWKS, sin clave de firma ni PVC. |

**Por qué se recomienda `oauth-proxy` para SASLogon**: SASLogon no publica metadatos RFC 8414 Authorization Server en la ruta que esperan los clientes MCP y no expone `registration_endpoint` para DCR. El modo `oauth-proxy` cubre esa brecha limpiamente manteniendo mínima la configuración del cliente OAuth en SASLogon.

## 5. Requisitos de SASLogon

Antes de realizar el despliegue en modo `oauth-proxy`, recupere el documento autoritativo de descubrimiento OIDC de su entorno SAS Viya sobre HTTPS verificado:

```bash
curl --fail --silent --show-error \
  "<VIYA_URL>/SASLogon/.well-known/openid-configuration" | jq '{
    issuer,
    authorization_endpoint,
    token_endpoint,
    jwks_uri,
    code_challenge_methods_supported,
    id_token_signing_alg_values_supported,
    scopes_supported
  }'
```

**Resultado esperado**:

- `issuer`: cadena exacta para copiar literalmente en `SAS_RAM_MCP_TOKEN_ISSUER` (nunca la suponga ni la derive de `token_endpoint`).
- `jwks_uri`: URL HTTPS exacta para copiar en `SAS_RAM_MCP_JWKS_URI`.
- `code_challenge_methods_supported`: incluye `"S256"`.
- `id_token_signing_alg_values_supported`: incluye `"RS256"`.
- `scopes_supported`: incluye `"openid"`.

**Si esto falla**:

- Confirme que `<VIYA_URL>` sea accesible por HTTPS con un certificado confiable. Nunca deshabilite la verificación de certificados TLS.

## 6. Cliente OAuth público

En modo `oauth-proxy`, registre un cliente OAuth **público** en SASLogon (no se crea ni almacena ningún `client_secret` de SASLogon):

```json
{
  "client_id": "sas-ram-mcp",
  "scope": ["openid"],
  "authorized_grant_types": ["authorization_code", "refresh_token"],
  "redirect_uri": ["https://mcp.example.com/sas-ram-mcp/auth/callback"],
  "autoapprove": true,
  "allowpublic": true,
  "access_token_validity": 36000
}
```

Reemplace `https://mcp.example.com/sas-ram-mcp/auth/callback` (URL de ejemplo) por `<MCPRAM_URL>/auth/callback`.

Reglas clave:

- Registre **únicamente** `<MCPRAM_URL>/auth/callback` en el cliente SASLogon.
- **Nunca** registre URIs de redirección `http://localhost` en SASLogon.
- Utilice `SAS_RAM_MCP_OAUTH_TOKEN_AUTH_METHOD=none` (valor predeterminado validado en vivo).
- Compruebe `GET <VIYA_URL>/SASLogon/oauth/clients/sas-ram-mcp` antes de crear; nunca sobrescriba a ciegas un cliente de producción existente.

Para el procedimiento completo de registro, consulte [docs/remote-oauth-registration.md](../../remote-oauth-registration.md).

## 7. PKCE `S256`

**PKCE** (Proof Key for Code Exchange) protege el flujo OAuth Authorization Code contra la interceptación de códigos sin requerir un secreto de cliente. MCPRAM exige el método de desafío `S256` tanto en el tramo cliente-a-`OAuthProxy` como en el tramo `OAuthProxy`-a-SASLogon.

## 8. DCR (Dynamic Client Registration)

**DCR** (RFC 7591 Dynamic Client Registration) permite que un cliente o puente MCP (como `mcp-remote@0.17.1`) se registre dinámicamente en el endpoint `/sas-ram-mcp/register` de MCPRAM y vincule su callback local efímero (`http://localhost:<port>/oauth/callback`) dentro de `OAuthProxy` de MCPRAM.

- Los registros dinámicos están acotados por `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` (predeterminado `2592000` segundos / 30 días, rango permitido `3600..31536000`).
- Los clientes activos se renuevan automáticamente en cada intercambio o renovación exitosa de token.
- Los registros inactivos vencen y se eliminan automáticamente.

## 9. CIMD (OAuth Client ID Metadata Documents)

**CIMD** (OAuth Client ID Metadata Documents) es una alternativa a DCR utilizada por clientes como Visual Studio Code MCP remoto nativo. En lugar de llamar a `/register`, el cliente envía una URL HTTPS como su `client_id`.

- FastMCP obtiene y valida ese documento de metadatos HTTPS con protecciones integradas contra SSRF (Server-Side Request Forgery).
- **Requisito previo**: el servidor MCPRAM debe contar con salida HTTPS hacia `<CLIENT_METADATA_HOST>`. Si su firewall o `NetworkPolicy` bloquea ese host, CIMD nativo no podrá completarse (consulte [06 — Configuración de Visual Studio Code](06-vscode.md)).

## 10. Estado OAuth persistente

En modo `oauth-proxy`, FastMCP guarda registros DCR cifrados y asignaciones de tokens upstream en un `FileTreeStore` bajo `FASTMCP_HOME` (`/var/lib/sas-ram-mcp`), cifrado con una clave derivada de `SAS_RAM_MCP_JWT_SIGNING_KEY`.

- **Límite de réplica única**: MCPRAM v1.0 utiliza `replicas: 1`, `strategy: Recreate` y un **PVC** (PersistentVolumeClaim) `ReadWriteOnce` (**RWO**) para que solo un pod escriba en el directorio de estado a la vez.
- **Separación de la clave de firma**: `SAS_RAM_MCP_JWT_SIGNING_KEY` (`>=32` caracteres aleatorios) se almacena únicamente en un `Secret` de Kubernetes, nunca en un `ConfigMap` ni en Git. **No** es un `client_secret` de SASLogon.
- **Rotación de clave o reinicio de estado**: rotar `SAS_RAM_MCP_JWT_SIGNING_KEY` o limpiar el PVC invalida el estado cifrado previo; los clientes deberán borrar su caché de registro (por ejemplo, `~/.mcp-auth`) e iniciar sesión una vez.
- **Sin copias de seguridad en el PVC OAuth**: no habilite copias de seguridad ni instantáneas automatizadas en el PVC de estado OAuth.

## 11. TLS

- Mantenga `SAS_RAM_VERIFY_SSL=true` en todo momento en producción.
- Nunca deshabilite la verificación de certificados en MCPRAM, `curl`, `wget` ni en su controlador de ingress.
- Si SAS Viya utiliza una CA privada o corporativa, monte el paquete PEM de confianza en modo solo lectura dentro del contenedor y configure `SAS_RAM_CA_BUNDLE=/path/to/ca-bundle.crt`.
- Termine el HTTPS orientado al cliente en su ingress o proxy inverso con un certificado válido que coincida con `<MCPRAM_HOST>`.

## 12. Configuración obligatoria

Variables de entorno mínimas para el modo remoto `oauth-proxy` (los valores no secretos van en `ConfigMap`; `SAS_RAM_MCP_JWT_SIGNING_KEY` va únicamente en `Secret`):

| Variable | Valor de ejemplo | Almacenar en |
| --- | --- | --- |
| `SAS_RAM_BASE_URL` | `https://viya.example.com/SASRetrievalAgentManager/api/v1` | `ConfigMap` |
| `SAS_RAM_VERIFY_SSL` | `true` | `ConfigMap` |
| `SAS_RAM_MCP_HOST` | `0.0.0.0` | `ConfigMap` |
| `SAS_RAM_MCP_PORT` | `8000` | `ConfigMap` |
| `SAS_RAM_MCP_HTTP_PATH` | `/sas-ram-mcp` | `ConfigMap` |
| `SAS_RAM_MCP_BASE_URL` | `https://mcp.example.com/sas-ram-mcp` | `ConfigMap` |
| `SAS_RAM_MCP_AUTH_MODE` | `oauth-proxy` | `ConfigMap` |
| `SAS_RAM_MCP_OAUTH_CLIENT_ID` | `sas-ram-mcp` | `ConfigMap` |
| `SAS_RAM_MCP_OAUTH_TOKEN_AUTH_METHOD` | `none` | `ConfigMap` |
| `SAS_RAM_MCP_TOKEN_ISSUER` | `<issuer exacto del descubrimiento SASLogon>` | `ConfigMap` |
| `SAS_RAM_MCP_JWKS_URI` | `https://viya.example.com/SASLogon/token_keys` | `ConfigMap` |
| `SAS_RAM_MCP_ENABLE_WRITE` | `false` | `ConfigMap` |
| `SAS_RAM_MCP_ENABLE_DESTRUCTIVE` | `false` | `ConfigMap` |
| `SAS_RAM_MCP_ALLOW_RAW_BEARER` | `false` | `ConfigMap` |
| `SAS_RAM_MCP_LANDING_PAGE_ENABLED` | `true` | `ConfigMap` |
| `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` | `2592000` | `ConfigMap` |
| `SAS_RAM_MCP_JWT_SIGNING_KEY` | `<secreto aleatorio de 32+ bytes>` | `Secret` |

Ejemplo de comando de verificación local (solo para desarrollo; no lo ejecute con secretos de producción en la línea de comandos del shell):

```bash
.venv/bin/sas-ram-mcp --transport streamable-http --host 127.0.0.1 --port 8000 --path /sas-ram-mcp
```

## 13. Página inicial de navegador (`/ram-mcp`)

MCPRAM incluye una página inicial HTML estática opcional, sin JavaScript, en la ruta fija `/ram-mcp` (ejemplo: `https://mcp.example.com/ram-mcp`).

- **Valor predeterminado del producto**: `SAS_RAM_MCP_LANDING_PAGE_ENABLED=true` (establezca `SAS_RAM_MCP_LANDING_PAGE_ENABLED=false` para deshabilitarla y devolver HTTP `404`).
- **Reinicio requerido**: cambiar `SAS_RAM_MCP_LANDING_PAGE_ENABLED` requiere reiniciar o desplegar nuevamente el pod de MCPRAM.
- **Estrictamente separada del protocolo MCP**: `/ram-mcp` es únicamente para navegadores humanos. **Nunca** es el endpoint de protocolo MCP (el endpoint de protocolo permanece en `SAS_RAM_MCP_HTTP_PATH`, como `/sas-ram-mcp`).
- **Qué muestra cuando está habilitada**:
  - URL configurada del endpoint de protocolo MCP
  - Modo de autenticación (`oauth-proxy` o `resource-server`)
  - Cantidad activa de herramientas (`16` predeterminadas o `21` cuando `WRITE` está habilitado)
  - Estado de la compuerta `WRITE` (`disabled` o `enabled`)
  - Notas rápidas de compatibilidad de clientes
- **Qué NO verifica**: `/ram-mcp` sirve únicamente metadatos estáticos y realiza cero llamadas a SAS RAM. Que cargue `/ram-mcp` **no** demuestra que OAuth de SASLogon o la conectividad con SAS RAM funcionen; valide siempre la conectividad funcional con `ram_status` desde un cliente MCP.

## 14. Validación

Después del despliegue de HTTP remoto (en [05 — Despliegue en Kubernetes](05-kubernetes.md)), valide en este orden:

1. Las sondas internas de estado (`/health/live` y `/health/ready`) devuelven HTTP `200`.
2. Protected Resource Metadata (`/.well-known/oauth-protected-resource/sas-ram-mcp`) devuelve HTTP `200`.
3. En modo `oauth-proxy`, Authorization Server Metadata (`/.well-known/oauth-authorization-server/sas-ram-mcp`) devuelve HTTP `200` con `issuer` coincidente.
4. Un `POST` sin autenticar a `/sas-ram-mcp` devuelve HTTP `401` con encabezado `WWW-Authenticate`.
5. Si está habilitada, `GET /ram-mcp` devuelve HTTP `200` HTML mostrando el endpoint y la cantidad de herramientas esperados.
6. Un cliente MCP autenticado ejecuta `ram_status` (`Status: ok`, `API version: 1`) y visualiza `16` herramientas predeterminadas.

El estado `READY 1/1` en Kubernetes confirma únicamente la salud del contenedor y no verifica el registro del cliente OAuth upstream en SASLogon (`sas-ram-mcp`); para la verificación mediante el instalador automatizado (`scripts/install_k8s.py`, `SASLOGON_CLIENT_VERIFICATION`), consulte [docs/quickstart/02-kubernetes-streamable-http.md](../../quickstart/02-kubernetes-streamable-http.md).

## 15. Límites conocidos

- **Estado `oauth-proxy` de réplica única**: `replicas: 1` y `strategy: Recreate` sobre un PVC RWO son obligatorios en la v1.0. El almacenamiento compartido activo/activo en múltiples réplicas (como Redis) está fuera del alcance de la v1.0.
- **`WRITE` deshabilitado por defecto**: mantenga `SAS_RAM_MCP_ENABLE_WRITE=false` a menos que exista una necesidad operativa explícita de las `5` herramientas `WRITE` opcionales (`21` en total). Las herramientas `DESTRUCTIVE` no se incluyen (`0` expuestas).
- **Google Antigravity remoto**: utilice `mcp-remote@0.17.1` fijado; `serverUrl` OAuth nativo no está soportado con la arquitectura validada de SASLogon/DCR.
- **VS Code CIMD nativo**: `LIVE-VALIDATED-CONDITIONAL`, requiere salida HTTPS hacia `<CLIENT_METADATA_HOST>`.
- **OpenShift**: `DESIGN-COMPATIBLE / LIVE-VALIDATION-PENDING`.
- **`ram_get_query_result`**: excluido de la v1.0 (`BLOCKED_PENDING_LIVE_VALIDATION`).

Siguiente paso: continúe con [05 — Despliegue en Kubernetes](05-kubernetes.md).
