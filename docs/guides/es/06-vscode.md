# 06 — Configuración de Visual Studio Code

- **Language**: Español
- **Locale**: `es`
- **Canonical source**: No
- **Canonical file**: [`../en/06-vscode.md`](../en/06-vscode.md)
- **Translation key**: `guide-06-vscode`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-01

Esta guía explica cómo conectar **Visual Studio Code** a un despliegue remoto de MCPRAM (`oauth-proxy`) utilizando MCP remoto nativo con **OAuth Client ID Metadata Documents (CIMD)**.

- **Clasificación de compatibilidad**: `LIVE-VALIDATED-CONDITIONAL` (consulte [COMPATIBILITY.md](../../../COMPATIBILITY.md)).

## Qué significa CIMD en términos sencillos

La mayoría de los clientes OAuth utilizan un `client_id` registrado previamente o llaman a un endpoint de Dynamic Client Registration (**DCR**). Visual Studio Code MCP remoto nativo utiliza **CIMD** (OAuth Client ID Metadata Documents):

1. Visual Studio Code envía una URL HTTPS como su `client_id`.
2. MCPRAM (a través de FastMCP `OAuthProxy`) realiza una solicitud HTTPS saliente a esa URL (`<CLIENT_METADATA_HOST>`) para obtener y verificar el documento de metadatos del cliente.
3. FastMCP aplica protecciones integradas contra **SSRF** (Server-Side Request Forgery) antes de consultar la URL.
4. Una vez verificado, el inicio de sesión en SASLogon y el consentimiento de FastMCP se completan con normalidad.

## Requisito previo obligatorio: salida HTTPS

Dado que MCPRAM debe obtener el documento de metadatos del cliente desde `<CLIENT_METADATA_HOST>`, CIMD nativo de VS Code funciona **únicamente** cuando el pod del servidor MCPRAM tiene acceso saliente HTTPS (TCP `443`) hacia `<CLIENT_METADATA_HOST>`.

### Qué ocurre si la salida está bloqueada

Si un firewall o una `NetworkPolicy` estricta de salida en Kubernetes bloquea el tráfico HTTPS saliente desde el pod `sas-ram-mcp` hacia `<CLIENT_METADATA_HOST>`:

- La autenticación no avanza después de que VS Code inicia el login OAuth porque MCPRAM no puede obtener el documento de metadatos del cliente.

> **Regla de seguridad**: Nunca deshabilite la protección contra SSRF de FastMCP, nunca deshabilite la verificación de certificados TLS y nunca elimine su `NetworkPolicy` de forma global. En su lugar, elija una de las dos opciones seguras siguientes:
>
> 1. **Permitir el host específico de metadatos**: habilite salida TCP `443` hacia `<CLIENT_METADATA_HOST>` en su política de salida (por ejemplo, mediante una política de salida basada en FQDN cuando su CNI lo admita).
> 2. **Utilizar un puente DCR local**: conéctese mediante `mcp-remote@0.17.1` fijado en lugar de CIMD nativo, de modo que el pod del servidor no necesite obtener metadatos externos.

## Configurar Visual Studio Code

MCPRAM no fija una única versión del esquema `.vscode/mcp.json` en este repositorio porque la interfaz y el esquema del archivo de configuración MCP nativo de Visual Studio Code evolucionan entre versiones de VS Code.

Para configurar su servidor MCPRAM remoto en Visual Studio Code:

1. Revise [docs/client-compatibility.md](../../client-compatibility.md) para ver las notas actuales de compatibilidad de Visual Studio Code.
2. Utilice el flujo nativo de configuración de servidores MCP de Visual Studio Code (Paleta de comandos / interfaz de configuración MCP o archivo de configuración MCP admitido en el espacio de trabajo/usuario) para agregar su URL Streamable HTTP remota:
   - Ejemplo de endpoint de protocolo (solo ejemplo): `https://mcp.example.com/sas-ram-mcp`
   - **No** ingrese `/ram-mcp` (esa es la página inicial para navegadores humanos, no el endpoint de protocolo MCP).
   - **No** ingrese un token bearer estático.
3. Inicie la conexión del servidor en Visual Studio Code y complete el inicio de sesión interactivo en SASLogon y el consentimiento en su navegador.

### Alternativa: usar `mcp-remote@0.17.1` fijado

Si su clúster de Kubernetes bloquea la salida HTTPS hacia `<CLIENT_METADATA_HOST>` y no puede permitirla, configure Visual Studio Code para ejecutar un comando MCP local `stdio` respaldado por `mcp-remote@0.17.1` fijado apuntando a su `<MCPRAM_URL>` (ejemplo: `https://mcp.example.com/sas-ram-mcp`), utilizando el mismo patrón de puente `npx -y mcp-remote@0.17.1 <MCPRAM_URL>` documentado en [03 — Configuración de Google Antigravity](03-antigravity.md).

## Validar su conexión

Ejecute ambas comprobaciones una vez completada la autenticación:

1. **Ejecutar `ram_status`** (sin parámetros):
   - **Resultado esperado**: finaliza correctamente e informa `Status: ok` y `API version: 1`.
2. **Inspeccionar la lista de herramientas**:
   - **Resultado esperado**: exactamente **`16` herramientas predeterminadas** están visibles (`SAS_RAM_MCP_ENABLE_WRITE=false`).

## Solución de problemas

- Si la autenticación de VS Code se detiene o falla durante el descubrimiento OAuth, consulte [07 — Solución de problemas](07-troubleshooting.md#vs-code-cimd-nativo-no-completa-la-autenticacion) y [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md).
