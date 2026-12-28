# 03 — Configuración de Google Antigravity

- **Language**: Español
- **Locale**: `es`
- **Canonical source**: No
- **Canonical file**: [`../en/03-antigravity.md`](../en/03-antigravity.md)
- **Translation key**: `guide-03-antigravity`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-01

Esta guía muestra cómo conectar **Google Antigravity** con MCPRAM utilizando un servidor `stdio` local (Recorrido A) o un servidor Streamable HTTP remoto compartido (Recorrido B).

Ambas opciones siguientes son `LIVE-VALIDATED` en MCPRAM v1.0.

## Opción A — `stdio` local (Usuario de estación de trabajo)

Utilice esta opción si completó [01 — Instalación](01-installation.md) y [02 — Configuración local `stdio`](02-local-stdio.md) en su estación de trabajo.

### Paso 1 — Confirmar que sus credenciales locales están activas

Antes de abrir Google Antigravity, verifique que su caché local de credenciales sea válido:

```bash
.venv/bin/sas-ram-mcp auth status
```

**Resultado esperado**:

- `Usable credential : yes`
- `Endpoint compatibility: compatible`

**Si esto falla**:

- Ejecute `.venv/bin/sas-ram-mcp-login --endpoint "<VIYA_URL>"` (consulte [02 — Configuración local `stdio`](02-local-stdio.md)).

### Paso 2 — Agregar el servidor `stdio` local a la configuración MCP de Antigravity

Abra el archivo de configuración MCP de Google Antigravity y agregue la siguiente entrada de servidor. Reemplace `/absolute/path/to/MCPRAM` por la ruta completa de su directorio `MCPRAM` clonado y reemplace `https://viya.example.com` (URL de ejemplo) por su `<VIYA_URL>`:

```json
{
  "mcpServers": {
    "sas-ram": {
      "command": "/absolute/path/to/MCPRAM/.venv/bin/sas-ram-mcp",
      "args": ["--transport", "stdio"],
      "env": {
        "SAS_RAM_BASE_URL": "https://viya.example.com/SASRetrievalAgentManager/api/v1",
        "SAS_RAM_VERIFY_SSL": "true",
        "SAS_RAM_REQUEST_TIMEOUT": "30.0",
        "SAS_RAM_MCP_ENABLE_WRITE": "false",
        "SAS_RAM_MCP_ENABLE_DESTRUCTIVE": "false"
      }
    }
  }
}
```

> **Nota**: **No** agregue `SAS_RAM_ACCESS_TOKEN` en este archivo JSON. Con `sas-ram-mcp-login`, MCPRAM lee automáticamente su caché exclusivo del propietario `~/.sas-ram-mcp/credentials.json` en cada solicitud. Si su entorno SAS Viya utiliza una CA corporativa, agregue `"SAS_RAM_CA_BUNDLE": "/path/to/ca-bundle.crt"` dentro de `"env"`.

### Paso 3 — Recargar los servidores MCP en Google Antigravity

Guarde el archivo de configuración y recargue o actualice los servidores MCP en Google Antigravity.

**Resultado esperado**:

- El servidor MCP `sas-ram` aparece conectado sin errores de inicio.

**Si esto falla**:

- Compruebe que `"command"` apunte a la ruta absoluta exacta de `.venv/bin/sas-ram-mcp`.
- Confirme que no haya dejado una coma sobrante en el objeto JSON.

---

## Opción B — MCPRAM remoto (Streamable HTTP compartido)

Utilice esta opción si su equipo de plataforma realizó el despliegue remoto de MCPRAM sobre HTTPS (consulte [04 — Arquitectura Streamable HTTP remota](04-remote-http.md) y [05 — Despliegue en Kubernetes](05-kubernetes.md)).

### Límite de compatibilidad observado para `serverUrl` nativo

El transporte OAuth nativo `serverUrl` de Antigravity **no está soportado** con la arquitectura validada actualmente de SASLogon y RFC 7591 Dynamic Client Registration (DCR). En la validación actual, `serverUrl` nativo recupera los metadados pero no ejecuta DCR, lo que produce `Unauthorized` durante `initialize`.

Para conectar Google Antigravity a MCPRAM remoto, utilice el puente validado y fijado **`mcp-remote@0.17.1`**.

### Paso 1 — Verificar que Node.js / `npx` esté instalado

`mcp-remote@0.17.1` se ejecuta mediante `npx` (incluido con Node.js):

```bash
npx --version
```

**Resultado esperado**:

- Imprime un número de versión (por ejemplo, `10.9.0`).

**Si esto falla**:

- Instale una versión LTS compatible de Node.js para que `npx` esté disponible en su `PATH`.

### Paso 2 — Agregar la entrada del servidor remoto usando `mcp-remote@0.17.1`

Abra el archivo de configuración MCP de Google Antigravity y agregue la entrada siguiente. Reemplace la URL de ejemplo `https://mcp.example.com/sas-ram-mcp` por su `<MCPRAM_URL>`:

```json
{
  "mcpServers": {
    "sas-ram-remote": {
      "command": "npx",
      "args": ["-y", "mcp-remote@0.17.1", "https://mcp.example.com/sas-ram-mcp"]
    }
  }
}
```

> **Advertencia**: Fije siempre la versión exacta `mcp-remote@0.17.1`. No utilice etiquetas sin fijar como `mcp-remote@latest`.

> **Nota**: Si configuró previamente un servidor `stdio` local (`sas-ram`), desactívelo mientras valida el modo remoto para asegurarse de que las llamadas a herramientas se dirijan a `sas-ram-remote`.

### Paso 3 — Completar el inicio de sesión OAuth interactivo

Guarde el archivo de configuración y actualice los servidores MCP en Google Antigravity:

1. `mcp-remote@0.17.1` registra un callback local efímero en `OAuthProxy` de MCPRAM mediante DCR.
2. Su navegador abre SASLogon para iniciar sesión y muestra la pantalla de consentimiento de FastMCP.
3. Apruebe el acceso y vuelva a Google Antigravity.

**Resultado esperado**:

- El navegador indica que la autorización se completó correctamente y `sas-ram-remote` se conecta sin errores.

**Si esto falla**:

- Si aparece `"Client Not Registered"` después de una migración del servidor o una rotación de la clave de firma, borre el caché local de `mcp-remote` (`rm -rf ~/.mcp-auth`) y vuelva a conectarse.
- Consulte [07 — Solución de problemas](07-troubleshooting.md) para otros errores de OAuth.

---

## Validar su conexión

Ejecute estas dos comprobaciones en Google Antigravity después de completar la Opción A o la Opción B.

### Comprobación 1 — Ejecutar `ram_status`

Solicite a Google Antigravity que ejecute la herramienta `ram_status` (no requiere parámetros).

**Resultado esperado**:

- La herramienta finaliza correctamente e informa metadatos de estado de SAS RAM, incluidos:
  - Status: `ok`
  - API version: `1`

**Si esto falla**:

- En la Opción A, ejecute `.venv/bin/sas-ram-mcp auth status` para verificar que su token local no haya vencido.
- En la Opción B, confirme que el inicio de sesión en el navegador se completó y consulte [07 — Solución de problemas](07-troubleshooting.md).

### Comprobación 2 — Verificar la cantidad predeterminada de herramientas

Inspeccione la lista de herramientas visibles (`tools/list`) para su servidor MCPRAM en Google Antigravity.

**Resultado esperado**:

- Exactamente **`16` herramientas** están visibles de forma predeterminada (`SAS_RAM_MCP_ENABLE_WRITE=false`).
- **No** necesita habilitar herramientas `WRITE` para validar MCPRAM.

> **Nota de seguridad**: Antigravity permite activar o desactivar herramientas individuales en la interfaz. Considere los controles del lado del cliente solo como conveniencia local; el límite de seguridad autoritativo es siempre la configuración `SAS_RAM_MCP_ENABLE_WRITE` en el servidor.

## Solución de problemas

- Guía de síntomas para principiantes: [07 — Solución de problemas](07-troubleshooting.md)
- Solución de problemas técnica detallada: [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md)
- Notas completas de compatibilidad de clientes: [docs/client-compatibility.md](../../client-compatibility.md)
