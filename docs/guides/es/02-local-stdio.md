# 02 — Configuración local `stdio`

- **Language**: Español
- **Locale**: `es`
- **Canonical source**: No
- **Canonical file**: [`../en/02-local-stdio.md`](../en/02-local-stdio.md)
- **Translation key**: `guide-02-local-stdio`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-01

Esta guía muestra cómo autenticarse en SAS Viya, verificar sus credenciales locales y ejecutar MCPRAM de forma segura sobre el transporte local `stdio` en su estación de trabajo.

## Qué significa `stdio`

`stdio` (entrada y salida estándar) significa que su cliente MCP inicia MCPRAM como un proceso local en segundo plano en su equipo y se comunica con él mediante tuberías de entrada/salida estándar; no se abre ningún puerto HTTP local y ninguna otra máquina puede conectarse a él.

## Cómo resuelve MCPRAM las credenciales locales

En modo `stdio`, MCPRAM comprueba tres fuentes locales de credenciales en este orden exacto en cada solicitud:

1. **Variable de entorno `SAS_RAM_ACCESS_TOKEN`** (máxima precedencia, solo para uso temporal en tiempo de ejecución).
2. **Caché de credenciales de MCPRAM**: `~/.sas-ram-mcp/credentials.json` (creado por `sas-ram-mcp-login`, recomendado).
3. **Caché de credenciales de SAS CLI**: `~/.sas/credentials.json` (creado por `sas-viya auth loginCode`, utilizando `SAS_CLI_PROFILE`, valor predeterminado `Default`).

> **Advertencia**: **No** coloque `SAS_RAM_ACCESS_TOKEN` en `~/.bashrc`, `~/.zshrc` ni en archivos de configuración versionados, y no pegue tokens bearer en comandos que permanezcan en el historial del shell. Utilice `sas-ram-mcp-login` para que los tokens permanezcan en un archivo exclusivo del propietario (`0600`) fuera de Git.

### Comprobaciones de seguridad del archivo de credenciales

MCPRAM rechaza la lectura de `~/.sas-ram-mcp/credentials.json` o `~/.sas/credentials.json` si:

- El archivo es un enlace simbólico (`unsafe_symlink`).
- En Linux o macOS, existen permisos de grupo o de otros usuarios (`unsafe_permissions`; MCPRAM exige permisos exclusivos del propietario, como `0600` o `0400`).
- El host del endpoint en la credencial en caché no coincide con `SAS_RAM_BASE_URL` (`endpoint_mismatch`).

## Variables de entorno clave para `stdio` local

| Variable | Obligatoria | Predeterminado | Propósito |
| --- | --- | --- | --- |
| `SAS_RAM_BASE_URL` | Sí | *(ninguno)* | URL base completa de la API v1 de SAS RAM, incluido `/SASRetrievalAgentManager/api/v1` (ejemplo: `https://viya.example.com/SASRetrievalAgentManager/api/v1`) |
| `SAS_RAM_VERIFY_SSL` | No | `true` | Exige la verificación de certificados TLS. Mantenga `true` en producción; nunca deshabilite la verificación de certificados. |
| `SAS_RAM_CA_BUNDLE` | No | *(ninguno)* | Ruta a un paquete PEM de Autoridad Certificadora si su servidor SAS Viya utiliza una CA interna o corporativa |
| `SAS_CLI_PROFILE` | No | `Default` | Nombre del perfil de SAS CLI al reutilizar `~/.sas/credentials.json` |

## Paso 1 — Configurar la URL base de SAS RAM

Defina `SAS_RAM_BASE_URL` en su sesión actual de shell. Reemplace `<VIYA_URL>` por el origen de su entorno SAS Viya (ejemplo: `https://viya.example.com`):

```bash
export SAS_RAM_BASE_URL="<VIYA_URL>/SASRetrievalAgentManager/api/v1"
```

Si su servidor SAS Viya utiliza una CA corporativa que no está en el almacén de confianza del sistema, exporte también `SAS_RAM_CA_BUNDLE`:

```bash
export SAS_RAM_CA_BUNDLE="/path/to/enterprise-ca-bundle.crt"
```

**Resultado esperado**:

- Ejecutar `echo "$SAS_RAM_BASE_URL"` imprime una URL que comienza por `https://` y termina en `/SASRetrievalAgentManager/api/v1`.

**Si esto falla**:

- Confirme que no haya errores tipográficos en `/SASRetrievalAgentManager/api/v1`. La ruta distingue entre mayúsculas y minúsculas.

## Paso 2 — Autenticarse en SAS Viya

Ejecute el asistente interactivo de inicio de sesión. Utiliza descubrimiento OIDC y OAuth Authorization Code con PKCE (Proof Key for Code Exchange, `S256`) y escribe un archivo de caché exclusivo del propietario (`0600`) en `~/.sas-ram-mcp/credentials.json`:

```bash
.venv/bin/sas-ram-mcp-login --endpoint "<VIYA_URL>"
```

Si la apertura automática del navegador no está disponible (por ejemplo, en WSL o en una sesión SSH), pase `--no-browser`:

```bash
.venv/bin/sas-ram-mcp-login --endpoint "<VIYA_URL>" --no-browser
```

Siga las instrucciones en el navegador para iniciar sesión en SASLogon y completar la autorización.

**Resultado esperado**:

- `sas-ram-mcp-login` informa que las credenciales se guardaron en `~/.sas-ram-mcp/credentials.json` y termina con código `0`.

Verifique el estado de sus credenciales sin mostrar ningún token:

```bash
.venv/bin/sas-ram-mcp auth status
```

**Resultado esperado**:

- `Selected provider` muestra `mcpram_cache` (o `sas_cli` si utiliza credenciales de SAS CLI).
- `Usable credential` muestra `yes`.
- `Endpoint compatibility` muestra `compatible`.

**Si esto falla**:

- Si `sas-ram-mcp-login` falla con un error de TLS, defina `SAS_RAM_CA_BUNDLE` con el archivo PEM de su CA corporativa y vuelva a intentarlo. Nunca deshabilite la verificación TLS.
- Si `Endpoint compatibility` muestra `mismatch`, vuelva a ejecutar `sas-ram-mcp-login --endpoint "<VIYA_URL>"` usando exactamente el mismo host que en `SAS_RAM_BASE_URL`.
- Para borrar únicamente las credenciales en caché de MCPRAM en cualquier momento (sin modificar `~/.sas/credentials.json`), ejecute:

```bash
.venv/bin/sas-ram-mcp auth logout
```

## Paso 3 — Iniciar MCPRAM en modo `stdio`

Compruebe que MCPRAM inicia correctamente sobre `stdio`:

```bash
.venv/bin/sas-ram-mcp --transport stdio
```

También puede iniciarlo mediante la sintaxis de módulo Python:

```bash
.venv/bin/python -m sas_ram_mcp
```

## Paso 4 — Validar que el proceso inicia

En modo `stdio`, MCPRAM espera silenciosamente mensajes JSON-RPC en la entrada estándar. No imprime un banner ni escucha en ningún puerto de red.

**Resultado esperado**:

- El comando permanece en ejecución sin imprimir errores ni trazas de pila.
- Presione `Ctrl+C` para detener el proceso de prueba una vez que confirme que inicia sin problemas.

**Si esto falla**:

- Si termina inmediatamente con un error de configuración, compruebe que `SAS_RAM_BASE_URL` sea válida y comience con `https://`.
- Si informa que falta un módulo Python, confirme que ejecutó `.venv/bin/sas-ram-mcp` desde el entorno virtual creado en [01 — Instalación](01-installation.md).

## Paso 5 — Continuar con la configuración del cliente

Su estación de trabajo ahora cuenta con un servidor MCPRAM local verificado y credenciales en caché.

Continúe con [03 — Configuración de Google Antigravity](03-antigravity.md) (Opción A — `stdio` local) para conectar su cliente MCP y ejecutar `ram_status`.

## Cómo se ve un resultado exitoso

- `.venv/bin/sas-ram-mcp auth status` termina con código `0`, informa `Usable credential : yes` y muestra `Endpoint compatibility: compatible`.
- `~/.sas-ram-mcp/credentials.json` tiene permisos exclusivos del propietario (`-rw-------`, `0600`) y no es un enlace simbólico.
- `.venv/bin/sas-ram-mcp --transport stdio` inicia sin errores y espera un cliente MCP.

## Errores comunes

| Error | Síntoma | Solución |
| --- | --- | --- |
| **`SAS_RAM_BASE_URL` incorrecta** | Errores `404` o `Endpoint compatibility: mismatch` | Incluya la ruta exacta `/SASRetrievalAgentManager/api/v1` y use el mismo host que en `sas-ram-mcp-login`. |
| **Token vencido** | `auth status` muestra `expired` o las llamadas a herramientas devuelven errores de autenticación | Ejecute nuevamente `.venv/bin/sas-ram-mcp-login --endpoint "<VIYA_URL>"` para renovar `~/.sas-ram-mcp/credentials.json`. |
| **Problema de confianza TLS** | Error de verificación de certificado durante el inicio de sesión o las llamadas a herramientas | Mantenga `SAS_RAM_VERIFY_SSL=true` y configure `SAS_RAM_CA_BUNDLE` con el archivo PEM de su CA corporativa. |
| **Perfil incorrecto de SAS CLI** | El proveedor `sas_cli` muestra `missing` o un host incorrecto | Defina `SAS_CLI_PROFILE` con el nombre del perfil activo en `~/.sas/credentials.json`, o utilice `sas-ram-mcp-login`. |
| **Fallo de permisos o enlace simbólico en credenciales** | `auth status` informa `unsafe_permissions` o `unsafe_symlink` | Ejecute `chmod 600 ~/.sas-ram-mcp/credentials.json` (y asegúrese de que sea un archivo regular, no un enlace simbólico). |

Para más diagnósticos, consulte [07 — Solución de problemas](07-troubleshooting.md) y [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md).
