# Guía de Instalación e Implementación de MCPRAM

- **Language**: Español
- **Locale**: `es`
- **Canonical source**: No
- **Canonical file**: [`../en/README.md`](../en/README.md)
- **Translation key**: `guide-en-home`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-29

Esta guía lo lleva desde cero, sin conocimiento previo de MCPRAM, hasta una conexión funcional y validada entre un cliente MCP (Model Context Protocol) y **SAS Retrieval Agent Manager (SAS RAM)** API `v1`.

## Elija su recorrido

MCPRAM admite dos recorridos operativos distintos. Elija el que corresponda a su rol.

### Recorrido A — Usuario de estación de trabajo (`stdio` local)

Elija esta ruta si desea ejecutar MCPRAM en su propia computadora o estación de trabajo para su propia cuenta de SAS Viya:

1. [01 — Instalación](01-installation.md): instale Python, clone el repositorio, cree un entorno virtual y verifique `sas-ram-mcp`.
2. [02 — Configuración local `stdio`](02-local-stdio.md): configure `SAS_RAM_BASE_URL`, inicie sesión en SAS Viya y ejecute MCPRAM localmente.
3. [03 — Configuración de Google Antigravity](03-antigravity.md): conecte Google Antigravity a su servidor MCPRAM local y valide `ram_status` y las `16` herramientas predeterminadas.

### Recorrido B — Administrador de plataforma (Streamable HTTP remoto compartido)

Elija esta ruta si realiza el despliegue de MCPRAM como un servicio HTTPS compartido en Kubernetes para múltiples usuarios:

1. [01 — Instalación](01-installation.md): revise los requisitos previos y obtenga el repositorio.
2. [04 — Arquitectura Streamable HTTP remota](04-remote-http.md): comprenda `oauth-proxy` vs `resource-server`, el registro en SASLogon, PKCE, DCR, CIMD, el estado OAuth persistente y la página inicial de navegador.
3. [05 — Despliegue en Kubernetes](05-kubernetes.md): construya o seleccione una imagen de contenedor inmutable, configure `ConfigMap`, `Secret`, `PVC`, `Deployment`, `Service`, Ingress/`HTTPProxy` y `NetworkPolicy`, y luego valide y planifique el rollback.
4. [03 — Configuración de Google Antigravity](03-antigravity.md) (Opción B) y [06 — Configuración de Visual Studio Code](06-vscode.md): conecte clientes MCP remotos y valide `ram_status`.

### Árbol de decisión rápido

- **Quiero MCPRAM en mi estación de trabajo** -> [01-installation.md](01-installation.md) -> [02-local-stdio.md](02-local-stdio.md) -> [03-antigravity.md](03-antigravity.md)
- **Opero MCPRAM compartido de forma remota** -> [01-installation.md](01-installation.md) (requisitos previos) -> [04-remote-http.md](04-remote-http.md) -> [05-kubernetes.md](05-kubernetes.md) -> [03-antigravity.md](03-antigravity.md) / [06-vscode.md](06-vscode.md)
- **Algo falló o parece incorrecto** -> [07-troubleshooting.md](07-troubleshooting.md)

## Convención de marcadores de posición

A lo largo de estas guías, los marcadores entre corchetes angulares representan valores que debe reemplazar con los valores de su propio entorno. Los comandos literales y las claves de configuración se muestran entre comillas invertidas o en bloques de código sin corchetes angulares.

| Marcador de posición | Significado | Valor de ejemplo (solo ejemplo) |
| --- | --- | --- |
| `<MCPRAM_REPOSITORY_URL>` | URL de clonación Git proporcionada por su equipo o canal de distribución | `https://git.example.com/org/mcpram.git` |
| `<VIYA_URL>` | Origen HTTPS base de su entorno SAS Viya | `https://viya.example.com` |
| `<SAS_RAM_BASE_URL>` | URL base completa de la API v1 de SAS RAM | `https://viya.example.com/SASRetrievalAgentManager/api/v1` |
| `<MCPRAM_HOST>` | Nombre de host HTTPS público que sirve MCPRAM remoto | `mcp.example.com` |
| `<MCPRAM_URL>` | URL HTTPS pública completa del endpoint de protocolo MCP | `https://mcp.example.com/sas-ram-mcp` |
| `<NAMESPACE>` | Namespace de Kubernetes de destino aprobado por el administrador del clúster | `sas-ram-mcp` |
| `<STORAGE_CLASS>` | StorageClass de sistema de archivos RWO aprobado por el administrador | `standard-rwo` |
| `<IMAGE_DIGEST>` | Referencia inmutable de imagen de contenedor fijada por digest SHA-256 | `registry.example.com/mcpram/sas-ram-mcp@sha256:0000...` |
| `<CLIENT_METADATA_HOST>` | Host HTTPS externo que sirve un documento OAuth CIMD (por ejemplo, VS Code) | `vscode.example.com` |

> **Nota**: `https://viya.example.com` y `https://mcp.example.com` son solo ejemplos públicos de documentación. Reemplácelos siempre por sus URLs HTTPS reales y verificadas al ejecutar comandos.

## Entender `/ram-mcp` frente al endpoint de protocolo MCP

Los despliegues HTTP remotos tienen dos URLs separadas con propósitos diferentes:

- **Endpoint de protocolo MCP** (configurable mediante `SAS_RAM_MCP_HTTP_PATH`, predeterminado `/mcp`; ejemplo validado en host compartido: `https://mcp.example.com/sas-ram-mcp`): esta es la URL que ingresa en la configuración de su cliente MCP. La ruta `/sas-ram-mcp` es una convención validada para hosts compartidos, no obligatoria en todo despliegue; puede configurar otra ruta si el diseño de su ingress lo requiere.
- **Página inicial de navegador** (fija en `/ram-mcp`, ejemplo: `https://mcp.example.com/ram-mcp`): una página HTML estática sin JavaScript para usuarios humanos. Está habilitada de forma predeterminada (`SAS_RAM_MCP_LANDING_PAGE_ENABLED=true`; establezca `false` para deshabilitarla) y **nunca** es un endpoint de protocolo MCP.

## Superficie actual del producto v1.0

- **Herramientas predeterminadas**: `16` herramientas de solo lectura y consulta (`SAS_RAM_MCP_ENABLE_WRITE=false`).
- **Herramientas `WRITE` opcionales**: `5` herramientas adicionales (`21` en total cuando `SAS_RAM_MCP_ENABLE_WRITE=true`).
- **Herramientas `DESTRUCTIVE`**: `0` incluidas en la v1.0.
- **Auxiliar excluido**: `ram_get_query_result` está excluido de la v1.0 (`BLOCKED_PENDING_LIVE_VALIDATION`).

## Documentación de referencia relacionada

- [Inicio rápido `stdio` local](../../quickstart/01-local-stdio.md) e [Inicio rápido Kubernetes Streamable HTTP](../../quickstart/02-kubernetes-streamable-http.md) — guías rápidas de una página listas para copiar
- [COMPATIBILITY.md](../../../COMPATIBILITY.md) — matriz de compatibilidad basada en evidencias para clientes, transportes y plataformas Kubernetes
- [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md) — referencia técnica detallada de solución de problemas
- [SECURITY.md](../../../SECURITY.md) — política de reporte de vulnerabilidades
- [docs/threat-model.md](../../threat-model.md) — modelo de amenazas, controles de seguridad y riesgos residuales
- [spec/README.md](../../../spec/README.md) — fuente oficial OpenAPI de la API v1 de SAS RAM, línea base de contrato SAS Viya `2026.11` y verificación SHA-256
