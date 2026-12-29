# MCPRAM Installation Guides

Welcome to the step-by-step installation and implementation guides for **MCPRAM** (`sas-ram-mcp`), the Model Context Protocol (MCP) server for **SAS Retrieval Agent Manager (SAS RAM)** API `v1`.

For copy-paste one-page recipes, see [Local `stdio` Quickstart](../quickstart/01-local-stdio.md) and [Kubernetes Streamable HTTP Quickstart](../quickstart/02-kubernetes-streamable-http.md). For compatibility and deeper diagnostics, see [COMPATIBILITY.md](../../COMPATIBILITY.md) and [TROUBLESHOOTING.md](../../TROUBLESHOOTING.md).

## Languages

| Language | Status | Entry Point |
| --- | --- | --- |
| **English** | Available (Canonical source) | [English Installation & Implementation Guide](en/README.md) |
| **Português (Brasil)** | Available | [Guia de Instalação e Implementação (pt-BR)](pt-BR/README.md) |
| **Español** | Available | [Guía de Instalación e Implementación (es)](es/README.md) |

## Canonical Source and Translation Policy

**Canonical technical source**: English (`docs/guides/en/`).

English is authoritative for all technical changes. Portuguese (Brazil) and Spanish guides are synchronized copies maintained for accessibility and usability. If a translated document and the canonical English guide conflict, the English guide controls until translations are corrected.

All translations must follow these rules:

- Fenced technical code blocks remain byte-for-byte identical to the canonical English source.
- Environment variable names are never translated (for example, `SAS_RAM_BASE_URL`, `SAS_RAM_MCP_ENABLE_WRITE`).
- JSON and YAML keys are never translated.
- Risk-class names are never translated (`READ_ONLY`, `EXECUTION`, `WRITE`, `DESTRUCTIVE`).
- Capability and MCP tool names are never translated (for example, `ram_status`, `ram_list_agents`).
- Every translated guide must keep the same heading hierarchy, warning placement, and validation checkpoints as the canonical English version.

## Terminology Glossary

Translators must preserve established technical identifiers while using consistent localized narrative terms:

| Canonical technical term | `pt-BR` narrative | `es` narrative | Never translate identifier? |
| --- | --- | --- | --- |
| Deployment | implantação | despliegue | Kubernetes `Deployment` remains unchanged |
| Troubleshooting | solução de problemas | solución de problemas | N/A |
| Expected result | resultado esperado | resultado esperado | N/A |
| Virtual environment | ambiente virtual | entorno virtual | N/A |
| `WRITE` | `WRITE` | `WRITE` | Yes |
| `READ_ONLY` | `READ_ONLY` | `READ_ONLY` | Yes |
| `OAuthProxy` | `OAuthProxy` | `OAuthProxy` | Yes |
| `NetworkPolicy` | `NetworkPolicy` | `NetworkPolicy` | Yes |
| `stdio` | `stdio` | `stdio` | Yes |
| `Streamable HTTP` | `Streamable HTTP` | `Streamable HTTP` | Yes |

## Translation Metadata Convention

Every guide starts with a metadata block using a stable `Translation key`:

| Field | Purpose |
| --- | --- |
| `Language` | Human-readable language name (`English`, `Português (Brasil)`, `Español`) |
| `Locale` | Locale code on translations (`pt-BR`, `es`) |
| `Canonical source` | `Yes` for English; `No` for translations |
| `Canonical file` | Relative link back to `../en/<filename>` on translations |
| `Translation key` | Stable cross-language document identifier (for example, `guide-01-installation`) |
| `Applies to` | Target MCPRAM release scope (`MCPRAM v1.0`) |
| `SAS RAM API` | Target SAS Retrieval Agent Manager API version (`v1`) |
| `Validated SAS Viya baseline` | Validated SAS Viya contract baseline (`2026.11`) |
| `Last reviewed` / `Translation synchronized` | ISO-8601 date of the latest review or synchronization |

Automated tests in `tests/unit/test_installation_guides.py` verify file parity, translation keys, heading hierarchy, byte-for-byte code-block parity, technical tokens, security warnings, and relative links across all three locales.
