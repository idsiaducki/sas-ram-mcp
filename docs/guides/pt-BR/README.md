# Guia de Instalação e Implementação do MCPRAM

- **Language**: Português (Brasil)
- **Locale**: `pt-BR`
- **Canonical source**: No
- **Canonical file**: [`../en/README.md`](../en/README.md)
- **Translation key**: `guide-en-home`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-29

Este guia conduz você do zero, sem conhecimento prévio de MCPRAM, até uma conexão funcional e validada entre um cliente MCP (Model Context Protocol) e o **SAS Retrieval Agent Manager (SAS RAM)** API `v1`.

## Escolha sua jornada

O MCPRAM oferece suporte a duas jornadas operacionais distintas. Escolha a que corresponde ao seu perfil.

### Jornada A — Usuário de estação de trabalho (`stdio` local)

Escolha este caminho se você deseja executar o MCPRAM em seu próprio notebook ou estação de trabalho para a sua conta SAS Viya:

1. [01 — Instalação](01-installation.md): instale o Python, clone o repositório, crie um ambiente virtual e verifique o `sas-ram-mcp`.
2. [02 — Configuração local `stdio`](02-local-stdio.md): configure `SAS_RAM_BASE_URL`, faça login no SAS Viya e inicie o MCPRAM localmente.
3. [03 — Configuração do Google Antigravity](03-antigravity.md): conecte o Google Antigravity ao seu servidor MCPRAM local e valide `ram_status` e as `16` ferramentas padrão.

### Jornada B — Administrador de plataforma (Streamable HTTP remoto compartilhado)

Escolha este caminho se você implanta o MCPRAM como um serviço HTTPS compartilhado em Kubernetes para múltiplos usuários:

1. [01 — Instalação](01-installation.md): revise os pré-requisitos e obtenha o repositório.
2. [04 — Arquitetura Streamable HTTP remota](04-remote-http.md): entenda `oauth-proxy` vs `resource-server`, registro no SASLogon, PKCE, DCR, CIMD, estado OAuth persistente e a página inicial de navegador.
3. [05 — Implantação em Kubernetes](05-kubernetes.md): construa ou selecione uma imagem de contêiner imutável, configure `ConfigMap`, `Secret`, `PVC`, `Deployment`, `Service`, Ingress/`HTTPProxy` e `NetworkPolicy`, e depois valide e planeje o rollback.
4. [03 — Configuração do Google Antigravity](03-antigravity.md) (Opção B) e [06 — Configuração do Visual Studio Code](06-vscode.md): conecte clientes MCP remotos e valide `ram_status`.

### Árvore de decisão rápida

- **Quero o MCPRAM na minha estação de trabalho** -> [01-installation.md](01-installation.md) -> [02-local-stdio.md](02-local-stdio.md) -> [03-antigravity.md](03-antigravity.md)
- **Opero o MCPRAM compartilhado remotamente** -> [01-installation.md](01-installation.md) (pré-requisitos) -> [04-remote-http.md](04-remote-http.md) -> [05-kubernetes.md](05-kubernetes.md) -> [03-antigravity.md](03-antigravity.md) / [06-vscode.md](06-vscode.md)
- **Algo falhou ou parece incorreto** -> [07-troubleshooting.md](07-troubleshooting.md)

## Convenção de placeholders

Ao longo destes guias, marcadores entre sinais de menor e maior representam valores que você deve substituir pelos valores do seu ambiente. Comandos literais e chaves de configuração aparecem entre crases ou em blocos de código sem sinais de menor e maior.

| Placeholder | Significado | Valor de exemplo (apenas exemplo) |
| --- | --- | --- |
| `<MCPRAM_REPOSITORY_URL>` | URL de clone Git fornecida pela sua equipe ou canal de distribuição | `https://git.example.com/org/mcpram.git` |
| `<VIYA_URL>` | Origem HTTPS base do seu ambiente SAS Viya | `https://viya.example.com` |
| `<SAS_RAM_BASE_URL>` | URL base completa da API v1 do SAS RAM | `https://viya.example.com/SASRetrievalAgentManager/api/v1` |
| `<MCPRAM_HOST>` | Nome de host HTTPS público que serve o MCPRAM remoto | `mcp.example.com` |
| `<MCPRAM_URL>` | URL HTTPS pública completa do endpoint de protocolo MCP | `https://mcp.example.com/sas-ram-mcp` |
| `<NAMESPACE>` | Namespace Kubernetes de destino aprovado pelo administrador do cluster | `sas-ram-mcp` |
| `<STORAGE_CLASS>` | StorageClass de sistema de arquivos RWO aprovado pelo administrador | `standard-rwo` |
| `<IMAGE_DIGEST>` | Referência imutável de imagem de contêiner fixada por digest SHA-256 | `registry.example.com/mcpram/sas-ram-mcp@sha256:0000...` |
| `<CLIENT_METADATA_HOST>` | Host HTTPS externo que serve um documento OAuth CIMD (por exemplo, VS Code) | `vscode.example.com` |

> **Nota**: `https://viya.example.com` e `https://mcp.example.com` são apenas exemplos públicos de documentação. Sempre substitua pelas suas URLs HTTPS reais e verificadas ao executar comandos.

## Entendendo `/ram-mcp` vs o endpoint de protocolo MCP

Implantações HTTP remotas possuem duas URLs separadas com finalidades diferentes:

- **Endpoint de protocolo MCP** (configurável via `SAS_RAM_MCP_HTTP_PATH`, padrão `/mcp`; exemplo validado em host compartilhado: `https://mcp.example.com/sas-ram-mcp`): esta é a URL que você informa na configuração do seu cliente MCP. O caminho `/sas-ram-mcp` é uma convenção validada para hosts compartilhados, não obrigatória em toda implantação — você pode configurar outro caminho se o desenho do seu ingress exigir.
- **Página inicial de navegador** (fixa em `/ram-mcp`, exemplo: `https://mcp.example.com/ram-mcp`): uma página HTML estática sem JavaScript destinada a usuários humanos. Ela vem habilitada por padrão (`SAS_RAM_MCP_LANDING_PAGE_ENABLED=true`; defina `false` para desabilitar) e **nunca** é um endpoint de protocolo MCP.

## Superfície atual do produto v1.0

- **Ferramentas padrão**: `16` ferramentas somente leitura e de consulta (`SAS_RAM_MCP_ENABLE_WRITE=false`).
- **Ferramentas `WRITE` opt-in**: `5` ferramentas adicionais (`21` no total quando `SAS_RAM_MCP_ENABLE_WRITE=true`).
- **Ferramentas `DESTRUCTIVE`**: `0` distribuídas na v1.0.
- **Auxiliar excluído**: `ram_get_query_result` está excluído da v1.0 (`BLOCKED_PENDING_LIVE_VALIDATION`).

## Documentação de referência relacionada

- [Quickstart `stdio` local](../../quickstart/01-local-stdio.md) e [Quickstart Kubernetes Streamable HTTP](../../quickstart/02-kubernetes-streamable-http.md) — receitas rápidas de uma página prontas para copiar
- [COMPATIBILITY.md](../../../COMPATIBILITY.md) — matriz de compatibilidade baseada em evidências para clientes, transportes e plataformas Kubernetes
- [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md) — referência técnica detalhada de solução de problemas
- [SECURITY.md](../../../SECURITY.md) — política de relato de vulnerabilidades
- [docs/threat-model.md](../../threat-model.md) — modelo de ameaças, controles de segurança e riscos residuais
- [spec/README.md](../../../spec/README.md) — fonte oficial OpenAPI da API v1 do SAS RAM, baseline de contrato SAS Viya `2026.11` e verificação SHA-256
