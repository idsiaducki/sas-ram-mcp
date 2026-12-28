# 06 — Configuração do Visual Studio Code

- **Language**: Português (Brasil)
- **Locale**: `pt-BR`
- **Canonical source**: No
- **Canonical file**: [`../en/06-vscode.md`](../en/06-vscode.md)
- **Translation key**: `guide-06-vscode`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-01

Este guia explica como conectar o **Visual Studio Code** a uma implantação remota do MCPRAM (`oauth-proxy`) usando MCP remoto nativo com **OAuth Client ID Metadata Documents (CIMD)**.

- **Classificação de compatibilidade**: `LIVE-VALIDATED-CONDITIONAL` (consulte [COMPATIBILITY.md](../../../COMPATIBILITY.md)).

## O que significa CIMD em termos simples

A maioria dos clientes OAuth usa um `client_id` pré-registrado ou chama um endpoint de Dynamic Client Registration (**DCR**). O MCP remoto nativo do Visual Studio Code utiliza **CIMD** (OAuth Client ID Metadata Documents):

1. O Visual Studio Code envia uma URL HTTPS como seu `client_id`.
2. O MCPRAM (por meio do FastMCP `OAuthProxy`) faz uma requisição HTTPS de saída para essa URL (`<CLIENT_METADATA_HOST>`) para obter e verificar o documento de metadados do cliente.
3. O FastMCP aplica proteções integradas contra **SSRF** (Server-Side Request Forgery) antes de buscar a URL.
4. Após a verificação, o login no SASLogon e o consentimento do FastMCP concluem normalmente.

## Pré-requisito obrigatório: saída HTTPS

Como o MCPRAM precisa buscar o documento de metadados do cliente em `<CLIENT_METADATA_HOST>`, o CIMD nativo do VS Code funciona **somente** quando o pod do servidor MCPRAM possui acesso de saída HTTPS (TCP `443`) para `<CLIENT_METADATA_HOST>`.

### O que acontece se a saída estiver bloqueada

Se um firewall ou uma `NetworkPolicy` restrita de saída no Kubernetes bloquear o tráfego HTTPS de saída do pod `sas-ram-mcp` para `<CLIENT_METADATA_HOST>`:

- A autenticação não progride depois que o VS Code inicia o login OAuth, porque o MCPRAM não consegue buscar o documento de metadados do cliente.

> **Regra de segurança**: Nunca desabilite a proteção contra SSRF do FastMCP, nunca desabilite a verificação de certificado TLS e nunca remova sua `NetworkPolicy` globalmente. Em vez disso, escolha uma das duas opções seguras abaixo:
>
> 1. **Permitir o host específico de metadados**: libere saída TCP `443` para `<CLIENT_METADATA_HOST>` na sua política de saída (por exemplo, com uma política de saída baseada em FQDN quando suportada pela CNI).
> 2. **Usar uma ponte DCR local**: conecte-se por meio do `mcp-remote@0.17.1` fixado em vez do CIMD nativo, eliminando a necessidade de busca externa de metadados pelo pod do servidor.

## Configurando o Visual Studio Code

O MCPRAM não fixa uma única versão de esquema `.vscode/mcp.json` neste repositório porque a interface e o esquema de arquivo de configuração MCP nativo do Visual Studio Code evoluem entre versões do VS Code.

Para configurar seu servidor MCPRAM remoto no Visual Studio Code:

1. Revise [docs/client-compatibility.md](../../client-compatibility.md) para consultar as notas atuais de compatibilidade do Visual Studio Code.
2. Use o fluxo nativo de configuração de servidor MCP do Visual Studio Code (Paleta de Comandos / interface de configuração MCP ou arquivo de configuração MCP suportado no workspace/usuário) para adicionar a URL Streamable HTTP remota:
   - Exemplo de endpoint de protocolo (apenas exemplo): `https://mcp.example.com/sas-ram-mcp`
   - **Não** informe `/ram-mcp` (essa é a página inicial para navegadores humanos, não o endpoint de protocolo MCP).
   - **Não** informe um token bearer estático.
3. Inicie a conexão do servidor no Visual Studio Code e conclua o login interativo no SASLogon e o consentimento no navegador.

### Alternativa: usar `mcp-remote@0.17.1` fixado

Se o seu cluster Kubernetes bloqueia saída HTTPS para `<CLIENT_METADATA_HOST>` e não pode liberá-la, configure o Visual Studio Code para iniciar um comando MCP local `stdio` apoiado no `mcp-remote@0.17.1` fixado apontando para `<MCPRAM_URL>` (exemplo: `https://mcp.example.com/sas-ram-mcp`), usando o mesmo padrão de ponte `npx -y mcp-remote@0.17.1 <MCPRAM_URL>` documentado em [03 — Configuração do Google Antigravity](03-antigravity.md).

## Validar sua conexão

Execute ambas as verificações após o sucesso da autenticação:

1. **Executar `ram_status`** (sem parâmetros):
   - **Resultado esperado**: conclui com sucesso e informa `Status: ok` e `API version: 1`.
2. **Inspecionar a lista de ferramentas**:
   - **Resultado esperado**: exatamente **`16` ferramentas padrão** ficam visíveis (`SAS_RAM_MCP_ENABLE_WRITE=false`).

## Solução de problemas

- Se a autenticação do VS Code travar ou falhar durante a descoberta OAuth, consulte [07 — Solução de problemas](07-troubleshooting.md#vs-code-cimd-nativo-nao-conclui-a-autenticacao) e [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md).
