# 03 — Configuração do Google Antigravity

- **Language**: Português (Brasil)
- **Locale**: `pt-BR`
- **Canonical source**: No
- **Canonical file**: [`../en/03-antigravity.md`](../en/03-antigravity.md)
- **Translation key**: `guide-03-antigravity`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-01

Este guia mostra como conectar o **Google Antigravity** ao MCPRAM usando um servidor `stdio` local (Jornada A) ou um servidor Streamable HTTP remoto compartilhado (Jornada B).

Ambas as opções abaixo são `LIVE-VALIDATED` no MCPRAM v1.0.

## Opção A — `stdio` local (Usuário de estação de trabalho)

Use esta opção se você concluiu [01 — Instalação](01-installation.md) e [02 — Configuração local `stdio`](02-local-stdio.md) na sua estação de trabalho.

### Passo 1 — Confirmar que suas credenciais locais estão ativas

Antes de abrir o Google Antigravity, verifique se o cache local de credenciais está válido:

```bash
.venv/bin/sas-ram-mcp auth status
```

**Resultado esperado**:

- `Usable credential : yes`
- `Endpoint compatibility: compatible`

**Se isso falhar**:

- Execute `.venv/bin/sas-ram-mcp-login --endpoint "<VIYA_URL>"` (consulte [02 — Configuração local `stdio`](02-local-stdio.md)).

### Passo 2 — Adicionar o servidor `stdio` local na configuração MCP do Antigravity

Abra o arquivo de configuração MCP do Google Antigravity e adicione a entrada de servidor abaixo. Substitua `/absolute/path/to/MCPRAM` pelo caminho completo do diretório `MCPRAM` clonado e substitua `https://viya.example.com` (URL de exemplo) pelo seu `<VIYA_URL>`:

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

> **Nota**: **Não** adicione `SAS_RAM_ACCESS_TOKEN` a este arquivo JSON. Com `sas-ram-mcp-login`, o MCPRAM lê automaticamente o cache exclusivo do proprietário `~/.sas-ram-mcp/credentials.json` no momento da requisição. Se o seu ambiente SAS Viya usar uma CA corporativa, adicione `"SAS_RAM_CA_BUNDLE": "/path/to/ca-bundle.crt"` dentro de `"env"`.

### Passo 3 — Recarregar os servidores MCP no Google Antigravity

Salve o arquivo de configuração e recarregue ou atualize os servidores MCP no Google Antigravity.

**Resultado esperado**:

- O servidor MCP `sas-ram` aparece conectado sem erros de inicialização.

**Se isso falhar**:

- Verifique se `"command"` aponta para o caminho absoluto exato de `.venv/bin/sas-ram-mcp`.
- Confirme que não há vírgula sobrando no objeto JSON.

---

## Opção B — MCPRAM remoto (Streamable HTTP compartilhado)

Use esta opção se sua equipe de plataforma implantou o MCPRAM remotamente via HTTPS (consulte [04 — Arquitetura Streamable HTTP remota](04-remote-http.md) e [05 — Implantação em Kubernetes](05-kubernetes.md)).

### Limite de compatibilidade observado para `serverUrl` nativo

O transporte OAuth nativo `serverUrl` do Antigravity **não é suportado** com a arquitetura SASLogon e RFC 7591 Dynamic Client Registration (DCR) atualmente validada. Na validação atual, o `serverUrl` nativo obtém os metadados, mas não executa DCR, resultando em `Unauthorized` durante `initialize`.

Para conectar o Google Antigravity ao MCPRAM remoto, utilize a ponte validada e fixada **`mcp-remote@0.17.1`**.

### Passo 1 — Verificar se Node.js / `npx` está instalado

O `mcp-remote@0.17.1` é executado via `npx` (incluído com o Node.js):

```bash
npx --version
```

**Resultado esperado**:

- Imprime um número de versão (por exemplo, `10.9.0`).

**Se isso falhar**:

- Instale uma versão LTS suportada do Node.js para que o `npx` fique disponível no `PATH`.

### Passo 2 — Adicionar a entrada do servidor remoto usando `mcp-remote@0.17.1`

Abra o arquivo de configuração MCP do Google Antigravity e adicione a entrada abaixo. Substitua a URL de exemplo `https://mcp.example.com/sas-ram-mcp` pelo seu `<MCPRAM_URL>`:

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

> **Aviso**: Sempre fixe a versão exata `mcp-remote@0.17.1`. Não use tags não fixadas como `mcp-remote@latest`.

> **Nota**: Se você configurou anteriormente um servidor `stdio` local (`sas-ram`), desative-o durante a validação do modo remoto para ter certeza de que as chamadas de ferramentas vão para `sas-ram-remote`.

### Passo 3 — Concluir o login OAuth interativo

Salve o arquivo de configuração e atualize os servidores MCP no Google Antigravity:

1. O `mcp-remote@0.17.1` registra um callback local efêmero no `OAuthProxy` do MCPRAM via DCR.
2. Seu navegador abre no SASLogon para login e exibe a tela de consentimento do FastMCP.
3. Aprove o acesso e retorne ao Google Antigravity.

**Resultado esperado**:

- O navegador informa que a autorização foi concluída e `sas-ram-remote` conecta normalmente.

**Se isso falhar**:

- Se aparecer `"Client Not Registered"` após uma migração do servidor ou rotação da chave de assinatura, limpe o cache local do `mcp-remote` (`rm -rf ~/.mcp-auth`) e reconecte.
- Consulte [07 — Solução de problemas](07-troubleshooting.md) para outros erros de OAuth.

---

## Validar sua conexão

Execute estas duas verificações no Google Antigravity após concluir a Opção A ou a Opção B.

### Verificação 1 — Executar `ram_status`

Peça ao Google Antigravity para executar a ferramenta `ram_status` (ela não requer parâmetros).

**Resultado esperado**:

- A ferramenta conclui com sucesso e retorna metadados de saúde do SAS RAM, incluindo:
  - Status: `ok`
  - API version: `1`

**Se isso falhar**:

- Na Opção A, execute `.venv/bin/sas-ram-mcp auth status` para verificar se o token local não expirou.
- Na Opção B, confirme se o login no navegador foi concluído e consulte [07 — Solução de problemas](07-troubleshooting.md).

### Verificação 2 — Verificar a contagem padrão de ferramentas

Inspecione a lista de ferramentas visíveis (`tools/list`) para o servidor MCPRAM no Google Antigravity.

**Resultado esperado**:

- Exatamente **`16` ferramentas** ficam visíveis por padrão (`SAS_RAM_MCP_ENABLE_WRITE=false`).
- Você **não** precisa habilitar ferramentas `WRITE` para validar o MCPRAM.

> **Nota de segurança**: O Antigravity permite ativar ou desativar ferramentas individuais na interface. Trate os seletores do lado do cliente apenas como conveniência local — o limite de segurança autoritativo é sempre a configuração `SAS_RAM_MCP_ENABLE_WRITE` no servidor.

## Solução de problemas

- Guia de sintomas para iniciantes: [07 — Solução de problemas](07-troubleshooting.md)
- Solução de problemas técnica detalhada: [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md)
- Notas completas de compatibilidade de clientes: [docs/client-compatibility.md](../../client-compatibility.md)
