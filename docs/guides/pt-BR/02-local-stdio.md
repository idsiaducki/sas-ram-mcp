# 02 — Configuração local `stdio`

- **Language**: Português (Brasil)
- **Locale**: `pt-BR`
- **Canonical source**: No
- **Canonical file**: [`../en/02-local-stdio.md`](../en/02-local-stdio.md)
- **Translation key**: `guide-02-local-stdio`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-01

Este guia mostra como autenticar-se no SAS Viya, verificar suas credenciais locais e executar o MCPRAM com segurança sobre o transporte `stdio` local em sua estação de trabalho.

## O que significa `stdio`

`stdio` (entrada e saída padrão) significa que o seu cliente MCP inicia o MCPRAM como um processo local em segundo plano no seu computador e se comunica com ele por meio de pipes de entrada/saída padrão — nenhuma porta HTTP local é aberta e nenhuma outra máquina consegue se conectar a ele.

## Como o MCPRAM resolve credenciais locais

No modo `stdio`, o MCPRAM verifica três fontes locais de credenciais nesta ordem exata a cada requisição:

1. **Variável de ambiente `SAS_RAM_ACCESS_TOKEN`** (maior precedência, apenas para uso temporário em tempo de execução).
2. **Cache de credenciais do MCPRAM**: `~/.sas-ram-mcp/credentials.json` (criado por `sas-ram-mcp-login`, recomendado).
3. **Cache de credenciais da SAS CLI**: `~/.sas/credentials.json` (criado por `sas-viya auth loginCode`, usando `SAS_CLI_PROFILE`, padrão `Default`).

> **Aviso**: **Não** coloque `SAS_RAM_ACCESS_TOKEN` em `~/.bashrc`, `~/.zshrc` ou arquivos de configuração versionados, e não cole tokens bearer em comandos que permaneçam no histórico do shell. Use `sas-ram-mcp-login` para manter tokens em um arquivo exclusivo do proprietário (`0600`) fora do Git.

### Verificações de segurança do arquivo de credenciais

O MCPRAM recusa a leitura de `~/.sas-ram-mcp/credentials.json` ou `~/.sas/credentials.json` se:

- O arquivo for um link simbólico (`unsafe_symlink`).
- Em Linux ou macOS, permissões de grupo ou de outros usuários estiverem definidas (`unsafe_permissions`; o MCPRAM exige permissões exclusivas do proprietário, como `0600` ou `0400`).
- O host do endpoint na credencial em cache não corresponder a `SAS_RAM_BASE_URL` (`endpoint_mismatch`).

## Principais variáveis de ambiente para `stdio` local

| Variável | Obrigatória | Padrão | Finalidade |
| --- | --- | --- | --- |
| `SAS_RAM_BASE_URL` | Sim | *(nenhum)* | URL base completa da API v1 do SAS RAM, incluindo `/SASRetrievalAgentManager/api/v1` (exemplo: `https://viya.example.com/SASRetrievalAgentManager/api/v1`) |
| `SAS_RAM_VERIFY_SSL` | Não | `true` | Exige verificação de certificado TLS. Mantenha `true` em produção; nunca desabilite a verificação de certificado. |
| `SAS_RAM_CA_BUNDLE` | Não | *(nenhum)* | Caminho para um pacote PEM de Autoridade Certificadora caso o servidor SAS Viya use uma CA interna ou corporativa |
| `SAS_CLI_PROFILE` | Não | `Default` | Nome do perfil da SAS CLI ao reutilizar `~/.sas/credentials.json` |

## Passo 1 — Configurar a URL base do SAS RAM

Defina `SAS_RAM_BASE_URL` na sua sessão atual do shell. Substitua `<VIYA_URL>` pela origem do seu SAS Viya (exemplo: `https://viya.example.com`):

```bash
export SAS_RAM_BASE_URL="<VIYA_URL>/SASRetrievalAgentManager/api/v1"
```

Se o seu servidor SAS Viya usar uma CA corporativa que não está no repositório de confiança do sistema, exporte também `SAS_RAM_CA_BUNDLE`:

```bash
export SAS_RAM_CA_BUNDLE="/path/to/enterprise-ca-bundle.crt"
```

**Resultado esperado**:

- Executar `echo "$SAS_RAM_BASE_URL"` imprime uma URL iniciada por `https://` e terminada em `/SASRetrievalAgentManager/api/v1`.

**Se isso falhar**:

- Confirme que não há erro de digitação em `/SASRetrievalAgentManager/api/v1`. O caminho diferencia maiúsculas de minúsculas.

## Passo 2 — Autenticar no SAS Viya

Execute o utilitário de login interativo. Ele usa descoberta OIDC e OAuth Authorization Code com PKCE (Proof Key for Code Exchange, `S256`) e grava um arquivo de cache exclusivo do proprietário (`0600`) em `~/.sas-ram-mcp/credentials.json`:

```bash
.venv/bin/sas-ram-mcp-login --endpoint "<VIYA_URL>"
```

Se a abertura automática do navegador não estiver disponível (por exemplo, no WSL ou em uma sessão SSH), informe `--no-browser`:

```bash
.venv/bin/sas-ram-mcp-login --endpoint "<VIYA_URL>" --no-browser
```

Siga a instrução no navegador para fazer login no SASLogon e concluir a autorização.

**Resultado esperado**:

- `sas-ram-mcp-login` informa que as credenciais foram salvas em `~/.sas-ram-mcp/credentials.json` e encerra com código `0`.

Verifique o status das suas credenciais sem exibir nenhum token:

```bash
.venv/bin/sas-ram-mcp auth status
```

**Resultado esperado**:

- `Selected provider` exibe `mcpram_cache` (ou `sas_cli` se estiver usando credenciais da SAS CLI).
- `Usable credential` exibe `yes`.
- `Endpoint compatibility` exibe `compatible`.

**Se isso falhar**:

- Se `sas-ram-mcp-login` falhar com erro de TLS, defina `SAS_RAM_CA_BUNDLE` com o caminho do arquivo PEM da sua CA corporativa e tente novamente. Nunca desabilite a verificação TLS.
- Se `Endpoint compatibility` exibir `mismatch`, execute novamente `sas-ram-mcp-login --endpoint "<VIYA_URL>"` usando exatamente o mesmo host de `SAS_RAM_BASE_URL`.
- Para limpar apenas as credenciais em cache do MCPRAM a qualquer momento (sem tocar em `~/.sas/credentials.json`), execute:

```bash
.venv/bin/sas-ram-mcp auth logout
```

## Passo 3 — Iniciar o MCPRAM no modo `stdio`

Teste se o MCPRAM inicia corretamente em `stdio`:

```bash
.venv/bin/sas-ram-mcp --transport stdio
```

Você também pode iniciá-lo pela sintaxe de módulo Python:

```bash
.venv/bin/python -m sas_ram_mcp
```

## Passo 4 — Validar que o processo inicia

No modo `stdio`, o MCPRAM aguarda silenciosamente por mensagens JSON-RPC na entrada padrão. Ele não imprime banner nem escuta em porta de rede.

**Resultado esperado**:

- O comando permanece em execução sem imprimir erro ou stack trace.
- Pressione `Ctrl+C` para encerrar o processo de teste após confirmar que ele inicia corretamente.

**Se isso falhar**:

- Se o processo encerrar imediatamente com erro de configuração, verifique se `SAS_RAM_BASE_URL` é válida e começa com `https://`.
- Se relatar módulo Python ausente, confirme que você executou `.venv/bin/sas-ram-mcp` a partir do ambiente virtual criado em [01 — Instalação](01-installation.md).

## Passo 5 — Prosseguir para a configuração do cliente

Sua estação de trabalho agora possui um servidor MCPRAM local verificado e credenciais em cache.

Continue em [03 — Configuração do Google Antigravity](03-antigravity.md) (Opção A — `stdio` local) para conectar seu cliente MCP e executar `ram_status`.

## Como saber que deu certo

- `.venv/bin/sas-ram-mcp auth status` encerra com código `0`, informa `Usable credential : yes` e exibe `Endpoint compatibility: compatible`.
- `~/.sas-ram-mcp/credentials.json` possui permissões exclusivas do proprietário (`-rw-------`, `0600`) e não é um link simbólico.
- `.venv/bin/sas-ram-mcp --transport stdio` inicia sem erros e aguarda um cliente MCP.

## Erros comuns

| Erro | Sintoma | Correção |
| --- | --- | --- |
| **`SAS_RAM_BASE_URL` incorreta** | Erros `404` ou `Endpoint compatibility: mismatch` | Inclua o caminho exato `/SASRetrievalAgentManager/api/v1` e use o mesmo host informado em `sas-ram-mcp-login`. |
| **Token expirado** | `auth status` exibe `expired` ou chamadas de ferramentas retornam erro de autenticação | Execute `.venv/bin/sas-ram-mcp-login --endpoint "<VIYA_URL>"` novamente para renovar `~/.sas-ram-mcp/credentials.json`. |
| **Problema de confiança TLS** | Erro de verificação de certificado durante o login ou nas chamadas de ferramentas | Mantenha `SAS_RAM_VERIFY_SSL=true` e configure `SAS_RAM_CA_BUNDLE` com o arquivo PEM da sua CA corporativa. |
| **Perfil incorreto da SAS CLI** | Provedor `sas_cli` exibe `missing` ou host incorreto | Defina `SAS_CLI_PROFILE` com o nome do perfil ativo em `~/.sas/credentials.json`, ou passe a usar `sas-ram-mcp-login`. |
| **Falha de permissão ou link simbólico nas credenciais** | `auth status` informa `unsafe_permissions` ou `unsafe_symlink` | Execute `chmod 600 ~/.sas-ram-mcp/credentials.json` (e garanta que o arquivo seja um arquivo regular, não um link simbólico). |

Para mais diagnósticos, consulte [07 — Solução de problemas](07-troubleshooting.md) e [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md).
