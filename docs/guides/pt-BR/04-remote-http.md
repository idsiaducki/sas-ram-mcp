# 04 — Arquitetura Streamable HTTP remota

- **Language**: Português (Brasil)
- **Locale**: `pt-BR`
- **Canonical source**: No
- **Canonical file**: [`../en/04-remote-http.md`](../en/04-remote-http.md)
- **Translation key**: `guide-04-remote-http`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-29

Este guia explica como o MCPRAM funciona como um serviço HTTPS remoto compartilhado para que o administrador de plataforma compreenda cada componente antes da implantação em Kubernetes em [05 — Implantação em Kubernetes](05-kubernetes.md).

## 1. Visão geral da arquitetura

O MCPRAM suporta dois transportes:

- **`stdio` local**: executa na estação de trabalho de um único usuário como subprocesso e lê credenciais locais em cache (`~/.sas-ram-mcp/credentials.json` ou `~/.sas/credentials.json`).
- **Streamable HTTP remoto** (`--transport streamable-http`): executa como um serviço de rede compartilhado (normalmente em Kubernetes) atrás de um ingress ou gateway com terminação TLS.

No modo Streamable HTTP remoto:

- Cada chamador autentica-se individualmente via OAuth 2.1 sobre HTTPS verificado.
- O MCPRAM cria um cliente SAS RAM por requisição contendo apenas o token bearer upstream verificado daquele chamador em um pool HTTP sem cookies.
- O modo remoto **nunca** recorre a `SAS_RAM_ACCESS_TOKEN` nem a arquivos locais de cache de credenciais.

## 2. URL pública do MCPRAM

`SAS_RAM_MCP_BASE_URL` é a URL HTTPS pública que os clientes MCP acessam por meio do seu ingress ou proxy reverso.

- Exemplo (apenas exemplo de documentação): `https://mcp.example.com/sas-ram-mcp`
- Placeholder: `<MCPRAM_URL>`

O MCPRAM usa `SAS_RAM_MCP_BASE_URL` para montar metadados OAuth, URLs de callback e (se habilitada) URLs da página inicial. Ele ignora cabeçalhos `Host` e `X-Forwarded-*` não confiáveis.

## 3. Caminho MCP

`SAS_RAM_MCP_HTTP_PATH` controla o caminho HTTP no qual o MCPRAM expõe o protocolo Streamable HTTP MCP:

- Padrão do produto: `/mcp`
- Exemplo validado em host compartilhado: `/sas-ram-mcp` (por exemplo, `https://mcp.example.com/sas-ram-mcp`)

Em hosts SAS Viya compartilhados, `/mcp` frequentemente já é usado por outro serviço MCP. Definir `SAS_RAM_MCP_HTTP_PATH=/sas-ram-mcp` evita colisões. O caminho é configurável; `/sas-ram-mcp` é uma convenção validada, não obrigatória em toda implantação.

## 4. Modos de autenticação

O modo Streamable HTTP remoto suporta dois modos de autenticação configurados por `SAS_RAM_MCP_AUTH_MODE`:

| Modo | Recomendado para | Como funciona |
| --- | --- | --- |
| **`oauth-proxy`** | **SAS Viya / SASLogon (recomendado)** | Executa o `OAuthProxy` padrão do FastMCP para fornecer metadados RFC 8414, RFC 7591 Dynamic Client Registration (DCR) e OAuth Client ID Metadata Documents (CIMD) à frente do SASLogon. Encaminha apenas o token de acesso upstream do SASLogon ao SAS RAM (nunca o JWT de referência do FastMCP). |
| **`resource-server`** | Servidores de autorização compatíveis com RFC 8414 + DCR | Publica metadados RFC 9728 Protected Resource Metadata e verifica JWTs `RS256` diretamente via JWKS, sem chave de assinatura nem PVC. |

**Por que `oauth-proxy` é recomendado para o SASLogon**: o SASLogon não publica metadados RFC 8414 Authorization Server no caminho esperado pelos clientes MCP e não expõe `registration_endpoint` para DCR. O modo `oauth-proxy` preenche essa lacuna de forma limpa mantendo mínima a configuração do cliente OAuth no SASLogon.

## 5. Requisitos do SASLogon

Antes de implantar no modo `oauth-proxy`, obtenha o documento autoritativo de descoberta OIDC do seu ambiente SAS Viya via HTTPS verificado:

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

- `issuer`: string exata para copiar literalmente em `SAS_RAM_MCP_TOKEN_ISSUER` (nunca adivinhe nem derive a partir de `token_endpoint`).
- `jwks_uri`: URL HTTPS exata para copiar em `SAS_RAM_MCP_JWKS_URI`.
- `code_challenge_methods_supported`: inclui `"S256"`.
- `id_token_signing_alg_values_supported`: inclui `"RS256"`.
- `scopes_supported`: inclui `"openid"`.

**Se isso falhar**:

- Confirme que `<VIYA_URL>` está acessível via HTTPS com certificado confiável. Nunca desabilite a verificação de certificado TLS.

## 6. Cliente OAuth público

No modo `oauth-proxy`, registre um cliente OAuth **público** no SASLogon (nenhum `client_secret` do SASLogon é criado ou armazenado):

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

Substitua `https://mcp.example.com/sas-ram-mcp/auth/callback` (URL de exemplo) por `<MCPRAM_URL>/auth/callback`.

Regras principais:

- Registre **apenas** `<MCPRAM_URL>/auth/callback` no cliente SASLogon.
- **Nunca** registre URIs de redirecionamento `http://localhost` no SASLogon.
- Use `SAS_RAM_MCP_OAUTH_TOKEN_AUTH_METHOD=none` (padrão validado ao vivo).
- Verifique `GET <VIYA_URL>/SASLogon/oauth/clients/sas-ram-mcp` antes de criar; nunca sobrescreva cegamente um cliente de produção existente.

Para o procedimento completo de registro, consulte [docs/remote-oauth-registration.md](../../remote-oauth-registration.md).

## 7. PKCE `S256`

**PKCE** (Proof Key for Code Exchange) protege o fluxo OAuth Authorization Code contra interceptação de código sem exigir segredo de cliente. O MCPRAM exige o método de desafio `S256` tanto no trecho cliente-para-`OAuthProxy` quanto no trecho `OAuthProxy`-para-SASLogon.

## 8. DCR (Dynamic Client Registration)

**DCR** (RFC 7591 Dynamic Client Registration) permite que um cliente ou ponte MCP (como `mcp-remote@0.17.1`) se registre dinamicamente no endpoint `/sas-ram-mcp/register` do MCPRAM e associe seu callback local efêmero (`http://localhost:<port>/oauth/callback`) dentro do `OAuthProxy` do MCPRAM.

- Os registros dinâmicos são limitados por `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` (padrão `2592000` segundos / 30 dias, faixa permitida `3600..31536000`).
- Clientes ativos renovam automaticamente a cada troca ou renovação de token bem-sucedida.
- Registros inativos expiram e são removidos automaticamente.

## 9. CIMD (OAuth Client ID Metadata Documents)

**CIMD** (OAuth Client ID Metadata Documents) é uma alternativa ao DCR usada por clientes como o MCP remoto nativo do Visual Studio Code. Em vez de chamar `/register`, o cliente envia uma URL HTTPS como `client_id`.

- O FastMCP busca e valida esse documento de metadados HTTPS usando proteções integradas contra SSRF (Server-Side Request Forgery).
- **Pré-requisito**: o servidor MCPRAM precisa de saída HTTPS para `<CLIENT_METADATA_HOST>`. Se o firewall ou `NetworkPolicy` bloquear esse host, o CIMD nativo não consegue concluir (consulte [06 — Configuração do Visual Studio Code](06-vscode.md)).

## 10. Estado OAuth persistente

No modo `oauth-proxy`, o FastMCP armazena registros DCR criptografados e mapeamentos de token upstream em um `FileTreeStore` sob `FASTMCP_HOME` (`/var/lib/sas-ram-mcp`), criptografado com uma chave derivada de `SAS_RAM_MCP_JWT_SIGNING_KEY`.

- **Limite de réplica única**: o MCPRAM v1.0 exige `replicas: 1`, `strategy: Recreate` e um **PVC** (PersistentVolumeClaim) `ReadWriteOnce` (**RWO**) para que apenas um pod escreva no diretório de estado por vez.
- **Separação da chave de assinatura**: `SAS_RAM_MCP_JWT_SIGNING_KEY` (`>=32` caracteres aleatórios) fica armazenada apenas em um `Secret` Kubernetes, nunca em `ConfigMap` ou no Git. Ela **não** é um `client_secret` do SASLogon.
- **Rotação de chave ou limpeza de estado**: rotacionar `SAS_RAM_MCP_JWT_SIGNING_KEY` ou limpar o PVC invalida o estado criptografado anterior; os clientes precisarão limpar o cache de registro (por exemplo, `~/.mcp-auth`) e fazer login uma vez.
- **Sem backups no PVC OAuth**: não habilite backups ou snapshots automatizados no PVC de estado OAuth.

## 11. TLS

- Mantenha `SAS_RAM_VERIFY_SSL=true` o tempo todo em produção.
- Nunca desabilite a verificação de certificado no MCPRAM, `curl`, `wget` ou no controlador de ingress.
- Se o SAS Viya usar uma CA privada ou corporativa, monte o pacote PEM de confiança em modo somente leitura no contêiner e defina `SAS_RAM_CA_BUNDLE=/path/to/ca-bundle.crt`.
- Termine o HTTPS voltado ao cliente no ingress ou proxy reverso com um certificado válido correspondente a `<MCPRAM_HOST>`.

## 12. Configuração obrigatória

Variáveis de ambiente mínimas para o modo remoto `oauth-proxy` (valores não secretos ficam no `ConfigMap`; `SAS_RAM_MCP_JWT_SIGNING_KEY` fica apenas no `Secret`):

| Variável | Valor de exemplo | Armazenar em |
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
| `SAS_RAM_MCP_TOKEN_ISSUER` | `<issuer exato da descoberta SASLogon>` | `ConfigMap` |
| `SAS_RAM_MCP_JWKS_URI` | `https://viya.example.com/SASLogon/token_keys` | `ConfigMap` |
| `SAS_RAM_MCP_ENABLE_WRITE` | `false` | `ConfigMap` |
| `SAS_RAM_MCP_ENABLE_DESTRUCTIVE` | `false` | `ConfigMap` |
| `SAS_RAM_MCP_ALLOW_RAW_BEARER` | `false` | `ConfigMap` |
| `SAS_RAM_MCP_LANDING_PAGE_ENABLED` | `true` | `ConfigMap` |
| `SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS` | `2592000` | `ConfigMap` |
| `SAS_RAM_MCP_JWT_SIGNING_KEY` | `<segredo aleatório de 32+ bytes>` | `Secret` |

Exemplo de comando de verificação local (apenas para desenvolvimento; não execute com segredos de produção em linha de comando de shell):

```bash
.venv/bin/sas-ram-mcp --transport streamable-http --host 127.0.0.1 --port 8000 --path /sas-ram-mcp
```

## 13. Página inicial de navegador (`/ram-mcp`)

O MCPRAM inclui uma página inicial HTML estática opcional, sem JavaScript, no caminho fixo `/ram-mcp` (exemplo: `https://mcp.example.com/ram-mcp`).

- **Padrão do produto**: `SAS_RAM_MCP_LANDING_PAGE_ENABLED=true` (defina `SAS_RAM_MCP_LANDING_PAGE_ENABLED=false` para desabilitar e retornar HTTP `404`).
- **Reinício necessário**: alterar `SAS_RAM_MCP_LANDING_PAGE_ENABLED` exige reiniciar ou realizar rollout do pod MCPRAM.
- **Estritamente separada do protocolo MCP**: `/ram-mcp` destina-se apenas a navegadores humanos. Ela **nunca** é o endpoint de protocolo MCP (o endpoint de protocolo permanece em `SAS_RAM_MCP_HTTP_PATH`, como `/sas-ram-mcp`).
- **O que ela exibe quando habilitada**:
  - URL configurada do endpoint de protocolo MCP
  - Modo de autenticação (`oauth-proxy` ou `resource-server`)
  - Contagem ativa de ferramentas (`16` padrão ou `21` quando `WRITE` está habilitado)
  - Estado da trava `WRITE` (`disabled` ou `enabled`)
  - Notas rápidas de compatibilidade de clientes
- **O que ela NÃO verifica**: `/ram-mcp` serve apenas metadados estáticos e não executa nenhuma chamada ao SAS RAM. Carregar `/ram-mcp` **não** comprova que o OAuth do SASLogon ou a conectividade com o SAS RAM estão funcionando — valide sempre a conectividade funcional com `ram_status` a partir de um cliente MCP.

## 14. Validação

Após a implantação do HTTP remoto (em [05 — Implantação em Kubernetes](05-kubernetes.md)), valide nesta ordem:

1. As sondas internas de saúde (`/health/live` e `/health/ready`) retornam HTTP `200`.
2. Protected Resource Metadata (`/.well-known/oauth-protected-resource/sas-ram-mcp`) retorna HTTP `200`.
3. No modo `oauth-proxy`, Authorization Server Metadata (`/.well-known/oauth-authorization-server/sas-ram-mcp`) retorna HTTP `200` com `issuer` correspondente.
4. `POST` não autenticado em `/sas-ram-mcp` retorna HTTP `401` com cabeçalho `WWW-Authenticate`.
5. Se habilitada, `GET /ram-mcp` retorna HTTP `200` em HTML exibindo o endpoint e a contagem de ferramentas esperados.
6. Um cliente MCP autenticado executa `ram_status` (`Status: ok`, `API version: 1`) e visualiza `16` ferramentas padrão.

O status `READY 1/1` no Kubernetes confirma apenas a saúde do contêiner e não verifica o registro do cliente OAuth upstream no SASLogon (`sas-ram-mcp`); para verificação via instalador automatizado (`scripts/install_k8s.py`, `SASLOGON_CLIENT_VERIFICATION`), consulte [docs/quickstart/02-kubernetes-streamable-http.md](../../quickstart/02-kubernetes-streamable-http.md).

## 15. Limites conhecidos

- **Estado `oauth-proxy` em réplica única**: `replicas: 1` e `strategy: Recreate` em um PVC RWO são obrigatórios na v1.0. Armazenamento compartilhado ativo/ativo em múltiplas réplicas (como Redis) está fora do escopo da v1.0.
- **`WRITE` desabilitado por padrão**: mantenha `SAS_RAM_MCP_ENABLE_WRITE=false` salvo necessidade operacional explícita das `5` ferramentas `WRITE` opt-in (`21` no total). Ferramentas `DESTRUCTIVE` não são distribuídas (`0` expostas).
- **Google Antigravity remoto**: use `mcp-remote@0.17.1` fixado; `serverUrl` OAuth nativo não é suportado com a arquitetura SASLogon/DCR validada.
- **VS Code CIMD nativo**: `LIVE-VALIDATED-CONDITIONAL`, exigindo saída HTTPS para `<CLIENT_METADATA_HOST>`.
- **OpenShift**: `DESIGN-COMPATIBLE / LIVE-VALIDATION-PENDING`.
- **`ram_get_query_result`**: excluído da v1.0 (`BLOCKED_PENDING_LIVE_VALIDATION`).

Próximo passo: continue em [05 — Implantação em Kubernetes](05-kubernetes.md).
