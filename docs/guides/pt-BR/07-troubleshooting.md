# 07 — Solução de problemas

- **Language**: Português (Brasil)
- **Locale**: `pt-BR`
- **Canonical source**: No
- **Canonical file**: [`../en/07-troubleshooting.md`](../en/07-troubleshooting.md)
- **Translation key**: `guide-07-troubleshooting`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-01

Este guia mapeia sintomas comuns de usuários iniciantes e operadores para causas prováveis, verificações seguras, correções e ações a evitar. Para diagnósticos técnicos aprofundados, consulte o guia raiz [TROUBLESHOOTING.md](../../../TROUBLESHOOTING.md).

> **Regra de segurança**: Nunca cole tokens bearer, tokens de atualização, cabeçalhos `Authorization`, cookies, códigos de autorização, verificadores PKCE ou `SAS_RAM_MCP_JWT_SIGNING_KEY` em logs, mensagens de chat ou rastreadores de incidentes.

---

## Unauthorized durante `initialize`

- **O que significa**: o cliente MCP recebeu HTTP `401 Unauthorized` ao enviar a requisição inicial `initialize` do MCP. Ou o cliente não concluiu o login OAuth / Dynamic Client Registration (DCR) (por exemplo, ao usar `serverUrl` nativo não suportado no Google Antigravity), ou o token apresentado foi rejeitado.
- **Verificações seguras**:
  1. Confirme que `https://<MCPRAM_HOST>/.well-known/oauth-protected-resource/sas-ram-mcp` retorna HTTP `200`.
  2. No modo `oauth-proxy`, confirme que `https://<MCPRAM_HOST>/.well-known/oauth-authorization-server/sas-ram-mcp` retorna HTTP `200` com `issuer` correspondente.
  3. Confirme que o Google Antigravity está usando `mcp-remote@0.17.1` fixado, e não `serverUrl` nativo.
- **Como corrigir**: altere o Google Antigravity para `mcp-remote@0.17.1` fixado (consulte [03 — Configuração do Google Antigravity](03-antigravity.md)) ou verifique se `SAS_RAM_MCP_TOKEN_ISSUER` e `SAS_RAM_MCP_JWKS_URI` correspondem exatamente à descoberta OIDC do SASLogon.
- **Não faça isso**: não habilite `SAS_RAM_MCP_ALLOW_RAW_BEARER=true` como contorno e não cole um token bearer estático na configuração do cliente.
- **Referência detalhada**: [TROUBLESHOOTING.md §2](../../../TROUBLESHOOTING.md#2-unauthorized-during-initialize).

---

## `Client Not Registered`

- **O que significa**: seu cliente MCP enviou um `client_id` DCR em cache que não existe mais no armazenamento de estado OAuth do MCPRAM (por exemplo, após migração para um PVC persistente, rotação de `SAS_RAM_MCP_JWT_SIGNING_KEY` ou após 30 dias de inatividade).
- **Verificações seguras**: confirme se o servidor migrou armazenamento recentemente, rotacionou `SAS_RAM_MCP_JWT_SIGNING_KEY` ou expirou um registro inativo (`SAS_RAM_MCP_CLIENT_REGISTRATION_TTL_SECONDS`, padrão `2592000`).
- **Como corrigir**: feche a sessão do cliente MCP, limpe o cache local do `mcp-remote` (`rm -rf ~/.mcp-auth`) e reconecte para realizar um novo registro DCR e login no SASLogon.
- **Não faça isso**: não exclua o PVC de estado OAuth no Kubernetes para corrigir o cache de um único usuário — isso desconecta todos os usuários do servidor.
- **Referência detalhada**: [TROUBLESHOOTING.md §4–5](../../../TROUBLESHOOTING.md#4-client-not-registered).

---

## O login no navegador continua voltando

- **O que significa**: sua credencial local expirou (no modo `stdio`), ou o servidor remoto está perdendo estado OAuth entre reinícios (por exemplo, executando `oauth-proxy` sem PVC persistente ou com `SAS_RAM_MCP_JWT_SIGNING_KEY` mudando).
- **Verificações seguras**:
  1. No modo `stdio`, execute `.venv/bin/sas-ram-mcp auth status` e verifique `expires_at` e `Endpoint compatibility`.
  2. No modo Kubernetes `oauth-proxy`, verifique se `PersistentVolumeClaim/sas-ram-mcp-oauth-state` está `Bound`, montado em `/var/lib/sas-ram-mcp`, e se `FASTMCP_HOME=/var/lib/sas-ram-mcp` está definido.
- **Como corrigir**: autentique novamente com `sas-ram-mcp-login` (`stdio` local), ou garanta que o overlay Kubernetes `oauth-proxy` monte o PVC RWO e use uma chave estável em `Secret/sas-ram-mcp-secrets` entre reinícios.
- **Não faça isso**: não cole tokens de longa duração em perfis do shell nem em arquivos JSON do cliente para evitar fazer login.
- **Referência detalhada**: [TROUBLESHOOTING.md §3 & §8](../../../TROUBLESHOOTING.md#3-dcr--client-cache-mismatch).

---

## Incompatibilidade de callback OAuth ou `redirect_uri`

- **O que significa**: o SASLogon rejeitou a solicitação de autorização com erro de `redirect_uri` inválido, ou a URL de callback retornou HTTP `404`.
- **Verificações seguras**:
  1. Confirme que o cliente `sas-ram-mcp` no SASLogon tem `redirect_uri` definido estritamente como `<MCPRAM_URL>/auth/callback` (exemplo: `https://mcp.example.com/sas-ram-mcp/auth/callback`).
  2. Confirme que `SAS_RAM_MCP_BASE_URL` corresponde exatamente a `<MCPRAM_URL>`.
  3. Confirme que o ingress reescreve `/sas-ram-mcp/auth/callback` para `/auth/callback` em `sas-ram-mcp:8000`.
- **Como corrigir**: alinhe `SAS_RAM_MCP_BASE_URL`, o `redirect_uri` no SASLogon e a regra de reescrita do ingress para que os três usem exatamente a mesma origem e caminho HTTPS públicos.
- **Não faça isso**: nunca registre URIs de redirecionamento `http://localhost` nem URIs curinga no SASLogon.
- **Referência detalhada**: [TROUBLESHOOTING.md §6](../../../TROUBLESHOOTING.md#6-oauth-callback--redirect-mismatch).

### "The application is not authorized to use SAS Logon Manager."

- **O que significa**: o cliente OAuth público upstream `sas-ram-mcp` no SASLogon está ausente (HTTP `404`) ou não corresponde ao contrato exigido (`allowpublic: true`, `autoapprove: true`, `scope: ["openid"]`, `authorized_grant_types: ["authorization_code", "refresh_token"]`, callback `https://<MCPRAM_HOST>/sas-ram-mcp/auth/callback`). O status `READY 1/1` no Kubernetes confirma apenas a saúde do contêiner e **não** comprova a prontidão OAuth upstream no SASLogon.
- **Duas camadas OAuth**: o **registro de cliente upstream no SASLogon** cria `sas-ram-mcp` no SASLogon uma vez por host SAS Viya; o **DCR / CIMD downstream no FastMCP** registra clientes MCP individuais (como `mcp-remote` ou Visual Studio Code) no `OAuthProxy` do MCPRAM.
- **Verificações seguras**: um administrador SAS Viya deve fornecer um `SAS_ADMIN_TOKEN` efêmero (a consulta e o registro de clientes SASLogon exigem privilégios administrativos). Se você instalou via instalador automatizado ([docs/quickstart/02-kubernetes-streamable-http.md](../../quickstart/02-kubernetes-streamable-http.md)), execute um dry-run somente leitura com `VIYA_HOST`, `IMAGE_REF`, `NS` e `SAS_ADMIN_TOKEN` definidos e verifique `SASLOGON_CLIENT_VERIFICATION`:
  - `VERIFIED`: o cliente `sas-ram-mcp` existente corresponde ao contrato e é preservado.
  - `REGISTERED`: o cliente ausente foi criado com `--apply --register-oauth-client` e verificado via `GET`.
  - `MISSING`: o cliente retornou HTTP `404` (use `--apply --register-oauth-client` apenas quando `MISSING` no fluxo do instalador automatizado; ele nunca sobrescreve um cliente existente).
  - `INVALID`: o cliente existente falhou na validação de contrato ou o SASLogon retornou status inesperado; falha fechada sem sobrescrever.
  - `SKIPPED`: `SAS_ADMIN_TOKEN` não foi definido; o cliente OAuth upstream não foi verificado.
- **Como corrigir**: verifique ou registre `sas-ram-mcp` (instalador automatizado com `--apply --register-oauth-client` quando `MISSING`, ou conforme [docs/remote-oauth-registration.md](../../remote-oauth-registration.md) para Kustomize manual), execute imediatamente `unset SAS_ADMIN_TOKEN`, reconecte o cliente MCP, conclua o login no navegador e o consentimento do FastMCP, e valide que `ram_status` retorna `status: ok` e API `version: 1`.
- **Não faça isso**: nunca cole `SAS_ADMIN_TOKEN` em logs, arquivos de configuração ou argumentos CLI, nunca deixe `SAS_ADMIN_TOKEN` exportado após a verificação e nunca execute `scripts/install_k8s.py --apply` sobre uma instalação Kustomize manual separada.
- **Referência detalhada**: [TROUBLESHOOTING.md §6a](../../../TROUBLESHOOTING.md#6a-the-application-is-not-authorized-to-use-sas-logon-manager).

---

## `mcp-remote` parou de funcionar após uma implantação

- **O que significa**: uma implantação alternou de armazenamento efêmero para um PVC persistente, rotacionou `SAS_RAM_MCP_JWT_SIGNING_KEY` ou alterou o caminho público, deixando `~/.mcp-auth` dessincronizado com o servidor.
- **Verificações seguras**: verifique se o pod está `Ready 1/1` e se `https://<MCPRAM_HOST>/.well-known/oauth-authorization-server/sas-ram-mcp` retorna HTTP `200`.
- **Como corrigir**: feche o cliente MCP, execute `rm -rf ~/.mcp-auth` e reconecte usando `mcp-remote@0.17.1` fixado.
- **Não faça isso**: não mude para uma tag não fixada `mcp-remote@latest`.
- **Referência detalhada**: [TROUBLESHOOTING.md §5](../../../TROUBLESHOOTING.md#5-mcp-remote-cache-reset).

---

## VS Code CIMD nativo não conclui a autenticação

- **O que significa**: o Visual Studio Code iniciou o login CIMD nativo, mas o MCPRAM não conseguiu buscar o documento de metadados do cliente em `<CLIENT_METADATA_HOST>` por HTTPS de saída.
- **Verificações seguras**: verifique `NetworkPolicy/sas-ram-mcp-egress` no Kubernetes e regras de firewall do cluster para confirmar se a saída TCP `443` para `<CLIENT_METADATA_HOST>` está bloqueada.
- **Como corrigir**: permita explicitamente saída HTTPS para `<CLIENT_METADATA_HOST>` na política de saída (usando uma política de saída por FQDN se a CNI suportar), ou conecte o VS Code via `mcp-remote@0.17.1` fixado.
- **Não faça isso**: não desabilite a proteção contra SSRF do FastMCP e não exclua sua `NetworkPolicy` globalmente como atalho.
- **Referência detalhada**: [06 — Configuração do Visual Studio Code](06-vscode.md) e [TROUBLESHOOTING.md §7](../../../TROUBLESHOOTING.md#7-vs-code-native-cimd-fails).

---

## O MCPRAM não consegue verificar o certificado do SAS Viya

- **O que significa**: o SAS Viya usa uma Autoridade Certificadora (CA) interna ou corporativa que não está no repositório de confiança padrão do sistema, ou o nome de host do certificado não corresponde a `SAS_RAM_BASE_URL`.
- **Verificações seguras**: confirme a cadeia de certificados de `<VIYA_URL>` e verifique se `SAS_RAM_CA_BUNDLE` aponta para um pacote PEM legível contendo os certificados CA confiáveis.
- **Como corrigir**: mantenha `SAS_RAM_VERIFY_SSL=true` e defina `SAS_RAM_CA_BUNDLE=/path/to/ca-bundle.crt` (montado em modo somente leitura nas implantações Kubernetes).
- **Não faça isso**: nunca desabilite a verificação de certificado TLS em produção (nunca defina `SAS_RAM_VERIFY_SSL` como false e nunca ignore verificação de certificado no `curl` ou `wget`).
- **Referência detalhada**: [TROUBLESHOOTING.md §13](../../../TROUBLESHOOTING.md#13-tls--certificate-failures).

---

## A página inicial `/ram-mcp` retorna 404

- **O que significa**: a página inicial de navegador foi explicitamente desabilitada (`SAS_RAM_MCP_LANDING_PAGE_ENABLED=false`; o padrão do produto é `true`), o pod não foi reiniciado após alterá-la, ou o ingress não roteia `/ram-mcp`.
- **Verificações seguras**:
  1. Verifique `SAS_RAM_MCP_LANDING_PAGE_ENABLED` em `ConfigMap/sas-ram-mcp-config`.
  2. Verifique se seu `HTTPProxy` / Ingress roteia `/ram-mcp` (sem reescrita) para `sas-ram-mcp:8000`.
- **Como corrigir**: defina `SAS_RAM_MCP_LANDING_PAGE_ENABLED="true"` no `ConfigMap`, faça rollout ou reinicie o pod e garanta que `/ram-mcp` seja roteado para `sas-ram-mcp:8000`.
- **Não faça isso**: não reescreva `/ram-mcp` para `/sas-ram-mcp` nem para `/mcp`.
- **Referência detalhada**: [TROUBLESHOOTING.md §14](../../../TROUBLESHOOTING.md#14-browser-landing-page-get-ram-mcp).

---

## A página inicial funciona, mas o cliente MCP não

- **O que significa**: `/ram-mcp` serve apenas metadados HTML estáticos e não faz nenhuma chamada ao SAS RAM ou OAuth. Uma página inicial funcional prova apenas que o pod e a rota `/ram-mcp` estão no ar, não que o OAuth ou `/sas-ram-mcp` funcionam.
- **Verificações seguras**:
  1. Confirme que o cliente MCP está configurado com `<MCPRAM_URL>` (exemplo: `https://mcp.example.com/sas-ram-mcp`), e **não** `/ram-mcp`.
  2. Verifique `/.well-known/oauth-protected-resource/sas-ram-mcp` e `/.well-known/oauth-authorization-server/sas-ram-mcp`.
  3. Teste `ram_status` após o login OAuth.
- **Como corrigir**: aponte seu cliente MCP para o endpoint de protocolo MCP (`/sas-ram-mcp`) e corrija qualquer divergência de metadados OAuth ou reescrita de ingress.
- **Não faça isso**: nunca configure `/ram-mcp` como URL do endpoint MCP em um cliente MCP.
- **Referência detalhada**: [TROUBLESHOOTING.md §14](../../../TROUBLESHOOTING.md#14-browser-landing-page-get-ram-mcp).

---

## Vejo 16 ferramentas, mas esperava 21

- **O que significa**: `SAS_RAM_MCP_ENABLE_WRITE` está como `false` (padrão seguro), ou o servidor não foi reiniciado e o cliente não atualizou `tools/list` após habilitá-la.
- **Verificações seguras**: confirme se a sua equipe realmente precisa das `5` ferramentas `WRITE` opt-in e verifique `SAS_RAM_MCP_ENABLE_WRITE` no ambiente do servidor ou `ConfigMap`.
- **Como corrigir**: somente quando operacionalmente necessário, defina `SAS_RAM_MCP_ENABLE_WRITE=true`, reinicie ou faça rollout do servidor e reconecte o cliente MCP para que ele consulte `tools/list` novamente (`21` ferramentas no total; `0` ferramentas `DESTRUCTIVE`).
- **Não faça isso**: não deixe `WRITE` habilitado permanentemente quando apenas fluxos de leitura/consulta forem necessários, e nunca tente habilitar ferramentas `DESTRUCTIVE` (não distribuídas na v1.0).
- **Referência detalhada**: [TROUBLESHOOTING.md §10](../../../TROUBLESHOOTING.md#10-tool-list-is-stale-after-changing-risk-gates).

---

## Vejo 21 ferramentas e quero desabilitar `WRITE` novamente

- **O que significa**: `SAS_RAM_MCP_ENABLE_WRITE=true` está ativo no servidor, expondo as `5` ferramentas `WRITE` opt-in junto às `16` ferramentas padrão.
- **Verificações seguras**: inspecione `SAS_RAM_MCP_ENABLE_WRITE` no bloco `env` do cliente MCP local ou em `ConfigMap/sas-ram-mcp-config` no Kubernetes.
- **Como corrigir**: defina `SAS_RAM_MCP_ENABLE_WRITE=false`, reinicie ou faça rollout do processo/pod MCPRAM e reconecte seu cliente MCP. Confirme que a lista de ferramentas volta para `16` ferramentas.
- **Não faça isso**: não confie apenas nos seletores de ferramentas da IDE/cliente para desabilitar `WRITE` — seletores no cliente são apenas conveniência local, não uma barreira de segurança no servidor.
- **Referência detalhada**: [TROUBLESHOOTING.md §10 & §12](../../../TROUBLESHOOTING.md#12-per-client-tool-disabling).

---

## Uma ferramenta `WRITE` sofreu timeout

> **Aviso**: Um timeout ou erro de transporte após chamar uma ferramenta `WRITE` (`ram_create_tag`, `ram_tag_source_file`, `ram_untag_source_file`, `ram_upload_source_file` ou `ram_create_local_source`) significa que o **resultado é desconhecido**. O SAS RAM pode já ter concluído a alteração mesmo com o timeout no cliente.

- **O que significa**: o MCPRAM executa intencionalmente **zero tentativas automáticas** em ferramentas `WRITE` (e em `POST /query`) para evitar mutações duplicadas.
- **Verificações seguras**: antes de qualquer nova ação, inspecione o estado atual no SAS RAM usando a ferramenta somente leitura correspondente:
  - `ram_list_tags` (após `ram_create_tag`)
  - `ram_list_sources` ou `ram_get_source` (após `ram_create_local_source`)
  - `ram_list_source_files` ou `ram_get_source_file` (após `ram_upload_source_file`, `ram_tag_source_file` ou `ram_untag_source_file`)
- **Como corrigir**: só envie uma nova chamada `WRITE` se a verificação somente leitura confirmar que a alteração não foi aplicada.
- **Não faça isso**: nunca repita cegamente uma chamada `WRITE` após timeout sem antes verificar o estado atual.
- **Referência detalhada**: [TROUBLESHOOTING.md §11](../../../TROUBLESHOOTING.md#11-write-calls-and-retry-safety).

---

## O pod Kubernetes está aguardando desanexação do PVC

- **O que significa**: durante um reinício do pod ou mudança de nó, o controlador de armazenamento está desanexando o volume `ReadWriteOnce` (**RWO**) `sas-ram-mcp-oauth-state` do nó anterior antes de anexá-lo ao novo nó.
- **Verificações seguras**:
  ```bash
  kubectl -n "<NAMESPACE>" describe pod -l app.kubernetes.io/name=sas-ram-mcp
  kubectl -n "<NAMESPACE>" get deployment sas-ram-mcp -o jsonpath='{.spec.replicas}{" "}{.spec.strategy.type}{"\n"}'
  ```
- **Como corrigir**: confirme que `replicas` é `1` e `strategy.type` é `Recreate`, e aguarde o controlador de volume concluir a desanexação/anexação (uma breve pausa é esperada para armazenamento em bloco RWO).
- **Não faça isso**: não aumente `replicas` acima de `1`, não troque para `RollingUpdate` e não exclua o PVC enquanto aguarda.
- **Referência detalhada**: [TROUBLESHOOTING.md §9](../../../TROUBLESHOOTING.md#9-kubernetes-rwo-volume-waiting-for-detach).

---

## O pod inicia, mas a sonda de prontidão falha

- **O que significa**: o contêiner iniciou, mas `/health/ready` está falhando — ou, no modo `oauth-proxy`, a verificação fail-closed de inicialização detectou que `/var/lib/sas-ram-mcp` não tem permissão de escrita ou `SAS_RAM_MCP_JWT_SIGNING_KEY` está ausente/muito curta (`<32` caracteres).
- **Verificações seguras**:
  ```bash
  kubectl -n "<NAMESPACE>" logs deployment/sas-ram-mcp
  kubectl -n "<NAMESPACE>" get pvc sas-ram-mcp-oauth-state
  ```
- **Como corrigir**:
  1. Garanta que `sas-ram-mcp-oauth-state` está `Bound` e gravável pelo usuário do contêiner (`deploy/kubernetes/overlays/oauth-proxy/deployment-patch.yaml` define `fsGroup: 10001`; adapte `fsGroup` em um overlay de ambiente para SCCs `restricted` / `restricted-v2` do OpenShift se necessário).
  2. Garanta que `Secret/sas-ram-mcp-secrets` existe com `SAS_RAM_MCP_JWT_SIGNING_KEY` de `>=32` caracteres.
  3. Garanta que `SAS_RAM_BASE_URL`, `SAS_RAM_MCP_TOKEN_ISSUER` e `SAS_RAM_MCP_JWKS_URI` são URLs HTTPS válidas sem valores `<PLACEHOLDER>` restantes.
- **Não faça isso**: não execute o contêiner como `root` nem conceda SCCs permissivas no OpenShift (`anyuid` / `privileged`) para contornar permissões de volume.
- **Referência detalhada**: [TROUBLESHOOTING.md §8](../../../TROUBLESHOOTING.md#8-persistent-oauth-store-startup-failure).

---

## Testes de contrato informam que o OpenAPI do SAS RAM não foi inicializado

- **O que significa**: você executou `tests/contract/` ou `scripts/generate_openapi_coverage.py` em um checkout que ainda não possui uma cópia local verificada de `spec/SASRetrievalAgentManager-v1-openapi.yml`. Os testes unitários (`tests/unit/`) rodam sem ela, enquanto os testes de contrato falham de modo seguro (fail-closed) até você baixar e verificar a especificação oficial.
- **Verificações seguras**:
  ```bash
  ls -la spec/
  ```
- **Como corrigir**: baixe a especificação oficial OpenAPI da API v1 do SAS RAM via HTTPS verificado no SAS Developer Portal e confira o digest SHA-256 contra `spec/SASRetrievalAgentManager-v1-openapi.yml.sha256` seguindo [spec/README.md](../../../spec/README.md):
  ```bash
  curl --fail --silent --show-error --proto '=https' --tlsv1.2 \
    https://developer.sas.com/api/apis/SASRetrievalAgentManager-v1/specifications/openapi.yml \
    -o spec/SASRetrievalAgentManager-v1-openapi.yml
  sha256sum -c spec/SASRetrievalAgentManager-v1-openapi.yml.sha256
  ```
- **Não faça isso**: nunca desabilite a verificação TLS durante o download e nunca sobrescreva `spec/SASRetrievalAgentManager-v1-openapi.yml.sha256` automaticamente caso ocorra divergência de checksum.
- **Referência detalhada**: [spec/README.md](../../../spec/README.md).
