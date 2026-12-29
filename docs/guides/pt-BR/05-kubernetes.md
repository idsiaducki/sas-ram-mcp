# 05 — Implantação em Kubernetes

- **Language**: Português (Brasil)
- **Locale**: `pt-BR`
- **Canonical source**: No
- **Canonical file**: [`../en/05-kubernetes.md`](../en/05-kubernetes.md)
- **Translation key**: `guide-05-kubernetes`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-01

Este guia sequencial para administradores descreve a implantação do MCPRAM (`sas-ram-mcp`) em Kubernetes usando os manifestos genéricos em `deploy/kubernetes/` e o overlay recomendado `oauth-proxy` (`deploy/kubernetes/overlays/oauth-proxy/`).

> **Aviso**: Nunca aplique manifestos renderizados cegamente sem inspecioná-los primeiro. Siga sempre o fluxo seguro deste guia: **snapshot -> renderizar -> diff -> `--dry-run=server` -> aplicar -> status do rollout -> validar**.

## 1. Quais recursos Kubernetes o MCPRAM utiliza

Para o perfil recomendado `oauth-proxy` (`deploy/kubernetes/overlays/oauth-proxy/`), o MCPRAM utiliza:

| Recurso | Nome | Finalidade |
| --- | --- | --- |
| `ConfigMap` | `sas-ram-mcp-config` | Configuração não secreta em tempo de execução (`SAS_RAM_BASE_URL`, valores de descoberta OIDC, timeouts, travas de segurança) |
| `Secret` | `sas-ram-mcp-secrets` | Apenas `SAS_RAM_MCP_JWT_SIGNING_KEY` (criado fora do Git; nunca versionado) |
| `PersistentVolumeClaim` | `sas-ram-mcp-oauth-state` | **PVC** `ReadWriteOnce` (**RWO**) de `1Gi` que armazena o estado criptografado do FastMCP `OAuthProxy` |
| `Deployment` | `sas-ram-mcp` | Contêiner não-root em réplica única (`replicas: 1`, `strategy: Recreate`) na porta `8000` |
| `Service` | `sas-ram-mcp` | Serviço interno `ClusterIP` na porta TCP `8000` |
| `HTTPProxy` (ou Ingress) | `sas-ram-mcp` | Roteamento HTTPS externo com escopo de caminho para `/sas-ram-mcp`, rotas OAuth e `/ram-mcp` opcional |
| `NetworkPolicy` (opcional) | `sas-ram-mcp-ingress`, `sas-ram-mcp-egress` | Restrição de tráfego pós-validação (excluída do `kustomization.yaml` padrão) |

Não são necessários manifestos personalizados de `ServiceAccount` ou RBAC (`automountServiceAccountToken: false`).

## 2. Escolher um namespace

Decida com o administrador do cluster se a implantação será feita em um namespace dedicado (por exemplo, `sas-ram-mcp`) ou em um namespace SAS Viya existente aprovado (consulte [deploy/kubernetes/namespace-or-existing-namespace.md](../../../deploy/kubernetes/namespace-or-existing-namespace.md)).

Verifique o contexto do `kubectl` e o namespace de destino antes de qualquer alteração:

```bash
kubectl config current-context
kubectl get namespace "<NAMESPACE>"
```

**Resultado esperado**:

- `kubectl config current-context` imprime o cluster pretendido.
- `kubectl get namespace "<NAMESPACE>"` exibe o status `Active`.

**Se isso falhar**:

- Troque para o contexto correto do `kubectl` ou peça ao administrador do cluster para criar `<NAMESPACE>`.

## 3. Preparar a imagem de contêiner por digest imutável

Implante o MCPRAM sempre usando um digest `@sha256:` imutável (`<IMAGE_DIGEST>`), nunca `:latest` nem tag mutável. A imagem pública de contêiner `v1.0.0` está disponível no GitHub Container Registry (`https://github.com/idsiaducki/sas-ram-mcp/releases/tag/v1.0.0`):

```bash
export IMAGE_REF="ghcr.io/idsiaducki/sas-ram-mcp@sha256:068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184"
```

Para construir localmente a partir do `Dockerfile` do repositório (que fixa `python:3.12-slim-trixie` por digest e instala pacotes verificados por hash de `requirements.lock`):

```bash
docker build -t sas-ram-mcp:local .
```

Envie a imagem verificada pelo pipeline de build de contêineres da sua organização, registre o digest imutável gerado (exemplo: `registry.example.com/mcpram/sas-ram-mcp@sha256:<digest>`) e valide o formato do digest (`64` caracteres hexadecimais minúsculos) com `scripts/validate_image_digest.py` antes da implantação.

> **Regra de segurança**: Prefira autenticação OIDC ou identidade federada de carga de trabalho para o registro de contêineres em vez de credenciais estáticas de longa duração sempre que a plataforma suportar. Nunca passe segredos via `--build-arg`.

## 4. Preparar o `ConfigMap`

Revise `deploy/kubernetes/base/configmap.yaml` e `deploy/kubernetes/overlays/oauth-proxy/configmap-patch.yaml`.

Crie uma cópia local não versionada (ou um overlay privado de ambiente fora deste repositório) e substitua cada placeholder:

- `SAS_RAM_BASE_URL`: `<SAS_RAM_BASE_URL>` (exemplo: `https://viya.example.com/SASRetrievalAgentManager/api/v1`)
- `SAS_RAM_MCP_BASE_URL`: `<MCPRAM_URL>` (exemplo: `https://mcp.example.com/sas-ram-mcp`)
- `SAS_RAM_MCP_HTTP_PATH`: `/sas-ram-mcp` (ou o caminho escolhido)
- `SAS_RAM_MCP_TOKEN_ISSUER`: `issuer` exato copiado de `<VIYA_URL>/SASLogon/.well-known/openid-configuration`
- `SAS_RAM_MCP_JWKS_URI`: `jwks_uri` exato copiado de `<VIYA_URL>/SASLogon/.well-known/openid-configuration`
- `SAS_RAM_VERIFY_SSL`: `"true"` (obrigatório em produção)
- `SAS_RAM_MCP_ENABLE_WRITE`: `"false"` (mantenha desabilitado salvo necessidade operacional)
- `SAS_RAM_MCP_ENABLE_DESTRUCTIVE`: `"false"`
- `SAS_RAM_MCP_LANDING_PAGE_ENABLED`: `"true"` (habilitada por padrão; defina `"false"` para desabilitar a página `/ram-mcp`)

Se o SAS Viya usar uma CA corporativa, monte também o pacote PEM da CA em modo somente leitura e configure `SAS_RAM_CA_BUNDLE`.

## 5. Preparar o `Secret` da chave de assinatura

> **Aviso**: Crie `Secret/sas-ram-mcp-secrets` diretamente no Kubernetes (ou pelo seu gerenciador externo de segredos). Nunca faça commit de `SAS_RAM_MCP_JWT_SIGNING_KEY` no Git nem coloque a chave em um `ConfigMap`.

Gere uma chave de assinatura aleatória (`>=32` caracteres) e crie o `Secret` Kubernetes sem gravá-la em nenhum arquivo versionado:

```bash
KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
kubectl -n "<NAMESPACE>" create secret generic sas-ram-mcp-secrets \
  --from-literal=SAS_RAM_MCP_JWT_SIGNING_KEY="$KEY"
unset KEY
```

**Resultado esperado**:

- `secret/sas-ram-mcp-secrets created`

Verifique se o `Secret` existe (apenas metadados — não imprima valores secretos):

```bash
kubectl -n "<NAMESPACE>" get secret sas-ram-mcp-secrets
```

**Se isso falhar**:

- Confirme que você possui permissão RBAC para criar objetos `Secret` em `<NAMESPACE>`.
- Se o `Secret` já existir, verifique se ele já está ativo antes de substituí-lo; substituir `SAS_RAM_MCP_JWT_SIGNING_KEY` invalida sessões OAuth criptografadas existentes.

## 6. Preparar o armazenamento OAuth persistente

O overlay `oauth-proxy` inclui `deploy/kubernetes/overlays/oauth-proxy/pvc.yaml`, que solicita um **PVC** `ReadWriteOnce` (**RWO**) de `1Gi` chamado `sas-ram-mcp-oauth-state`, montado em `/var/lib/sas-ram-mcp` (`FASTMCP_HOME=/var/lib/sas-ram-mcp`).

Considerações importantes para o operador:

- **`StorageClass` fornecido pelo operador**: `storageClassName` é omitido intencionalmente no PVC genérico. Materialize um `<STORAGE_CLASS>` de sistema de arquivos RWO aprovado no seu overlay de ambiente que ofereça suporte a renomeação atômica e semântica `fsync`.
- **Por que `replicas: 1` e `strategy: Recreate` são obrigatórios**: volumes RWO só podem ser montados em um nó por vez, e o `FileTreeStore` suporta um único escritor. `strategy: Recreate` encerra o pod antigo e libera o volume antes de iniciar o novo pod.
- **Por que a desanexação/anexação pode levar algum tempo**: quando um pod muda de nó, o controlador de nuvem ou armazenamento precisa desanexar com segurança o volume RWO do nó anterior antes de anexá-lo ao novo nó. Uma breve pausa é normal.
- **Configuração de `fsGroup`**: os manifestos base (`deploy/kubernetes/base/`) são neutros quanto a `fsGroup` (omitem `runAsUser`, `runAsGroup` e `fsGroup` fixos), enquanto o overlay `oauth-proxy` (`deploy/kubernetes/overlays/oauth-proxy/deployment-patch.yaml`) define explicitamente `fsGroup: 10001` e `fsGroupChangePolicy: OnRootMismatch` para que o PVC `ReadWriteOnce` de estado OAuth seja gravável pelo contêiner não root (`10001:10001`):

```yaml
spec:
  template:
    spec:
      securityContext:
        fsGroup: 10001
```

- **Nota sobre OpenShift**: `deploy/kubernetes/base/` é neutro quanto a UID/GID/`fsGroup` por design, enquanto o overlay `oauth-proxy` define `fsGroup: 10001` para gravação padrão em PVCs RWO no Kubernetes. Ambientes OpenShift com SCCs `restricted` / `restricted-v2` podem exigir adaptar ou remover o `fsGroup: 10001` fixo em um overlay de ambiente para corresponder à faixa `fsGroup` alocada ao namespace (nunca desabilite controles de segurança nem conceda SCCs `anyuid` / `privileged`). Compatibilidade de design não equivale a validação ao vivo (`LIVE-VALIDATION-PENDING`); valide admissão com UID arbitrário, persistência de arquivos `0600` entre reinícios e rotulagem SELinux/MCS em um cluster OpenShift de não produção antes de ir para produção.
- **Não faça backup deste PVC**: o estado OAuth contém registros de sessão criptografados recuperáveis mediante novo login.

## 7. Configurar o `Deployment`

Revise `deploy/kubernetes/base/deployment.yaml` e `deploy/kubernetes/overlays/oauth-proxy/deployment-patch.yaml`:

- Defina `image` com `<IMAGE_DIGEST>` (referência imutável `@sha256:`).
- Mantenha `replicas: 1` e `strategy.type: Recreate`.
- Mantenha todo o endurecimento de segurança intacto: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, `automountServiceAccountToken: false`.
- Mantenha `/tmp` montado como `emptyDir` (`64Mi`) e `/var/lib/sas-ram-mcp` montado a partir de `sas-ram-mcp-oauth-state`.
- Mantenha `SAS_RAM_MCP_JWT_SIGNING_KEY` injetada via `secretKeyRef` (não `envFrom.secretRef`).

## 8. Configurar o `Service`

`deploy/kubernetes/base/service.yaml` define um `Service` interno `ClusterIP` chamado `sas-ram-mcp` na porta TCP `8000`. Mantenha-o interno — o tráfego externo deve entrar exclusivamente pelo ingress ou gateway com terminação TLS.

## 9. Configurar Ingress / `HTTPProxy`

`deploy/kubernetes/overlays/oauth-proxy/httpproxy-patch.yaml` define rotas Contour `HTTPProxy` com escopo de caminho para `/sas-ram-mcp`, os 6 caminhos de reescrita OAuth/metadados e o `/ram-mcp` opcional (sem reescrita).

- Se o seu cluster utiliza um `HTTPProxy` raiz pai (por exemplo, `sas-httpproxy-root`), inspecione `spec.includes` antes de adicionar `sas-ram-mcp`:

```bash
kubectl -n "<NAMESPACE>" get httpproxy sas-httpproxy-root -o jsonpath='{.spec.includes}'
```

- Se o cluster utilizar NGINX Ingress, Gateway API ou OpenShift Route em vez de Contour, configure reescritas de caminho equivalentes conforme a tabela em [deploy/kubernetes/overlays/oauth-proxy/README.md](../../../deploy/kubernetes/overlays/oauth-proxy/README.md).
- Os endpoints de saúde (`/health/live`, `/health/ready`) devem permanecer apenas internos.

## 10. Preparar `NetworkPolicy` (Endurecimento pós-validação)

`deploy/kubernetes/networkpolicy.yaml` é excluído intencionalmente do `kustomization.yaml`. Prepare uma cópia local com `<ingress-namespace>` e `<viya-public-ip>/32` verificados (ou regra de saída por FQDN da CNI) e aplique **após** confirmar que o OAuth e a conectividade básica com o SAS RAM funcionam.

- Se seus usuários se conectarem com VS Code CIMD nativo, garanta que a política de saída permita TCP `443` para `<CLIENT_METADATA_HOST>` (consulte [06 — Configuração do Visual Studio Code](06-vscode.md)).
- Não remova `NetworkPolicy` como atalho casual de solução de problemas após o endurecimento; diagnostique o destino bloqueado ou o seletor específico.

## 11. Renderizar, revisar e executar dry-run no servidor

> **Aviso**: Nunca execute `kubectl apply -k` diretamente sobre manifestos não revisados. Renderize em arquivo, inspecione o YAML, tire snapshot dos recursos ativos existentes e execute `--dry-run=server` primeiro.

1. Tire snapshot dos recursos existentes (caso esteja atualizando uma implantação ativa):

```bash
mkdir -p /tmp/mcpram-snapshot
kubectl -n "<NAMESPACE>" get configmap sas-ram-mcp-config -o yaml > /tmp/mcpram-snapshot/configmap.yaml 2>/dev/null || true
kubectl -n "<NAMESPACE>" get deployment sas-ram-mcp -o yaml > /tmp/mcpram-snapshot/deployment.yaml 2>/dev/null || true
kubectl -n "<NAMESPACE>" get httpproxy sas-ram-mcp -o yaml > /tmp/mcpram-snapshot/httpproxy.yaml 2>/dev/null || true
```

2. Renderize o overlay materializado em arquivo e inspecione cuidadosamente (confirme que não restam strings `<PLACEHOLDER>`):

```bash
kubectl kustomize "<PATH_TO_YOUR_OVERLAY>" > /tmp/mcpram-rendered.yaml
grep -n '<[A-Z_]*>' /tmp/mcpram-rendered.yaml || echo "No placeholders found"
```

3. Visualize o diff em relação ao cluster ativo:

```bash
kubectl -n "<NAMESPACE>" diff -f /tmp/mcpram-rendered.yaml
```

4. Execute um dry-run no lado do servidor:

```bash
kubectl -n "<NAMESPACE>" apply --dry-run=server -f /tmp/mcpram-rendered.yaml
```

**Resultado esperado**:

- Cada recurso imprime `(server dry run)` sem erros de validação.

**Se isso falhar**:

- Corrija o erro de esquema, namespace ou admissão no seu overlay e repita os passos 2–4 antes de aplicar.

## 12. Aplicar em ordem segura

Aplique os manifestos renderizados e verificados:

```bash
kubectl -n "<NAMESPACE>" apply -f /tmp/mcpram-rendered.yaml
```

**Resultado esperado**:

- `configmap/sas-ram-mcp-config`, `persistentvolumeclaim/sas-ram-mcp-oauth-state`, `service/sas-ram-mcp`, `deployment.apps/sas-ram-mcp` e `httpproxy/sas-ram-mcp` são criados ou configurados.

## 13. Acompanhar o rollout

Acompanhe o rollout do `Deployment` até que o pod esteja pronto:

```bash
kubectl -n "<NAMESPACE>" rollout status deployment/sas-ram-mcp --timeout=180s
kubectl -n "<NAMESPACE>" get pods,pvc -l app.kubernetes.io/name=sas-ram-mcp
```

**Resultado esperado**:

- `deployment "sas-ram-mcp" successfully rolled out`
- O pod exibe `1/1` `Running` e o PVC `sas-ram-mcp-oauth-state` exibe `Bound`.

O status `READY 1/1` no Kubernetes confirma apenas a saúde do pod e **não** comprova a prontidão do OAuth upstream no SASLogon. Verifique o cliente OAuth público upstream `sas-ram-mcp` no Passo 15 antes de esperar que o login MCP externo funcione.

**Se isso falhar**:

- Inspecione eventos com `kubectl -n "<NAMESPACE>" describe pod -l app.kubernetes.io/name=sas-ram-mcp` e logs com `kubectl -n "<NAMESPACE>" logs deployment/sas-ram-mcp`. Consulte [07 — Solução de problemas](07-troubleshooting.md).

## 14. Validar sondas de saúde

Confirme que as sondas internas de saúde estão passando no pod em execução:

```bash
kubectl -n "<NAMESPACE>" get pod -l app.kubernetes.io/name=sas-ram-mcp \
  -o jsonpath='{.items[0].status.containerStatuses[0].ready}{"\n"}'
```

**Resultado esperado**:

- Imprime `true` (indicando que `/health/ready` e `/health/live` na porta `8000` estão respondendo com sucesso).

## 15. Validar metadados OAuth

Verifique tanto RFC 9728 Protected Resource Metadata quanto RFC 8414 Authorization Server Metadata via HTTPS verificado (substitua `<MCPRAM_HOST>` pelo seu host; exemplo: `mcp.example.com`):

```bash
curl --fail --silent --show-error \
  "https://<MCPRAM_HOST>/.well-known/oauth-protected-resource/sas-ram-mcp" | jq .

curl --fail --silent --show-error \
  "https://<MCPRAM_HOST>/.well-known/oauth-authorization-server/sas-ram-mcp" | jq .
```

**Resultado esperado**:

- Ambas as requisições retornam JSON com HTTP `200`.
- `authorization_servers[0]` no primeiro documento corresponde exatamente a `issuer` no segundo documento (ambos iguais a `<MCPRAM_URL>`).

**Se isso falhar**:

- Verifique as regras de reescrita do ingress para `/.well-known/oauth-authorization-server/sas-ram-mcp`.

### Cliente OAuth Upstream no SASLogon vs. DCR/CIMD Downstream no FastMCP

Mantenha as duas camadas OAuth distintas:

- **Registro de cliente upstream no SASLogon**: o cliente público `sas-ram-mcp` deve existir no SASLogon com o callback `https://<MCPRAM_HOST>/sas-ram-mcp/auth/callback` (`allowpublic: true`, `autoapprove: true`, `scope: ["openid"]`, `authorized_grant_types: ["authorization_code", "refresh_token"]`; consulte [docs/remote-oauth-registration.md](../../remote-oauth-registration.md)). Nenhuma configuração manual no SAS Environment Manager é necessária.
- **DCR / CIMD downstream no FastMCP**: clientes MCP (como `mcp-remote` via DCR ou Visual Studio Code via CIMD) registram-se no `OAuthProxy` do MCPRAM, nunca diretamente no SASLogon.

Mantenha os dois fluxos de instalação Kubernetes separados — **não** os combine:

- **Instalação automatizada (`scripts/install_k8s.py`)**: siga [docs/quickstart/02-kubernetes-streamable-http.md](../../quickstart/02-kubernetes-streamable-http.md). O instalador gerencia preflight, dry-run no servidor, `--apply`, verificação do cliente OAuth upstream (`SAS_ADMIN_TOKEN`) e registro opcional `--register-oauth-client`. Exige `VIYA_HOST` e `IMAGE_REF`, utiliza `NS` (padrão `viya`) e `KUBECONFIG` conforme necessário, e preserva `READ_ONLY` como padrão, `WRITE` por opt-in explícito e `DESTRUCTIVE` desabilitado. Seus estados `SASLOGON_CLIENT_VERIFICATION` são `VERIFIED`, `REGISTERED`, `MISSING`, `INVALID` e `SKIPPED`.
- **Instalação manual com Kustomize (este guia)**: **não** execute `scripts/install_k8s.py --apply` após o Passo 12, pois isso renderizaria e aplicaria novamente o overlay padrão. Em vez disso, verifique o cliente SASLogon upstream `sas-ram-mcp` diretamente via HTTPS verificado usando um `SAS_ADMIN_TOKEN` efêmero (e registre-o conforme [docs/remote-oauth-registration.md](../../remote-oauth-registration.md) se HTTP `404` for retornado):

```bash
export SAS_ADMIN_TOKEN="<EPHEMERAL_SAS_ADMIN_TOKEN>"
curl --fail --silent --show-error \
  -H "Authorization: Bearer ${SAS_ADMIN_TOKEN}" \
  -H "Accept: application/json" \
  "<VIYA_URL>/SASLogon/oauth/clients/sas-ram-mcp" | jq .
unset SAS_ADMIN_TOKEN
```

O status `READY 1/1` no Kubernetes não comprova que a autenticação OAuth está funcional; uma instalação bem-sucedida exige concluir uma chamada de ferramenta MCP autenticada (`ram_status` no Passo 17). Se o login no navegador falhar com `"The application is not authorized to use SAS Logon Manager."` enquanto o pod está `READY 1/1`, consulte [07 — Solução de problemas](07-troubleshooting.md).

## 16. Validar `/ram-mcp` (se habilitado)

Por padrão (`SAS_RAM_MCP_LANDING_PAGE_ENABLED="true"`), abra `https://<MCPRAM_HOST>/ram-mcp` no navegador ou verifique os cabeçalhos com `curl`:

```bash
curl --fail --silent --show-error --head "https://<MCPRAM_HOST>/ram-mcp"
```

**Resultado esperado**:

- HTTP `200` com `content-type: text/html; charset=utf-8` por padrão (ou HTTP `404` quando explicitamente desabilitada com `SAS_RAM_MCP_LANDING_PAGE_ENABLED="false"`).
- Abrir `https://mcp.example.com/ram-mcp` (URL de exemplo) confirma o endpoint MCP configurado, o modo de autenticação, a contagem ativa de ferramentas (`16` padrão), o estado de `WRITE` e notas rápidas de compatibilidade de clientes.

> **Nota**: **Não** trate `/ram-mcp` como prova de que o OAuth do SASLogon ou a conectividade com o SAS RAM funcionam. Sempre conclua o Passo 17 e execute `ram_status` a partir de um cliente MCP.

## 17. Validar o endpoint MCP

Verifique se uma requisição não autenticada ao endpoint de protocolo MCP é rejeitada com HTTP `401`:

```bash
curl --silent --show-error --include --request POST \
  "https://<MCPRAM_HOST>/sas-ram-mcp" \
  --header "Content-Type: application/json" \
  --data '{}'
```

**Resultado esperado**:

- HTTP `401 Unauthorized` com cabeçalho `WWW-Authenticate` referenciando Protected Resource Metadata.

Em seguida, conecte um cliente MCP (consulte [03 — Configuração do Google Antigravity](03-antigravity.md) Opção B ou [06 — Configuração do Visual Studio Code](06-vscode.md)), conclua o login OAuth, execute `ram_status` (`Status: ok`, `API version: 1`) e confirme `16` ferramentas padrão.

Após validar a conectividade básica, aplique os manifestos preparados de `NetworkPolicy` (`kubectl -n "<NAMESPACE>" apply --dry-run=server -f <networkpolicy.yaml>` e depois `apply`) e execute `ram_status` novamente para confirmar que o tráfego continua funcionando.

## 18. Rollback

Se uma alteração de implantação causar regressão, faça rollback com segurança **preservando** o PVC de estado OAuth (`sas-ram-mcp-oauth-state`) e o `Secret/sas-ram-mcp-secrets` para manter intactas as sessões ativas dos usuários:

1. Valide o snapshot anterior (`ConfigMap`, `Deployment` com o digest imutável `@sha256:` anterior e `HTTPProxy`) com dry-run no servidor:

```bash
kubectl -n "<NAMESPACE>" apply --dry-run=server -f /tmp/mcpram-snapshot/configmap.yaml
kubectl -n "<NAMESPACE>" apply --dry-run=server -f /tmp/mcpram-snapshot/deployment.yaml
kubectl -n "<NAMESPACE>" apply --dry-run=server -f /tmp/mcpram-snapshot/httpproxy.yaml
```

2. Aplique o snapshot anterior:

```bash
kubectl -n "<NAMESPACE>" apply -f /tmp/mcpram-snapshot/configmap.yaml
kubectl -n "<NAMESPACE>" apply -f /tmp/mcpram-snapshot/deployment.yaml
kubectl -n "<NAMESPACE>" apply -f /tmp/mcpram-snapshot/httpproxy.yaml
```

3. Acompanhe o rollout do rollback e revalide sondas, metadados OAuth e `ram_status`:

```bash
kubectl -n "<NAMESPACE>" rollout status deployment/sas-ram-mcp --timeout=180s
```

> **Aviso**: Nunca exclua `PersistentVolumeClaim/sas-ram-mcp-oauth-state` nem rotacione `SAS_RAM_MCP_JWT_SIGNING_KEY` durante um rollback comum. Só redefina o estado OAuth deliberadamente ao recuperar de corrupção de estado ou durante uma rotação planejada de chave de segurança.
