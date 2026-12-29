# 01 — Instalação

- **Language**: Português (Brasil)
- **Locale**: `pt-BR`
- **Canonical source**: No
- **Canonical file**: [`../en/01-installation.md`](../en/01-installation.md)
- **Translation key**: `guide-01-installation`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-29

Este guia ajuda um usuário iniciante a instalar o MCPRAM (`sas-ram-mcp`) em uma estação de trabalho e verificar se as ferramentas de linha de comando funcionam antes de configurar credenciais ou um cliente MCP.

## 1. O que você está instalando

Você está instalando o **MCPRAM** (`sas-ram-mcp`), uma aplicação Python que atua como um servidor **Model Context Protocol (MCP)** para o **SAS Retrieval Agent Manager (SAS RAM)** API `v1`.

Em termos diretos:

- Um **cliente MCP** (como Google Antigravity ou Visual Studio Code) envia solicitações estruturadas de ferramentas.
- O **MCPRAM** valida essas solicitações, aplica limites de segurança, chama o SAS RAM via HTTPS e retorna resultados limitados.
- Por padrão, o MCPRAM expõe `16` ferramentas somente leitura e de consulta (ferramentas `WRITE` vêm desabilitadas por padrão e ferramentas `DESTRUCTIVE` não são distribuídas na v1.0).

Se preferir executar a imagem de contêiner imutável publicada no GHCR com Docker em vez de instalar o Python localmente, consulte [docs/quickstart/01-local-stdio.md](../../quickstart/01-local-stdio.md).

## 2. Antes de começar

Confirme que você possui:

- Acesso a um terminal (Linux, macOS ou Windows Subsystem for Linux).
- A URL do repositório Git (`<MCPRAM_REPOSITORY_URL>`, padrão público `https://github.com/idsiaducki/sas-ram-mcp.git`) fornecida pela sua equipe de engenharia, servidor Git interno ou canal oficial de distribuição.
- Acesso de rede para instalar pacotes Python (ou o espelho interno de pacotes Python da sua organização).
- A URL HTTPS do seu ambiente SAS Viya (`<VIYA_URL>`, exemplo: `https://viya.example.com`) para o próximo guia.

## 3. Software necessário

O MCPRAM exige:

- **Python `>=3.12`** (verificado em `pyproject.toml`; há suporte para Python 3.12, 3.13 e 3.14).
- **Git** (para clonar o repositório do MCPRAM).
- **Módulo `venv`** (incluído nas instalações padrão do Python 3.12+; em Linux Debian/Ubuntu pode ser necessário o pacote de sistema `python3-venv`).

Verifique primeiro as versões de Python e Git:

```bash
python3 --version
git --version
```

**Resultado esperado**:

- `python3 --version` exibe `Python 3.12.x` ou superior (por exemplo, `Python 3.12.8`).
- `git --version` exibe uma versão do Git (por exemplo, `git version 2.43.0`).

**Se isso falhar**:

- Se `python3` não for encontrado ou for anterior à versão `3.12`, instale o Python `3.12` ou superior pelo gerenciador de pacotes do seu sistema operacional ou em [python.org](https://www.python.org/downloads/) antes de continuar.
- Se `git` não for encontrado, instale o Git pelo gerenciador de pacotes do seu sistema operacional.

## 4. Obter o código-fonte do MCPRAM

Clone o repositório em uma pasta local e entre nela:

```bash
git clone https://github.com/idsiaducki/sas-ram-mcp.git MCPRAM
cd MCPRAM
```

**Resultado esperado**:

- O Git clona o repositório no diretório `MCPRAM` e o prompt do shell fica dentro de `MCPRAM`.
- Executar `ls pyproject.toml` imprime `pyproject.toml`.

**Se isso falhar**:

- Confirme que você tem permissão de leitura em `https://github.com/idsiaducki/sas-ram-mcp.git` e que suas configurações de rede Git estão configuradas.
- Se você estiver atrás de um proxy corporativo, verifique as configurações de `HTTPS_PROXY` e do pacote de certificados CA confiáveis, em vez de desabilitar a verificação TLS.

## 5. Criar um ambiente virtual Python

Um **ambiente virtual Python** (`.venv`) é uma pasta isolada que armazena as dependências Python do MCPRAM sem modificar a instalação Python do sistema.

Crie e ative o ambiente virtual dentro do diretório `MCPRAM`:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Resultado esperado**:

- Um diretório `.venv` é criado dentro de `MCPRAM`.
- O prompt do terminal passa a exibir `(.venv)` no início.
- Executar `which python` imprime um caminho terminado em `MCPRAM/.venv/bin/python`.

**Se isso falhar**:

- Em Linux Debian ou Ubuntu, se `python3 -m venv .venv` falhar com uma mensagem sobre `ensurepip`, instale `python3-venv` pelo gerenciador de pacotes do sistema, remova a pasta `.venv` parcial e execute o comando novamente.
- Se você estiver usando Windows PowerShell fora do WSL, ative com `.venv\Scripts\Activate.ps1` em vez de `source .venv/bin/activate`.

## 6. Instalar dependências

Instale o MCPRAM em modo editável usando o comando suportado pelo repositório em `README.md`:

```bash
pip install -e ".[dev]"
```

Se você precisa apenas do servidor em tempo de execução sem ferramentas de desenvolvimento e teste (`pytest`, `ruff`, `mypy`), você pode instalar o pacote base:

```bash
pip install -e .
```

**Resultado esperado**:

- O `pip` resolve as dependências de `pyproject.toml` (`fastmcp`, `httpx`, `pydantic`, `pydantic-settings` e ferramentas de desenvolvimento se `.[dev]` foi usado) e finaliza com `Successfully installed ... sas-ram-mcp-...`.

**Se isso falhar**:

- Se o `pip` falhar com erro de certificado TLS em uma rede corporativa, configure o pacote de CA confiável da sua organização (`PIP_CERT=/path/to/ca-bundle.crt`). Nunca desabilite a verificação TLS.
- Se o `pip` informar que a versão do Python não é suportada, confirme que `.venv/bin/python --version` é `>=3.12`.

## 7. Verificar a instalação

Verifique se os pontos de entrada de linha de comando do MCPRAM estão instalados dentro de `.venv`:

```bash
.venv/bin/sas-ram-mcp --version
.venv/bin/sas-ram-mcp --help
.venv/bin/sas-ram-mcp-login --help
```

**Resultado esperado**:

- `.venv/bin/sas-ram-mcp --version` imprime `sas-ram-mcp 0.1.0` (ou a versão instalada atual).
- `.venv/bin/sas-ram-mcp --help` lista `--transport {stdio,streamable-http}`, `--host`, `--port`, `--path` e `--version`.
- `.venv/bin/sas-ram-mcp-login --help` lista `--endpoint`, `--client-id`, `--no-browser`, `--status` e `--json`.

**Se isso falhar**:

- Confirme que você está dentro do diretório `MCPRAM` e que o passo 6 terminou sem erros.
- Você também pode testar a chamada por módulo diretamente com `.venv/bin/python -m sas_ram_mcp --version`.

## 8. Entender credenciais antes de configurá-las

Antes de avançar para o próximo guia, mantenha estas regras de segurança em mente:

- **Nunca faça commit de credenciais ou arquivos `.env`** no Git.
- **Nunca armazene tokens bearer de longa duração** em arquivos de inicialização do shell (como `~/.bashrc` ou `~/.zshrc`) nem passe tokens brutos em comandos que permaneçam no histórico do shell.
- **Nunca desabilite a verificação de certificado TLS**: mantenha `SAS_RAM_VERIFY_SSL=true`. Se o servidor SAS Viya usar uma Autoridade Certificadora (CA) corporativa, use `SAS_RAM_CA_BUNDLE`.
- **Prefira o login interativo** (`sas-ram-mcp-login`) para uso local em estação de trabalho. Ele grava um arquivo de cache exclusivo do proprietário (`0600`) em `~/.sas-ram-mcp/credentials.json`.

## 9. Próximo passo

- **Usuário de estação de trabalho (Jornada A)**: continue em [02 — Configuração local `stdio`](02-local-stdio.md).
- **Administrador de plataforma (Jornada B)**: continue em [04 — Arquitetura Streamable HTTP remota](04-remote-http.md).
