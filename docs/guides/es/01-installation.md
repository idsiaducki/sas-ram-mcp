# 01 — Instalación

- **Language**: Español
- **Locale**: `es`
- **Canonical source**: No
- **Canonical file**: [`../en/01-installation.md`](../en/01-installation.md)
- **Translation key**: `guide-01-installation`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Translation synchronized**: 2026-12-29

Esta guía ayuda a un usuario principiante a instalar MCPRAM (`sas-ram-mcp`) en una estación de trabajo y verificar que las herramientas de línea de comandos funcionen antes de configurar credenciales o un cliente MCP.

## 1. Qué está instalando

Está instalando **MCPRAM** (`sas-ram-mcp`), una aplicación Python que actúa como servidor **Model Context Protocol (MCP)** para **SAS Retrieval Agent Manager (SAS RAM)** API `v1`.

En términos directos:

- Un **cliente MCP** (como Google Antigravity o Visual Studio Code) envía solicitudes estructuradas de herramientas.
- **MCPRAM** valida esas solicitudes, aplica límites de seguridad, llama a SAS RAM sobre HTTPS y devuelve resultados acotados.
- De forma predeterminada, MCPRAM expone `16` herramientas de solo lectura y consulta (las herramientas `WRITE` están deshabilitadas de forma predeterminada y las herramientas `DESTRUCTIVE` no se incluyen en la v1.0).

Si prefiere ejecutar la imagen de contenedor inmutable publicada en GHCR con Docker en lugar de instalar Python localmente, consulte [docs/quickstart/01-local-stdio.md](../../quickstart/01-local-stdio.md).

## 2. Antes de comenzar

Confirme que cuenta con:

- Acceso a una terminal (Linux, macOS o Windows Subsystem for Linux).
- La URL del repositorio Git (`<MCPRAM_REPOSITORY_URL>`, predeterminada pública `https://github.com/idsiaducki/sas-ram-mcp.git`) proporcionada por su equipo de ingeniería, servidor Git interno o canal oficial de distribución.
- Acceso de red para instalar paquetes Python (o el espejo interno de paquetes Python de su organización).
- La URL HTTPS de su entorno SAS Viya (`<VIYA_URL>`, ejemplo: `https://viya.example.com`) para la siguiente guía.

## 3. Software necesario

MCPRAM requiere:

- **Python `>=3.12`** (verificado en `pyproject.toml`; compatible con Python 3.12, 3.13 y 3.14).
- **Git** (para clonar el repositorio de MCPRAM).
- **Módulo `venv`** (incluido en instalaciones estándar de Python 3.12+; en Linux Debian/Ubuntu puede necesitar el paquete de sistema `python3-venv`).

Verifique primero las versiones de Python y Git:

```bash
python3 --version
git --version
```

**Resultado esperado**:

- `python3 --version` imprime `Python 3.12.x` o superior (por ejemplo, `Python 3.12.8`).
- `git --version` imprime una cadena de versión de Git (por ejemplo, `git version 2.43.0`).

**Si esto falla**:

- Si `python3` no se encuentra o es anterior a `3.12`, instale Python `3.12` o superior desde el gestor de paquetes de su sistema operativo o desde [python.org](https://www.python.org/downloads/) antes de continuar.
- Si `git` no se encuentra, instale Git desde el gestor de paquetes de su sistema operativo.

## 4. Obtener el código fuente de MCPRAM

Clone el repositorio en una carpeta local e ingrese en ella:

```bash
git clone https://github.com/idsiaducki/sas-ram-mcp.git MCPRAM
cd MCPRAM
```

**Resultado esperado**:

- Git clona el repositorio en el directorio `MCPRAM` y su terminal queda dentro de `MCPRAM`.
- Ejecutar `ls pyproject.toml` imprime `pyproject.toml`.

**Si esto falla**:

- Confirme que tiene permiso de lectura en `https://github.com/idsiaducki/sas-ram-mcp.git` y que sus ajustes de red Git están configurados.
- Si está detrás de un proxy corporativo, verifique sus ajustes de `HTTPS_PROXY` y certificados CA confiables en lugar de deshabilitar la verificación TLS.

## 5. Crear un entorno virtual Python

Un **entorno virtual Python** (`.venv`) es una carpeta aislada que contiene las dependencias Python de MCPRAM sin modificar la instalación Python del sistema.

Cree y active el entorno virtual dentro del directorio `MCPRAM`:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Resultado esperado**:

- Se crea un directorio `.venv` dentro de `MCPRAM`.
- El prompt de la terminal muestra `(.venv)` al inicio.
- Ejecutar `which python` imprime una ruta que termina en `MCPRAM/.venv/bin/python`.

**Si esto falla**:

- En Linux Debian o Ubuntu, si `python3 -m venv .venv` falla con un mensaje sobre `ensurepip`, instale `python3-venv` mediante el gestor de paquetes de su sistema operativo, elimine la carpeta `.venv` parcial y ejecute el comando nuevamente.
- Si utiliza Windows PowerShell fuera de WSL, active con `.venv\Scripts\Activate.ps1` en lugar de `source .venv/bin/activate`.

## 6. Instalar dependencias

Instale MCPRAM en modo editable usando el comando soportado por el repositorio en `README.md`:

```bash
pip install -e ".[dev]"
```

Si solo necesita el servidor en tiempo de ejecución sin herramientas de desarrollo y pruebas (`pytest`, `ruff`, `mypy`), puede instalar el paquete base:

```bash
pip install -e .
```

**Resultado esperado**:

- `pip` resuelve las dependencias de `pyproject.toml` (`fastmcp`, `httpx`, `pydantic`, `pydantic-settings` y herramientas de desarrollo si utilizó `.[dev]`) y finaliza con `Successfully installed ... sas-ram-mcp-...`.

**Si esto falla**:

- Si `pip` falla con un error de certificado TLS en una red corporativa, configure el paquete CA confiable de su organización (`PIP_CERT=/path/to/ca-bundle.crt`). Nunca deshabilite la verificación TLS.
- Si `pip` informa que la versión de Python no es compatible, verifique que `.venv/bin/python --version` sea `>=3.12`.

## 7. Verificar la instalación

Verifique que los puntos de entrada CLI de MCPRAM estén instalados dentro de `.venv`:

```bash
.venv/bin/sas-ram-mcp --version
.venv/bin/sas-ram-mcp --help
.venv/bin/sas-ram-mcp-login --help
```

**Resultado esperado**:

- `.venv/bin/sas-ram-mcp --version` imprime `sas-ram-mcp 1.0.1` (o la versión instalada actual).
- `.venv/bin/sas-ram-mcp --help` lista `--transport {stdio,streamable-http}`, `--host`, `--port`, `--path` y `--version`.
- `.venv/bin/sas-ram-mcp-login --help` lista `--endpoint`, `--client-id`, `--no-browser`, `--status` y `--json`.

**Si esto falla**:

- Confirme que se encuentra dentro del directorio `MCPRAM` y que el paso 6 finalizó sin errores.
- También puede probar la ejecución directa del módulo con `.venv/bin/python -m sas_ram_mcp --version`.

## 8. Comprender las credenciales antes de configurarlas

Antes de pasar a la siguiente guía, tenga presentes estas reglas de seguridad:

- **Nunca haga commit de credenciales ni archivos `.env`** en Git.
- **Nunca almacene tokens bearer de larga duración** en archivos de inicio de shell (como `~/.bashrc` o `~/.zshrc`) ni pase tokens sin cifrar en comandos que queden en el historial del shell.
- **Nunca deshabilite la verificación de certificados TLS**: mantenga `SAS_RAM_VERIFY_SSL=true`. Si su servidor SAS Viya utiliza una Autoridad Certificadora (CA) corporativa, utilice `SAS_RAM_CA_BUNDLE`.
- **Prefiera el inicio de sesión interactivo** (`sas-ram-mcp-login`) para uso local en estación de trabajo. Escribe un archivo de caché exclusivo del propietario (`0600`) en `~/.sas-ram-mcp/credentials.json`.

## 9. Siguiente paso

- **Usuario de estación de trabajo (Recorrido A)**: continúe con [02 — Configuración local `stdio`](02-local-stdio.md).
- **Administrador de plataforma (Recorrido B)**: continúe con [04 — Arquitectura Streamable HTTP remota](04-remote-http.md).
