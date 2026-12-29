# 01 — Installation

- **Language**: English
- **Canonical source**: Yes
- **Translation key**: `guide-01-installation`
- **Applies to**: MCPRAM v1.0
- **SAS RAM API**: v1
- **Validated SAS Viya baseline**: 2026.11
- **Last reviewed**: 2026-12-29

This guide helps a first-time user install MCPRAM (`sas-ram-mcp`) on a workstation and verify that the command-line tools work before configuring credentials or an MCP client.

## 1. What You Are Installing

You are installing **MCPRAM** (`sas-ram-mcp`), a Python application that acts as a **Model Context Protocol (MCP)** server for **SAS Retrieval Agent Manager (SAS RAM)** API `v1`.

In plain terms:

- An **MCP client** (such as Google Antigravity or Visual Studio Code) sends structured tool requests.
- **MCPRAM** validates those requests, enforces safety limits, calls SAS RAM over HTTPS, and returns bounded results.
- By default, MCPRAM exposes `16` read-only and query tools (`WRITE` tools are disabled by default, and `DESTRUCTIVE` tools are not shipped in v1.0).

If you prefer running the published immutable GHCR container image with Docker instead of installing Python locally, see [docs/quickstart/01-local-stdio.md](../../quickstart/01-local-stdio.md).

## 2. Before You Start

Confirm you have:

- Access to a terminal (Linux, macOS, or Windows Subsystem for Linux).
- The Git repository URL (`<MCPRAM_REPOSITORY_URL>`, public default `https://github.com/idsiaducki/sas-ram-mcp.git`) from your engineering team, internal Git server, or official release channel.
- Network access to install Python packages (or your organization's internal Python package mirror).
- The HTTPS URL of your SAS Viya environment (`<VIYA_URL>`, example: `https://viya.example.com`) for the next guide.

## 3. Required Software

MCPRAM requires:

- **Python `>=3.12`** (verified in `pyproject.toml`; Python 3.12, 3.13, and 3.14 are supported).
- **Git** (to clone the MCPRAM repository).
- **`venv` module** (included with standard Python 3.12+ installations; on Debian/Ubuntu Linux you may need the `python3-venv` system package).

Check your Python and Git versions first:

```bash
python3 --version
git --version
```

**Expected result**:

- `python3 --version` prints `Python 3.12.x` or newer (for example, `Python 3.12.8`).
- `git --version` prints a Git version string (for example, `git version 2.43.0`).

**If this fails**:

- If `python3` is not found or is older than `3.12`, install Python `3.12` or newer from your operating system package manager or [python.org](https://www.python.org/downloads/) before continuing.
- If `git` is not found, install Git from your operating system package manager.

## 4. Get MCPRAM Source

Clone the repository into a local folder and enter it:

```bash
git clone https://github.com/idsiaducki/sas-ram-mcp.git MCPRAM
cd MCPRAM
```

**Expected result**:

- Git clones the repository into the `MCPRAM` directory and your shell prompt is inside `MCPRAM`.
- Running `ls pyproject.toml` prints `pyproject.toml`.

**If this fails**:

- Confirm you have read access to `https://github.com/idsiaducki/sas-ram-mcp.git` and that your Git network settings are configured.
- If you are behind a corporate proxy, verify your `HTTPS_PROXY` and trusted CA certificate settings rather than disabling TLS verification.

## 5. Create a Python Virtual Environment

A **Python virtual environment** (`.venv`) is an isolated folder that holds MCPRAM's Python dependencies without modifying your system Python installation.

Create and activate the virtual environment inside the `MCPRAM` directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Expected result**:

- A `.venv` directory is created inside `MCPRAM`.
- Your terminal prompt shows `(.venv)` at the beginning.
- Running `which python` prints a path ending in `MCPRAM/.venv/bin/python`.

**If this fails**:

- On Debian or Ubuntu Linux, if `python3 -m venv .venv` fails with a message about `ensurepip`, install `python3-venv` using your OS package manager, remove the partial `.venv` folder, and run the command again.
- If you are using Windows PowerShell outside WSL, activate with `.venv\Scripts\Activate.ps1` instead of `source .venv/bin/activate`.

## 6. Install Dependencies

Install MCPRAM in editable mode using the repository-supported command from `README.md`:

```bash
pip install -e ".[dev]"
```

If you only need the runtime server without development and test tools (`pytest`, `ruff`, `mypy`), you can install the base package:

```bash
pip install -e .
```

**Expected result**:

- `pip` resolves dependencies from `pyproject.toml` (`fastmcp`, `httpx`, `pydantic`, `pydantic-settings`, and dev tools if `.[dev]` was used) and finishes with `Successfully installed ... sas-ram-mcp-...`.

**If this fails**:

- If `pip` fails with a TLS certificate error on a corporate network, configure your organization's trusted CA bundle (`PIP_CERT=/path/to/ca-bundle.crt`). Never disable TLS verification.
- If `pip` reports that the Python version is unsupported, verify `.venv/bin/python --version` is `>=3.12`.

## 7. Verify Installation

Verify that the MCPRAM CLI entrypoints are installed inside `.venv`:

```bash
.venv/bin/sas-ram-mcp --version
.venv/bin/sas-ram-mcp --help
.venv/bin/sas-ram-mcp-login --help
```

**Expected result**:

- `.venv/bin/sas-ram-mcp --version` prints `sas-ram-mcp 0.1.0` (or the current installed version).
- `.venv/bin/sas-ram-mcp --help` lists `--transport {stdio,streamable-http}`, `--host`, `--port`, `--path`, and `--version`.
- `.venv/bin/sas-ram-mcp-login --help` lists `--endpoint`, `--client-id`, `--no-browser`, `--status`, and `--json`.

**If this fails**:

- Confirm you are inside the `MCPRAM` directory and that step 6 completed without errors.
- You can also test module invocation directly with `.venv/bin/python -m sas_ram_mcp --version`.

## 8. Understand Credentials Before Configuring Them

Before you move to the next guide, keep these security rules in mind:

- **Never commit credentials or `.env` files** to Git.
- **Never store long-lived bearer tokens** in shell startup files (such as `~/.bashrc` or `~/.zshrc`) or pass raw tokens in commands that stay in shell history.
- **Never disable TLS certificate verification**: keep `SAS_RAM_VERIFY_SSL=true`. If your SAS Viya server uses an enterprise Certificate Authority (CA), use `SAS_RAM_CA_BUNDLE` instead.
- **Prefer interactive login** (`sas-ram-mcp-login`) for local workstation use. It writes an owner-only (`0600`) cache file at `~/.sas-ram-mcp/credentials.json`.

## 9. Next Step

- **Workstation user (Journey A)**: continue to [02 — Local `stdio` Setup](02-local-stdio.md).
- **Platform administrator (Journey B)**: continue to [04 — Remote Streamable HTTP Architecture](04-remote-http.md).
