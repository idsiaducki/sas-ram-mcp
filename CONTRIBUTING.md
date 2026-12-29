# Contributing

Maintainers are accepting patches and contributions to this project.
Please note the following contribution guidelines.

## Contributor License Agreement

Contributions to this project must be accompanied by a signed [Contributor Agreement](ContributorAgreement.txt).
You (or your employer) retain the copyright to your contribution.
This simply permits the project maintainers to use and redistribute your contributions as part of the project.

## Code Reviews and Contribution Workflow

All submissions, including submissions by project members, require review before merge.
GitHub pull requests are used for this purpose.
Consult [GitHub Help](https://help.github.com/articles/about-pull-requests/) for more information about using pull requests.

- Use a fork or an approved working branch for your changes.
- Keep pull requests focused on a single logical change with a clear description of the motivation and verification performed.
- Wait for required automated checks and maintainer review before merging.

## Developer Certificate of Origin (DCO) Sign-Off

Every commit must comply with the Developer's Certificate of Origin 1.1 in [ContributorAgreement.txt](ContributorAgreement.txt) and include a `Signed-off-by` trailer using your real name and email address:

```bash
git commit -s -m "your concise commit subject"
```

Note that lowercase `-s` (`--signoff`) adds the DCO `Signed-off-by` trailer required by [ContributorAgreement.txt](ContributorAgreement.txt), whereas uppercase `-S` (`--gpg-sign`) cryptographically signs the commit object. Cryptographic signing does not replace `git commit -s`.

## Generative-AI Disclosure

Contributors must follow the exact generative-AI disclosure requirements in [ContributorAgreement.txt](ContributorAgreement.txt) (Version 1.2).
When artificial intelligence tools are used to develop a contribution, explain in your commit message or pull request comments which part(s) came from the tool and include the documented trailer convention from [ContributorAgreement.txt](ContributorAgreement.txt):

- `Generated-by: <Assistant Name>` when a generative AI tool created the entire contribution; or
- `Assisted-by: <Assistant Name>` when a generative AI tool assisted in creating the contribution.

Do not invent alternative trailer names or supersede the terms in [ContributorAgreement.txt](ContributorAgreement.txt).

## Local Development Setup

`sas-ram-mcp` requires Python `>=3.12` (see `pyproject.toml`).

Create a local virtual environment and install the hash-locked runtime dependencies, the package in editable mode, and development tools:

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes --no-deps -r requirements.lock
.venv/bin/pip install --no-deps -e .
.venv/bin/pip install -e ".[dev]"
```

## Required Validation Before Pull Request

Run all required checks locally before opening or updating a pull request:

```bash
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy src
.venv/bin/pytest -q
.venv/bin/python scripts/generate_openapi_coverage.py --check
git diff --check
```

> **Note**: `scripts/generate_openapi_coverage.py --check` requires a verified local copy of `spec/SASRetrievalAgentManager-v1-openapi.yml` bootstrapped per [spec/README.md](spec/README.md). Without it, `pytest` skips OpenAPI-spec contract checks cleanly while `generate_openapi_coverage.py --check` exits with a precondition error.

## Behavioral Changes

- Add or update unit and contract tests for every behavioral change.
- Keep expected MCP tool-surface assertions non-circular so unintended tool registration or risk-gate changes fail tests explicitly.
- Before changing SAS Retrieval Agent Manager API coverage, ensure the official SAS RAM OpenAPI contract is bootstrapped locally and matches the repository-pinned SHA-256 (see [spec/README.md](spec/README.md)), then regenerate and verify the coverage matrix (`scripts/generate_openapi_coverage.py --check`).

## Security-Sensitive Changes

Changes affecting any of the following areas require explicit security review before merge:

- Bearer-token handling and request-scoped credential isolation;
- OAuth, `OAuthProxy`, and Client ID Metadata Documents (CIMD);
- SSRF protections and outbound egress controls;
- `WRITE` risk gates (`SAS_RAM_MCP_ENABLE_WRITE`) and call-time policy enforcement;
- In-call file uploads (`ram_upload_source_file`) and size/type bounds;
- Logging, error masking, and redaction filters;
- Persistent encrypted OAuth state and startup storage checks;
- Kubernetes `NetworkPolicy` and container security contexts;
- Any `DESTRUCTIVE` or `ADMIN_OR_UNSUPPORTED` operations.

## Secret Hygiene

Never commit or paste any of the following into code, test fixtures, examples, logs, screenshots, commit messages, or pull request descriptions:

- Access tokens, bearer tokens, or refresh tokens;
- Passwords or client secrets;
- OAuth authorization codes or PKCE verifiers;
- Private keys or JWT signing keys;
- Customer data or sensitive prompts/answers;
- Internal hostnames, private IP addresses, or real environment identifiers.

Use synthetic, clearly non-production placeholders (such as `example.com` or `example.invalid`) in documentation and tests.

## Scope and Release Discipline

- `DESTRUCTIVE` operations are outside v1.0 scope and must not be exposed.
- Do not implement undocumented SAS Retrieval Agent Manager API behavior by guessing (for example, unverified query filter grammars).
- Proposed API or tool coverage requires authoritative OpenAPI specification or vendor documentation evidence.

## Contributor Resources

- [Contributor Agreement](ContributorAgreement.txt)
- [Security Policy](SECURITY.md)
- [Threat Model](docs/threat-model.md)
- [MCP Tool Catalog](docs/tool-catalog.md)
- [OpenAPI Coverage Matrix](docs/openapi-coverage.md)
