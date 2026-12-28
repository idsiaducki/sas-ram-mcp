# Security Policy

Project maintainers and community contributors take security issues seriously.
Efforts to disclose potential issues responsibly are appreciated, and viable contributions will be acknowledged.
To aid investigation of any reported vulnerabilities, please follow the [Reporting a Vulnerability](#reporting-a-vulnerability) guidelines when submitting your findings.

## Supported Versions

| Version | Supported |
| --- | --- |
| Pre-1.0 releases / development snapshots | Not covered by a formal public support promise |
| `v1.0.x` | Support policy becomes effective upon public `v1.0` release |

## Reporting a Vulnerability

To report a suspected security issue, use GitHub Private Vulnerability Reporting rather than opening a public issue:

1. Open the repository **Security** tab.
2. Select **Report a vulnerability**.

Do **not** open a public GitHub Issue, Pull Request, or Discussion for undisclosed vulnerabilities, exploit details, credentials, or sensitive payloads.

When submitting a report, please include as much of the following information as possible:

- Your name and affiliation (if voluntarily provided)
- Affected version or build
- Vulnerability description and potential impact
- Steps to reproduce the issue (using sanitized placeholders rather than real credentials or production data)
- Current public knowledge of the vulnerability (for example, a related CVE or security advisory), if known

## Technical Security Architecture

For technical trust boundaries, threat analysis, and implemented security controls (including fail-closed TLS verification via `SAS_RAM_VERIFY_SSL=true`, authentication modes, risk gates, redaction, container posture, and network policies), see [docs/threat-model.md](docs/threat-model.md). That document describes technical boundaries and controls and is separate from the vulnerability-reporting process above.
