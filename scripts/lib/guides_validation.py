"""Reusable pure validation helpers for MCPRAM multilingual installation guides."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - pyyaml is installed in dev venv
    yaml = None  # type: ignore[assignment]

LOCALES: tuple[str, ...] = ("en", "pt-BR", "es")
TRANSLATED_LOCALES: tuple[str, ...] = ("pt-BR", "es")

GUIDE_FILENAMES: tuple[str, ...] = (
    "README.md",
    "01-installation.md",
    "02-local-stdio.md",
    "03-antigravity.md",
    "04-remote-http.md",
    "05-kubernetes.md",
    "06-vscode.md",
    "07-troubleshooting.md",
)

# Zero allowlisted code-block divergences: all fenced code blocks across EN, pt-BR, and es
# must remain byte-for-byte identical.
ALLOWLISTED_CODE_DIVERGENCES: frozenset[tuple[str, str, int]] = frozenset()

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
CODE_BLOCK_RE = re.compile(r"```(?P<lang>[a-zA-Z0-9_-]*)\n(?P<body>.*?)```", re.DOTALL)
HEADING_RE = re.compile(r"^(#{1,6})\s+", re.MULTILINE)
CALLOUT_RE = re.compile(r"^>\s+\*\*([^*]+)\*\*:", re.MULTILINE)
ENV_VAR_RE = re.compile(r"\b(?:SAS|FASTMCP)_[A-Z0-9_]+\b")
TOOL_NAME_RE = re.compile(r"\bram_[a-z0-9_]+\b")
URL_RE = re.compile(r"https?://[^\s)`\">]+")
RISK_CLASS_RE = re.compile(r"\b(?:READ_ONLY|EXECUTION|WRITE|DESTRUCTIVE)\b")
EVIDENCE_LABEL_RE = re.compile(
    r"LIVE-VALIDATED-CONDITIONAL|LIVE-VALIDATED|"
    r"DESIGN-COMPATIBLE / LIVE-VALIDATION-PENDING|"
    r"BLOCKED_PENDING_LIVE_VALIDATION|UNVERIFIED"
)
KEY_PATHS: tuple[str, ...] = ("/ram-mcp", "/sas-ram-mcp", "/health/live", "/health/ready")
KEY_VERSIONS: tuple[str, ...] = ("2026.11", "0.17.1", "v1")

# Narrowly scoped allowlist of officially published immutable MCPRAM container image references.
# Arbitrary real SHA-256 digests, other registries/repositories, and mutable tags remain forbidden.
APPROVED_PUBLISHED_IMAGE_REFS: frozenset[str] = frozenset(
    {
        "ghcr.io/idsiaducki/sas-ram-mcp@sha256:"
        "068267626326da3f5653606e5d41c8f1e90d572c80df852ed0dd2de57e29e184",
    }
)

REAL_SHA256_TOKEN_RE = re.compile(
    r"(?:[A-Za-z0-9._:/@-]*@sha256:[0-9a-fA-F]{64}[A-Za-z0-9_/-]*|"
    r"(?<![A-Za-z0-9._:/@-])(?:sha256:)?[0-9a-fA-F]{64}(?![A-Za-z0-9_/-]))"
)

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SAS_RAM_VERIFY_SSL=false", re.compile(r"SAS_RAM_VERIFY_SSL\s*=\s*false", re.IGNORECASE)),
    ("curl -k", re.compile(r"\bcurl\b[^\n]*\s(-k|--insecure)\b")),
    ("--no-check-certificate", re.compile(r"--no-check-certificate")),
    ("hardcoded JWT", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("private key", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    (
        "mutable GHCR image tag",
        re.compile(r"(?<![A-Za-z0-9._/-])ghcr\.io/idsiaducki/sas-ram-mcp:[A-Za-z0-9_.-]+"),
    ),
)


@dataclass(frozen=True)
class ValidationResult:
    """Deterministic outcome from validating a canonical MCPRAM guides tree."""

    ok: bool
    errors: tuple[str, ...]
    file_count: int


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def iter_guide_files(guides_root: Path) -> list[Path]:
    """Return the deterministic ordered list of all 25 canonical guide files."""
    files = [guides_root / "README.md"]
    for locale in LOCALES:
        for name in GUIDE_FILENAMES:
            files.append(guides_root / locale / name)
    return files


def extract_code_blocks(text: str) -> list[tuple[str, str]]:
    """Extract fenced Markdown code blocks as ``(language, body)`` pairs."""
    return [
        (m.group("lang").strip().lower(), m.group("body")) for m in CODE_BLOCK_RE.finditer(text)
    ]


def extract_heading_levels(text: str) -> list[int]:
    """Extract ordered Markdown heading levels outside fenced code blocks."""
    stripped = CODE_BLOCK_RE.sub("", text)
    return [len(m.group(1)) for m in HEADING_RE.finditer(stripped)]


def extract_callout_count(text: str) -> int:
    """Count bold blockquote callout/warning blocks (``> **Label**:``)."""
    return len(CALLOUT_RE.findall(text))


def extract_translation_key(text: str) -> str | None:
    """Extract the stable ``Translation key`` value from a guide's metadata block."""
    match = re.search(r"Translation key\*\*:\s*`([^`]+)`", text)
    return match.group(1) if match is not None else None


def extract_relative_links(text: str) -> list[str]:
    """Extract relative Markdown link targets (excluding external URLs and in-page anchors)."""
    targets: list[str] = []
    for raw_target in LINK_RE.findall(text):
        target = raw_target.strip()
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        targets.append(target)
    return targets


def extract_technical_tokens(text: str) -> dict[str, set[str]]:
    """Extract language-invariant technical tokens for cross-locale parity checks."""
    return {
        "env_vars": set(ENV_VAR_RE.findall(text)),
        "tools": set(TOOL_NAME_RE.findall(text)),
        "urls": set(URL_RE.findall(text)),
        "risk_classes": set(RISK_CLASS_RE.findall(text)),
        "evidence_labels": set(EVIDENCE_LABEL_RE.findall(text)),
        "paths": {p for p in KEY_PATHS if p in text},
        "versions": {v for v in KEY_VERSIONS if v in text},
    }


def check_file_set_parity(guides_root: Path) -> list[str]:
    """Verify hub README and exact 8-file parity across ``en``, ``pt-BR``, and ``es``."""
    errors: list[str] = []
    hub = guides_root / "README.md"
    if not hub.is_file():
        errors.append(f"Missing hub file: {hub}")
    expected_set = set(GUIDE_FILENAMES)
    for locale in LOCALES:
        locale_dir = guides_root / locale
        if not locale_dir.is_dir():
            errors.append(f"Missing locale directory: {locale}")
            continue
        actual_set = {p.name for p in locale_dir.iterdir() if p.is_file()}
        if actual_set != expected_set:
            errors.append(
                f"File-set mismatch for {locale}: expected {sorted(expected_set)}, "
                f"got {sorted(actual_set)}"
            )
    return errors


def check_metadata_and_translation_keys(guides_root: Path) -> list[str]:
    """Verify canonical English and translated metadata fields and key equality."""
    errors: list[str] = []
    en_keys: dict[str, str] = {}
    for name in GUIDE_FILENAMES:
        en_path = guides_root / "en" / name
        if not en_path.is_file():
            errors.append(f"Missing canonical file: en/{name}")
            continue
        en_text = _read(en_path)
        if "Language**: English" not in en_text:
            errors.append(f"Missing English Language metadata in en/{name}")
        if "Canonical source**: Yes" not in en_text:
            errors.append(f"Missing Canonical source Yes in en/{name}")
        if "SAS RAM API**: v1" not in en_text:
            errors.append(f"Missing SAS RAM API v1 in en/{name}")
        if "2026.11" not in en_text:
            errors.append(f"Missing 2026.11 baseline in en/{name}")
        key = extract_translation_key(en_text)
        if key is None:
            errors.append(f"Missing Translation key in en/{name}")
        elif key in en_keys.values():
            errors.append(f"Duplicate EN translation key: {key}")
        else:
            en_keys[name] = key

    expected_lang = {"pt-BR": "Português (Brasil)", "es": "Español"}
    for locale in TRANSLATED_LOCALES:
        for name in GUIDE_FILENAMES:
            path = guides_root / locale / name
            if not path.is_file():
                errors.append(f"Missing translated file: {locale}/{name}")
                continue
            text = _read(path)
            if f"Language**: {expected_lang[locale]}" not in text:
                errors.append(f"Language mismatch in {locale}/{name}")
            if f"Locale**: `{locale}`" not in text:
                errors.append(f"Locale mismatch in {locale}/{name}")
            if "Canonical source**: No" not in text:
                errors.append(f"Canonical flag mismatch in {locale}/{name}")
            if f"../en/{name}" not in text:
                errors.append(f"Missing canonical file link in {locale}/{name}")
            if "SAS RAM API**: v1" not in text:
                errors.append(f"Missing SAS RAM API v1 in {locale}/{name}")
            if "2026.11" not in text:
                errors.append(f"Missing 2026.11 baseline in {locale}/{name}")
            key = extract_translation_key(text)
            if name in en_keys and key != en_keys[name]:
                errors.append(
                    f"Translation key mismatch for {locale}/{name}: {key!r} != {en_keys[name]!r}"
                )
    return errors


def check_heading_and_warning_parity(guides_root: Path) -> list[str]:
    """Verify heading hierarchy and callout/warning counts match EN across locales."""
    errors: list[str] = []
    for name in GUIDE_FILENAMES:
        en_text = _read(guides_root / "en" / name)
        en_headings = extract_heading_levels(en_text)
        en_callouts = extract_callout_count(en_text)
        for locale in TRANSLATED_LOCALES:
            tr_text = _read(guides_root / locale / name)
            tr_headings = extract_heading_levels(tr_text)
            tr_callouts = extract_callout_count(tr_text)
            if tr_headings != en_headings:
                errors.append(
                    f"Heading hierarchy mismatch in {locale}/{name}: {tr_headings} != {en_headings}"
                )
            if tr_callouts != en_callouts:
                errors.append(
                    f"Callout/warning block count mismatch in {locale}/{name}: "
                    f"{tr_callouts} != {en_callouts}"
                )
    return errors


def check_fenced_code_block_parity(guides_root: Path) -> list[str]:
    """Verify fenced code blocks match byte-for-byte across locales."""
    errors: list[str] = []
    for name in GUIDE_FILENAMES:
        en_text = _read(guides_root / "en" / name)
        en_key = extract_translation_key(en_text) or name
        en_blocks = extract_code_blocks(en_text)
        for locale in TRANSLATED_LOCALES:
            tr_blocks = extract_code_blocks(_read(guides_root / locale / name))
            if len(tr_blocks) != len(en_blocks):
                errors.append(
                    f"Code-block count mismatch in {locale}/{name}: "
                    f"{len(tr_blocks)} != {len(en_blocks)}"
                )
                continue
            for idx, ((en_lang, en_body), (tr_lang, tr_body)) in enumerate(
                zip(en_blocks, tr_blocks, strict=True)
            ):
                if tr_lang != en_lang:
                    errors.append(
                        f"Code-block language mismatch in {locale}/{name} block {idx}: "
                        f"{tr_lang!r} != {en_lang!r}"
                    )
                elif (en_key, locale, idx) not in ALLOWLISTED_CODE_DIVERGENCES and (
                    tr_body != en_body
                ):
                    errors.append(
                        f"Code-block byte mismatch in {locale}/{name} block {idx} ({en_lang})"
                    )
    return errors


def check_inline_technical_token_parity(guides_root: Path) -> list[str]:
    """Verify inline env vars, tools, URLs, risk classes, evidence labels, paths, and versions."""
    errors: list[str] = []
    for name in GUIDE_FILENAMES:
        en_tokens = extract_technical_tokens(_read(guides_root / "en" / name))
        for locale in TRANSLATED_LOCALES:
            tr_tokens = extract_technical_tokens(_read(guides_root / locale / name))
            for category, expected_values in en_tokens.items():
                if tr_tokens[category] != expected_values:
                    errors.append(
                        f"{category} drift in {locale}/{name}: "
                        f"missing={sorted(expected_values - tr_tokens[category])}, "
                        f"extra={sorted(tr_tokens[category] - expected_values)}"
                    )
    return errors


def check_product_facts_and_compatibility(guides_root: Path) -> list[str]:
    """Verify core product counts, client compatibility, and troubleshooting coverage."""
    errors: list[str] = []
    for locale in LOCALES:
        home = _read(guides_root / locale / "README.md")
        antigravity = _read(guides_root / locale / "03-antigravity.md")
        remote_http = _read(guides_root / locale / "04-remote-http.md")
        vscode = _read(guides_root / locale / "06-vscode.md")
        trouble = _read(guides_root / locale / "07-troubleshooting.md")

        for count_token in ("`16`", "`5`", "`21`", "`0`"):
            if count_token not in home:
                errors.append(f"Missing tool count {count_token} in {locale}/README.md")
        if "ram_get_query_result" not in home or "BLOCKED_PENDING_LIVE_VALIDATION" not in home:
            errors.append(f"Missing ram_get_query_result status in {locale}/README.md")
        if "mcp-remote@0.17.1" not in antigravity or "LIVE-VALIDATED" not in antigravity:
            errors.append(f"Missing Antigravity compatibility facts in {locale}/03-antigravity.md")
        if "mcp-remote@0.17.1" not in vscode or "LIVE-VALIDATED-CONDITIONAL" not in vscode:
            errors.append(f"Missing VS Code compatibility facts in {locale}/06-vscode.md")
        if (
            "https://mcp.example.com/ram-mcp" not in remote_http
            or "https://mcp.example.com/sas-ram-mcp" not in remote_http
            or "SAS_RAM_MCP_LANDING_PAGE_ENABLED=false" not in remote_http
        ):
            errors.append(f"Missing landing/protocol endpoint facts in {locale}/04-remote-http.md")
        for label, content in (
            ("04-remote-http.md", remote_http),
            ("03-antigravity.md", antigravity),
            ("06-vscode.md", vscode),
        ):
            if "ram_status" not in content:
                errors.append(f"Missing ram_status validation in {locale}/{label}")
        if extract_heading_levels(trouble).count(2) != 15:
            errors.append(f"Expected 15 symptom H2 sections in {locale}/07-troubleshooting.md")
    return errors


def check_text_security_and_public_hygiene(text: str, source: str | Path) -> list[str]:
    """Verify zero insecure shortcuts, unapproved digests, or secret leaks in a single guide."""
    errors: list[str] = []
    for label, pattern in FORBIDDEN_PATTERNS:
        if pattern.search(text):
            errors.append(f"Forbidden pattern ({label}) found in {source}")
    for match in REAL_SHA256_TOKEN_RE.finditer(text):
        token = match.group(0)
        if token not in APPROVED_PUBLISHED_IMAGE_REFS:
            errors.append(f"Forbidden pattern (real sha256 digest) found in {source}")
            break
    return errors


def check_security_and_public_hygiene(guides_root: Path) -> list[str]:
    """Verify zero insecure shortcuts or internal/secret leaks across all guide files."""
    errors: list[str] = []
    for path in iter_guide_files(guides_root):
        text = _read(path)
        rel = path.relative_to(guides_root)
        errors.extend(check_text_security_and_public_hygiene(text, rel))
    return errors


def check_relative_links(guides_root: Path, *, check_escaping: bool = True) -> list[str]:
    """Verify relative Markdown links resolve locally."""
    errors: list[str] = []
    resolved_root = guides_root.resolve()
    for path in iter_guide_files(guides_root):
        text = _read(path)
        rel = path.relative_to(guides_root)
        for target in extract_relative_links(text):
            file_part = target.split("#", 1)[0]
            resolved = (path.parent / file_part).resolve()
            is_inside = resolved == resolved_root or resolved_root in resolved.parents
            if not is_inside and not check_escaping:
                continue
            if not resolved.exists():
                errors.append(f"Broken relative link {target!r} in {rel}")
    return errors


def check_code_snippets(guides_root: Path) -> list[str]:
    """Validate JSON, YAML, and Bash syntax across all fenced code blocks."""
    errors: list[str] = []
    for path in iter_guide_files(guides_root):
        text = _read(path)
        rel = path.relative_to(guides_root)
        for lang, body in extract_code_blocks(text):
            if lang == "json":
                try:
                    json.loads(body)
                except json.JSONDecodeError as exc:
                    errors.append(f"Invalid JSON in {rel}: {exc}")
            elif lang in {"yaml", "yml"} and yaml is not None:
                try:
                    list(yaml.safe_load_all(body))
                except yaml.YAMLError as exc:
                    errors.append(f"Invalid YAML in {rel}: {exc}")
            elif lang == "bash":
                sanitized = re.sub(r"<[A-Za-z0-9_.-]+>", "PLACEHOLDER", body)
                with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as tf:
                    tf.write(sanitized)
                    temp_path = Path(tf.name)
                try:
                    proc = subprocess.run(
                        ["bash", "-n", str(temp_path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                finally:
                    temp_path.unlink(missing_ok=True)
                if proc.returncode != 0:
                    errors.append(f"Bash syntax error in {rel}: {proc.stderr.strip()}")
    return errors


def validate_guides(
    guides_root: Path,
    *,
    check_escaping_links: bool = True,
    check_snippets: bool = True,
) -> ValidationResult:
    """Run all canonical guide invariants against ``guides_root``."""
    errors: list[str] = []
    errors.extend(check_file_set_parity(guides_root))
    if errors:
        return ValidationResult(ok=False, errors=tuple(errors), file_count=0)

    errors.extend(check_metadata_and_translation_keys(guides_root))
    errors.extend(check_heading_and_warning_parity(guides_root))
    errors.extend(check_fenced_code_block_parity(guides_root))
    errors.extend(check_inline_technical_token_parity(guides_root))
    errors.extend(check_product_facts_and_compatibility(guides_root))
    errors.extend(check_security_and_public_hygiene(guides_root))
    errors.extend(check_relative_links(guides_root, check_escaping=check_escaping_links))
    if check_snippets:
        errors.extend(check_code_snippets(guides_root))

    return ValidationResult(
        ok=not errors,
        errors=tuple(errors),
        file_count=len(iter_guide_files(guides_root)),
    )
