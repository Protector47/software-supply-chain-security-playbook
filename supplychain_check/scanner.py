"""Offline static scanner for software supply chain hygiene."""

from __future__ import annotations

from dataclasses import dataclass, asdict
import json
from pathlib import Path
import re
from typing import Iterable


@dataclass
class Finding:
    control_id: str
    severity: str
    file: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


FLOATING_NPM_RE = re.compile(r"^(\*|latest|next|canary|x|X|>=.*)$")
SHA40_RE = re.compile(r"@[0-9a-fA-F]{40}$")
SHA256_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
RISKY_SCRIPT_RE = re.compile(r"(curl|wget|bash\s+-c|sh\s+-c|powershell|node\s+-e)", re.IGNORECASE)
CURL_PIPE_RE = re.compile(r"(curl|wget)[^\n|]*\|\s*(ba)?sh\b", re.IGNORECASE)
USES_ACTION_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)


def _rel(root: Path, path: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _scan_package_json(root: Path, path: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel = _rel(root, path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [Finding("SSC-LCK-01", "high", rel, f"Invalid JSON in package.json: {exc}")]

    lockfiles = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb")
    if not any((path.parent / lf).is_file() for lf in lockfiles):
        findings.append(
            Finding("SSC-LCK-01", "critical", rel, "Missing committed lockfile alongside package.json.")
        )

    npmrc = path.parent / ".npmrc"
    if not npmrc.is_file() or "ignore-scripts=true" not in npmrc.read_text(encoding="utf-8", errors="ignore"):
        findings.append(
            Finding("SSC-LCK-05", "high", rel, "No .npmrc with ignore-scripts=true found next to package.json.")
        )

    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section)
        if isinstance(deps, dict):
            for pkg, ver in deps.items():
                if isinstance(ver, str) and FLOATING_NPM_RE.match(ver.strip()):
                    findings.append(
                        Finding("SSC-LCK-03", "high", rel, f"Floating version specifier for {pkg}: '{ver}'.")
                    )

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook in ("preinstall", "install", "postinstall"):
            cmd = scripts.get(hook)
            if isinstance(cmd, str) and RISKY_SCRIPT_RE.search(cmd):
                findings.append(
                    Finding(
                        "SSC-LCK-05",
                        "critical",
                        rel,
                        f"Lifecycle script '{hook}' executes shell or network command: {cmd}",
                    )
                )

    return findings


def _scan_requirements_txt(root: Path, path: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel = _rel(root, path)
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()

    joined_lines: list[str] = []
    buf = ""
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            if buf:
                joined_lines.append(buf)
                buf = ""
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1].strip() + " "
        else:
            buf += stripped
            joined_lines.append(buf)
            buf = ""
    if buf:
        joined_lines.append(buf)

    for entry in joined_lines:
        if "--extra-index-url" in entry:
            findings.append(
                Finding(
                    "SSC-REG-03",
                    "critical",
                    rel,
                    "Avoid --extra-index-url in requirements.txt (dependency confusion risk).",
                )
            )
            continue
        if entry.startswith("-"):
            continue
        pkg_part = entry.split("--hash=")[0].strip()
        if "==" not in pkg_part:
            findings.append(
                Finding("SSC-LCK-03", "high", rel, f"Requirement not pinned with exact == version: {pkg_part}")
            )
        if "--hash=sha256:" not in entry:
            findings.append(
                Finding("SSC-LCK-04", "high", rel, f"Requirement missing --hash=sha256 verification: {pkg_part}")
            )

    return findings


def _scan_dockerfile(root: Path, path: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel = _rel(root, path)
    text = path.read_text(encoding="utf-8", errors="ignore")
    stage_aliases: set[str] = set()

    for line in text.splitlines():
        m = FROM_RE.match(line)
        if m:
            image = m.group(1)
            alias = m.group(2)
            if alias:
                stage_aliases.add(alias.lower())
            if image.lower() == "scratch" or image.lower() in stage_aliases or image.startswith("$"):
                continue
            if not SHA256_DIGEST_RE.search(image):
                findings.append(
                    Finding(
                        "SSC-SGN-04",
                        "high",
                        rel,
                        f"Base image '{image}' is not pinned by @sha256 digest.",
                    )
                )

    if CURL_PIPE_RE.search(text):
        findings.append(
            Finding(
                "SSC-SGN-05",
                "critical",
                rel,
                "Dockerfile pipes curl or wget output directly to sh/bash without checksum verification.",
            )
        )

    return findings


def _scan_workflow(root: Path, path: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel = _rel(root, path)
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = USES_ACTION_RE.match(line)
        if not m:
            continue
        target = m.group(1).strip("'\"")
        if target.startswith("./") or target.startswith("docker://"):
            continue
        if not SHA40_RE.search(target):
            findings.append(
                Finding(
                    "SSC-LCK-06",
                    "critical",
                    rel,
                    f"GitHub Action '{target}' is not pinned to a 40-character commit SHA.",
                )
            )
    return findings


def _scan_renovate(root: Path, path: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel = _rel(root, path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [Finding("SSC-LCK-07", "medium", rel, f"Invalid JSON in renovate.json: {exc}")]
    if not data.get("minimumReleaseAge"):
        findings.append(
            Finding(
                "SSC-LCK-07",
                "medium",
                rel,
                "renovate.json does not set minimumReleaseAge cooldown.",
            )
        )
    return findings


def _scan_cyclonedx(root: Path, path: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel = _rel(root, path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [Finding("SSC-SBOM-01", "high", rel, f"Invalid JSON in SBOM: {exc}")]

    if data.get("bomFormat") != "CycloneDX" or not data.get("specVersion"):
        findings.append(
            Finding("SSC-SBOM-01", "high", rel, "SBOM is missing bomFormat='CycloneDX' or specVersion.")
        )
        return findings

    components = data.get("components")
    if not isinstance(components, list) or not components:
        findings.append(Finding("SSC-SBOM-01", "high", rel, "CycloneDX SBOM has no components."))
        return findings

    missing_purl = 0
    missing_hashes = 0
    for comp in components:
        if not isinstance(comp, dict):
            continue
        if not comp.get("purl"):
            missing_purl += 1
        hashes = comp.get("hashes")
        if not isinstance(hashes, list) or not hashes:
            missing_hashes += 1

    if missing_purl:
        findings.append(
            Finding("SSC-SBOM-03", "medium", rel, f"{missing_purl} SBOM component(s) missing purl.")
        )
    if missing_hashes:
        findings.append(
            Finding("SSC-SBOM-03", "medium", rel, f"{missing_hashes} SBOM component(s) missing cryptographic hashes.")
        )
    return findings


def _iter_files(root: Path) -> Iterable[Path]:
    skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv"}
    for path in sorted(root.rglob("*")):
        if any(part in skip_dirs for part in path.parts):
            continue
        if path.is_file():
            yield path


def scan_directory(root: Path) -> list[Finding]:
    """Scan a repository or fixture directory for supply chain issues."""
    findings: list[Finding] = []
    if not root.is_dir():
        return [Finding("SSC-LCK-01", "critical", str(root), f"Target directory not found: {root}")]

    for path in _iter_files(root):
        name = path.name
        if name == "package.json":
            findings.extend(_scan_package_json(root, path))
        elif name == "requirements.txt":
            findings.extend(_scan_requirements_txt(root, path))
        elif name == "Dockerfile" or name.startswith("Dockerfile."):
            findings.extend(_scan_dockerfile(root, path))
        elif name == "renovate.json":
            findings.extend(_scan_renovate(root, path))
        elif name.endswith(".cdx.json"):
            findings.extend(_scan_cyclonedx(root, path))
        elif path.suffix in (".yml", ".yaml") and path.parent.name == "workflows" and path.parent.parent.name == ".github":
            findings.extend(_scan_workflow(root, path))

    return findings
