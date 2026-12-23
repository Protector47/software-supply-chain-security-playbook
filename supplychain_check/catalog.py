"""Validate controls/controls.yaml structure and style constraints."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import yaml

ALLOWED_DOMAINS = {
    "intake",
    "lockfiles",
    "registries",
    "sbom",
    "provenance",
    "signing",
    "triage",
    "response",
}
ALLOWED_SEVERITIES = {"critical", "high", "medium", "low"}
REQUIRED_FIELDS = ("id", "domain", "severity", "title", "requirement", "verify", "references")
FORBIDDEN_DASHES = ("—", "–")


def validate_catalog(path: Path) -> tuple[list[str], int]:
    """Return (errors, control_count) for a YAML control catalog."""
    errors: list[str] = []
    if not path.is_file():
        return ([f"Catalog file not found: {path}"], 0)

    raw_text = path.read_text(encoding="utf-8")
    for dash in FORBIDDEN_DASHES:
        if dash in raw_text:
            errors.append(f"Catalog contains forbidden dash character U+{ord(dash):04X}")

    data: Any = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        return (["Catalog root must be a YAML mapping."], 0)

    controls = data.get("controls")
    if not isinstance(controls, list) or not controls:
        return (["Catalog must contain a non-empty 'controls' list."], 0)

    seen_ids: set[str] = set()
    for idx, ctrl in enumerate(controls):
        prefix = f"controls[{idx}]"
        if not isinstance(ctrl, dict):
            errors.append(f"{prefix} must be a mapping.")
            continue

        for field in REQUIRED_FIELDS:
            val = ctrl.get(field)
            if val is None or (isinstance(val, str) and not val.strip()) or (isinstance(val, list) and not val):
                errors.append(f"{prefix} missing required field '{field}'.")

        cid = ctrl.get("id")
        if isinstance(cid, str):
            if cid in seen_ids:
                errors.append(f"Duplicate control id: {cid}")
            seen_ids.add(cid)

        domain = ctrl.get("domain")
        if domain not in ALLOWED_DOMAINS:
            errors.append(f"{prefix} ({cid}) invalid domain: {domain}")

        severity = ctrl.get("severity")
        if severity not in ALLOWED_SEVERITIES:
            errors.append(f"{prefix} ({cid}) invalid severity: {severity}")

        refs = ctrl.get("references")
        if not isinstance(refs, list) or not all(isinstance(r, str) and r.strip() for r in refs):
            errors.append(f"{prefix} ({cid}) references must be a list of non-empty strings.")

    return (errors, len(controls))
