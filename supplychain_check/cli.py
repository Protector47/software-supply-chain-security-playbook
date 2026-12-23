"""Command-line entry point for supplychain_check."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .catalog import validate_catalog
from .scanner import scan_directory


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="supplychain_check",
        description="Offline software supply chain control validator and repo hygiene checker.",
    )
    parser.add_argument("--validate-catalog", type=Path, help="Validate a controls.yaml catalog file.")
    parser.add_argument("--scan", type=Path, help="Scan a project directory for supply chain issues.")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    args = parser.parse_args(argv)

    if not args.validate_catalog and not args.scan:
        parser.error("Provide --validate-catalog or --scan.")

    exit_code = 0

    if args.validate_catalog:
        errors, count = validate_catalog(args.validate_catalog)
        if args.format == "json":
            print(json.dumps({"catalog": str(args.validate_catalog), "controls": count, "errors": errors}, indent=2))
        else:
            if errors:
                print(f"Catalog validation FAILED ({len(errors)} error(s)):")
                for err in errors:
                    print(f"  - {err}")
            else:
                print(f"Catalog validation PASSED: {count} controls verified in {args.validate_catalog}.")
        if errors:
            exit_code = 1

    if args.scan:
        findings = scan_directory(args.scan)
        if args.format == "json":
            print(
                json.dumps(
                    {
                        "target": str(args.scan),
                        "finding_count": len(findings),
                        "findings": [f.to_dict() for f in findings],
                    },
                    indent=2,
                )
            )
        else:
            if findings:
                print(f"Supply chain scan found {len(findings)} issue(s) in {args.scan}:")
                for f in findings:
                    print(f"  [{f.severity.upper()}] {f.control_id} {f.file}: {f.message}")
            else:
                print(f"Supply chain scan PASSED: 0 issues found in {args.scan}.")
        if findings:
            exit_code = 1

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
