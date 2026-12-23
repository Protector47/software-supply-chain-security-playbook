"""Unit tests for supplychain_check and repository style/integrity rules."""

from pathlib import Path
import unittest

from supplychain_check.catalog import validate_catalog
from supplychain_check.cli import main
from supplychain_check.scanner import scan_directory

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestSupplyChainCheck(unittest.TestCase):
    def test_catalog_is_valid_with_52_controls(self) -> None:
        errors, count = validate_catalog(REPO_ROOT / "controls" / "controls.yaml")
        self.assertEqual(errors, [])
        self.assertEqual(count, 52)

    def test_hardened_fixture_passes(self) -> None:
        findings = scan_directory(REPO_ROOT / "tests" / "fixtures" / "hardened")
        self.assertEqual(findings, [])
        self.assertEqual(main(["--scan", str(REPO_ROOT / "tests" / "fixtures" / "hardened")]), 0)

    def test_vulnerable_fixture_detects_expected_controls(self) -> None:
        findings = scan_directory(REPO_ROOT / "tests" / "fixtures" / "vulnerable")
        control_ids = {f.control_id for f in findings}
        for expected in (
            "SSC-LCK-01",
            "SSC-LCK-03",
            "SSC-LCK-04",
            "SSC-LCK-05",
            "SSC-REG-03",
            "SSC-SGN-04",
            "SSC-SGN-05",
            "SSC-SBOM-03",
        ):
            self.assertIn(expected, control_ids, f"Expected finding {expected} not found in {control_ids}")
        self.assertEqual(main(["--scan", str(REPO_ROOT / "tests" / "fixtures" / "vulnerable")]), 1)

    def test_repo_own_workflow_passes_action_sha_check(self) -> None:
        findings = scan_directory(REPO_ROOT / ".github")
        self.assertEqual(findings, [])

    def test_no_em_or_en_dashes_in_repo_text(self) -> None:
        checked_suffixes = {".md", ".yaml", ".yml", ".json", ".svg"}
        offenders: list[str] = []
        for path in REPO_ROOT.rglob("*"):
            if ".git" in path.parts or not path.is_file():
                continue
            if path.suffix in checked_suffixes:
                text = path.read_text(encoding="utf-8", errors="ignore")
                if "—" in text or "–" in text:
                    offenders.append(str(path.relative_to(REPO_ROOT)))
        self.assertEqual(offenders, [], f"Forbidden em/en dashes found in: {offenders}")


if __name__ == "__main__":
    unittest.main()
