<p align="center">
  <img src="assets/banner.svg" alt="Software Supply Chain Security Playbook" width="100%">
</p>

# Software Supply Chain Security Playbook

Practical defensive controls, engineering guides, hardened baselines, and an offline policy checker for securing your software supply chain from dependency intake to production admission.

Written for AppSec engineers, platform teams, and developers who own production services and want concrete controls instead of compliance boilerplate.

## What Is Inside

- **Control Catalog (`controls/controls.yaml`)**: 52 concrete controls across 8 domains (intake, lockfiles, registries, SBOMs, SLSA provenance, signing, vulnerability triage/VEX, and compromised package response). Every control includes a testable `verify` step and mappings to SLSA v1.0, OWASP SCVS, NIST SSDF (SP 800-218), and OpenSSF Scorecard.
- **8 Engineering Guides (`guides/`)**: Short, direct notes covering real failure modes and exact commands.
- **Hardened Baselines (`baselines/`)**: Ready-to-adapt `.npmrc`, `pip.conf`, `renovate.json`, and a SHA-pinned GitHub Actions SBOM + SLSA attestation workflow.
- **Templates (`templates/`)**: Dependency intake review checklist and OpenVEX `not_affected` statement template.
- **Offline Policy Checker (`supplychain_check/`)**: Static Python CLI that validates the control catalog and scans repositories for unpinned versions, missing lockfiles, risky install scripts, `--extra-index-url`, unpinned Docker base images, unpinned GitHub Actions, missing Renovate cooldowns, and incomplete CycloneDX SBOMs.

## Guides

| # | Guide | Focus |
| :--- | :--- | :--- |
| 01 | [Dependency Intake and Vetting](guides/01-dependency-intake-and-vetting.md) | Review triggers, bus factor, typosquatting, provenance |
| 02 | [Lockfiles and Registry Hardening](guides/02-lockfiles-and-registry-hardening.md) | Frozen installs, scoped registries, dependency confusion, cooldowns |
| 03 | [SBOM Generation and Management](guides/03-sbom-generation-and-management.md) | CycloneDX/SPDX at build time, PURLs, hashes, central search |
| 04 | [SLSA and Build Provenance](guides/04-slsa-and-build-provenance.md) | SLSA Build L1 to L3, ephemeral runners, deploy verification |
| 05 | [Artifact Signing and Verification](guides/05-artifact-signing-and-verification.md) | Cosign keyless OIDC, KMS keys, digest pinning, admission gates |
| 06 | [Vulnerability Triage and VEX](guides/06-vulnerability-triage-and-vex.md) | Reachability, KEV/EPSS, remediation SLAs, OpenVEX statements |
| 07 | [Container and Base Image Supply Chain](guides/07-container-and-base-image-supply-chain.md) | Distroless bases, digest pinning, BuildKit secrets, rebuild cadence |
| 08 | [Compromised Package Response](guides/08-compromised-package-response.md) | 15-minute SBOM scoping, registry quarantine, secret rotation |

## Quick Start: Run the Offline Checker

Requires Python 3.10+ and `pyyaml`.

```bash
pip install pyyaml

# Validate the 52-control catalog
python3 -m supplychain_check --validate-catalog controls/controls.yaml

# Scan a repository or directory (human-readable or JSON output)
python3 -m supplychain_check --scan /path/to/your/repo
python3 -m supplychain_check --scan /path/to/your/repo --format json

# Run the unit test suite
python3 -m unittest discover -s tests -v
```

### Example Output Against Vulnerable Fixture

```text
Supply chain scan found 12 issue(s) in tests/fixtures/vulnerable:
  [HIGH] SSC-SGN-04 Dockerfile: Base image 'python:latest' is not pinned by @sha256 digest.
  [CRITICAL] SSC-SGN-05 Dockerfile: Dockerfile pipes curl or wget output directly to sh/bash without checksum verification.
  [CRITICAL] SSC-LCK-01 package.json: Missing committed lockfile alongside package.json.
  [HIGH] SSC-LCK-05 package.json: No .npmrc with ignore-scripts=true found next to package.json.
  ...
```

## Control Coverage Summary

| Domain | Controls | Examples |
| :--- | :---: | :--- |
| Dependency Intake (`intake`) | 6 | Intake review, stdlib preference, maintainer checks, license policy |
| Lockfiles and Pinning (`lockfiles`) | 8 | Committed lockfiles, frozen CI installs, `ignore-scripts`, Action SHAs, cooldowns |
| Registries (`registries`) | 6 | Private proxy, scoped namespaces, ban `--extra-index-url`, OIDC publishing |
| SBOM (`sbom`) | 6 | Build-time CycloneDX/SPDX, PURLs + hashes, central inventory, attestations |
| Build Provenance (`provenance`) | 7 | Isolated CI builds, ephemeral runners, SLSA provenance, deploy verification |
| Signing (`signing`) | 6 | Digest signing, strict OIDC identity pinning, admission enforcement |
| Triage and VEX (`triage`) | 7 | Continuous SBOM scans, reachability, OpenVEX, SLAs, time-bound exceptions |
| Incident Response (`response`) | 6 | 15-min SBOM query, immutable rollback, credential rotation, CI egress controls |
| **Total** | **52** | Validated automatically in CI |

## License

MIT. See [LICENSE](LICENSE).

---

Maintained by [Protector47](https://github.com/Protector47) | https://www.protector47.com/
