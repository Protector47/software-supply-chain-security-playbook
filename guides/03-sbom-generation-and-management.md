# 03. SBOM Generation and Management

An SBOM (Software Bill of Materials) is only useful if you can query it during an incident. Generating JSON files and burying them in build logs wastes CI minutes without helping responders.

## Choose One Primary Format

Standardize on **CycloneDX 1.5+ JSON** or **SPDX 2.3+ JSON** across the organization. CycloneDX is usually easier for AppSec teams because it models application dependencies, container OS packages, hashes, and VEX references cleanly in one schema.

## Generate at Build Time, Not Just From Source

Source-only scans miss transitive dependencies, compiler-injected packages, and OS libraries inside container layers.
- For applications: generate from resolved lockfiles or build outputs (for example `syft dir:. -o cyclonedx-json=sbom.cdx.json`).
- For containers: generate from the final built image digest (`syft oci-archive:image.tar -o cyclonedx-json=sbom.cdx.json`) so `apk`, `dpkg`, or `rpm` packages are captured alongside app libraries.

## Minimum Required Fields

Validate that every generated SBOM includes:
- `metadata.component`: service name, version, and build commit SHA.
- `components[].purl`: valid Package URL (for example `pkg:pypi/cryptography@44.0.0`).
- `components[].hashes`: SHA-256 or SHA-512 digests where available.

You can validate CycloneDX files offline with this repository's checker:

```bash
python3 -m supplychain_check --scan ./dist
```

## Store and Index Centrally

Push every production release SBOM to a central store (Dependency-Track, an OCI registry via referrers, or an indexed S3/GCS bucket). Tag each record with `service`, `environment`, `git_sha`, and `deployed_at`. When a critical vulnerability drops, you want one query to return every affected production service in under 5 minutes.

---

Maintained by [Protector47](https://github.com/Protector47) | https://www.protector47.com/
