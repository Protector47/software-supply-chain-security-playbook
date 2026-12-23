# 04. SLSA and Build Provenance

SLSA (Supply-chain Levels for Software Artifacts) focuses on one core question: can you prove this artifact was built by your trusted CI pipeline from a specific reviewed commit, without tampering?

## Practical SLSA Build Levels

- **SLSA Build L1**: Builds are automated and produce basic provenance metadata. Good starting point, does not stop tampering.
- **SLSA Build L2**: Builds run on a hosted CI service that generates **signed** provenance. Prevents forgery after the build finishes.
- **SLSA Build L3**: Build jobs run on isolated, ephemeral runners and the signing identity is isolated from the build script itself. Stops one job from poisoning another or forging provenance from inside the build step.

Aim for **SLSA Build L2** across all services first, and **SLSA Build L3** for Tier 1 production services, shared internal libraries, and customer-facing binaries.

## Generating Provenance on GitHub Actions

GitHub provides native SLSA provenance generation via `actions/attest-build-provenance` using OIDC and Sigstore (see `baselines/github-actions-sbom-attest.yml`).

Key rules for release workflows:
1. Trigger release builds only from protected branches or protected tags.
2. Pin every third-party action to a 40-character commit SHA.
3. Grant `id-token: write` and `attestations: write` only to the dedicated release job, never to PR workflows.
4. Never push production artifacts from developer laptops.

## Verifying Provenance Before Deployment

Provenance has no enforcement value until the deployment gate checks it. Before promoting an artifact to production, verify it matches your exact repository and workflow:

```bash
gh attestation verify dist/app-v1.4.2.tar.gz \
  --owner YourOrg \
  --signer-workflow YourOrg/payments-api/.github/workflows/release.yml
```

If verification fails, block the deploy and alert AppSec.

---

Maintained by [Protector47](https://github.com/Protector47) | https://www.protector47.com/
