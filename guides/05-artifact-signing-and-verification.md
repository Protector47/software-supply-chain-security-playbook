# 05. Artifact Signing and Verification

Signing ties an immutable artifact digest to a cryptographic identity. Verification ensures your runtime environment refuses to run anything that lacks a valid signature from your build system.

## Keyless Signing vs KMS Keys

- **Keyless signing (Sigstore Cosign + OIDC)**: The CI runner exchanges a short-lived OIDC token for an ephemeral signing certificate from Fulcio, signs the artifact digest, and logs the event to Rekor. There is no long-lived private key to rotate or leak. Works well for public repos and internal pipelines that accept public transparency logs or run a private Sigstore instance.
- **Cloud KMS signing (AWS KMS, GCP KMS, Azure Key Vault)**: Use KMS-backed asymmetric keys when compliance requires private transparency or strict internal PKI boundaries. Never store raw private signing keys as plain CI secrets.

## Sign Digests, Never Tags

Container tags like `:v1.2.0` or `:prod` are mutable pointers. Always sign and verify the immutable `@sha256:...` digest:

```bash
cosign sign --yes registry.example.com/app@sha256:<digest>
```

## Strict Verification Policy

When verifying a keyless signature, always pin both the OIDC issuer and the exact workflow identity. Verifying only that a signature exists proves nothing because anyone can sign an image with their own GitHub account.

```bash
cosign verify registry.example.com/app@sha256:<digest> \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github\.com/YourOrg/payments-api/\.github/workflows/release\.yml@refs/tags/v.*$"
```

## Admission Enforcement

Enforce signature verification in Kubernetes with Kyverno (`verifyImages`) or Sigstore Policy Controller. Start in `Audit` mode for one sprint to catch legacy unsigned workloads, then switch production namespaces to `Enforce`.

---

Maintained by [Protector47](https://github.com/Protector47) | https://www.protector47.com/
