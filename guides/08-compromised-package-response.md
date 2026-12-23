# 08. Incident Response for Compromised Packages

When a maintainer account is hijacked or a malicious package version lands in a public registry, speed and containment matter. Follow a repeatable sequence instead of improvising.

## Phase 1: Scope Within 15 Minutes

1. **Query the central SBOM inventory** for the compromised package name and affected version range across all production services and builds.
2. **Search git repositories** for lockfiles mentioning the package version (in case a service was built recently or a developer updated a branch).
3. **Check CI logs and registry proxy logs** to determine whether the malicious version was downloaded or executed on any CI runner or developer workstation.

## Phase 2: Contain Immediately

1. **Block the package version** in your internal registry proxy so no new build or developer machine can pull it.
2. **Roll back production services** to the last known-good signed immutable image digest. Do not trigger a fresh CI build until the lockfile is clean and the registry block is active.
3. **Pin to a verified clean version** in the lockfile and open an emergency PR once containment is in place.

## Phase 3: Rotate Exposed Credentials

If the compromised package ran an install script or executed at runtime, treat every secret visible to that process as compromised:
- CI secrets exposed to the affected workflow job (cloud keys, deploy tokens, registry publish tokens, signing keys).
- Developer local credentials if run on workstations (`~/.npmrc`, `~/.aws`, `~/.ssh`, `~/.gitconfig`, browser/cloud CLI tokens).
- Production runtime environment variables and service account tokens if deployed.

Review cloud audit logs (CloudTrail, Azure Activity, GCP Audit Logs) and GitHub audit logs for unusual token usage starting from the first download timestamp.

## Phase 4: Close the Gap

After recovery, check how the package entered:
- Was `ignore-scripts=true` missing?
- Did an automated updater merge without a 3-day cooldown?
- Did a CI runner allow unrestricted outbound egress to an attacker collection server?

Add a concrete check to CI so the same failure mode cannot repeat.

---

Maintained by [Protector47](https://github.com/Protector47) | https://www.protector47.com/
