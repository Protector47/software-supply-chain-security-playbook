# Dependency Intake Review

Use this template when introducing a new third-party runtime dependency, container base image, or GitHub Action into a production service.

## Package Details

- **Name and Ecosystem**: (e.g., `pkg:npm/jose@5.9.6`)
- **Source Repository**:
- **License**:
- **Target Service / Risk Tier**: (Tier 1 Critical / Tier 2 Internal / Tier 3 Non-Prod)
- **Requester**:

## Justification

- What problem does this package solve?
- Can this be solved with the language standard library or an already approved dependency?

## Maintainer and Provenance Checks

- [ ] Active maintenance (commits or releases within the last 12 months, or explicitly stable with zero open critical CVEs)
- [ ] Multiple maintainers or backed by a known organization (bus factor > 1)
- [ ] Source repository matches package registry metadata
- [ ] Releases are signed or published via trusted publisher (OIDC / npm provenance / PyPI trusted publishing)
- [ ] No unexpected install or postinstall lifecycle scripts
- [ ] Transitive dependency count reviewed (list count: ___)

## Security Controls Applied

- [ ] Exact version or digest pinned in lockfile
- [ ] License approved by legal or policy list
- [ ] Package added to private registry cache or allowlist (if applicable)
- [ ] Upgrade cadence covered by Renovate or Dependabot

## Decision

- [ ] Approved
- [ ] Approved with conditions (list below)
- [ ] Rejected

**Reviewer**:
**Date**:
**Notes**:
