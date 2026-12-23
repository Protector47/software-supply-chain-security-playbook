# 01. Dependency Intake and Vetting

Every third-party package you add becomes part of your production code and runs with your application's privileges. The cheapest time to avoid a supply chain problem is before the package enters the repository.

## When Intake Review Applies

Require a lightweight review (5 to 10 minutes) whenever a pull request adds:
- A new direct runtime dependency in a Tier 1 or Tier 2 service.
- A new container base image.
- A new third-party GitHub Action or CI plugin.

Do not block trivial dev-only test libraries with heavy governance, or engineers will route around the process. Focus review energy on runtime code, parsers, cryptography, auth libraries, and CI steps that touch secrets.

## Five Checks Before Approving a Package

1. **Standard library first**: Check whether the language runtime or an already approved library covers the use case. A 15-line helper function you own is often safer than pulling in a package with 40 transitive dependencies.
2. **Exact name and repository match**: Confirm the package name on the registry matches the official documentation. Verify the repository URL in registry metadata points to the real upstream GitHub or GitLab repo. Watch for typosquatting (swapped letters, extra hyphens, `-js` or `-py` suffixes).
3. **Maintainer health and bus factor**: Check commit dates, open security advisories, and maintainer count. A single-maintainer package that parses untrusted XML, PDFs, or JWTs carries high risk if the maintainer burns out or sells the repo.
4. **Install-time behavior**: Inspect `package.json` scripts (`preinstall`, `install`, `postinstall`) or Python `setup.py` hooks. Pure libraries have almost no legitimate reason to run shell commands on install.
5. **Provenance and license**: Prefer packages published with npm provenance or PyPI Trusted Publishers. Confirm the license matches your legal allowlist (for example MIT, Apache-2.0, BSD-3-Clause, ISC).

## Enforcement in Practice

- Add `CODEOWNERS` entries on manifest files (`package.json`, `pyproject.toml`, `go.mod`, `pom.xml`, `Dockerfile`) for Tier 1 services so AppSec or a staff engineer sees new dependencies automatically.
- Use `templates/dependency-intake-review.md` in the pull request description when adding a critical dependency.

---

Maintained by [Protector47](https://github.com/Protector47) | https://www.protector47.com/
