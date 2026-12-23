# 02. Lockfiles and Registry Hardening

Lockfiles turn a vague version range into a deterministic set of artifacts with cryptographic hashes. Registry hardening stops attackers from hijacking package resolution before the lockfile is even generated.

## Lockfile Rules by Ecosystem

| Ecosystem | Commit Lockfile | CI Install Command | Key Hardening Flag |
| :--- | :--- | :--- | :--- |
| npm | `package-lock.json` | `npm ci` | `ignore-scripts=true` in `.npmrc` |
| pnpm | `pnpm-lock.yaml` | `pnpm install --frozen-lockfile` | `ignore-scripts=true` |
| Python (pip) | `requirements.txt` with hashes | `pip install --require-hashes -r requirements.txt` | Generate with `pip-compile --generate-hashes` |
| Python (uv) | `uv.lock` | `uv sync --frozen` | Enforce `--no-dev` for production images |
| Go | `go.sum` | `go build -mod=readonly` | Keep `GOSUMDB=sum.golang.org` enabled |
| Rust | `Cargo.lock` | `cargo build --locked` | Audit `build.rs` scripts in new crates |

## Blocking Dependency Confusion

Dependency confusion happens when a package manager looks up an internal package name on a public registry and downloads a higher-versioned attacker package instead of your private one.

1. **Use scoped namespaces**: In npm, publish all internal packages under `@yourorg/` and bind that scope in `.npmrc` to your internal registry.
2. **Never use `--extra-index-url` with pip**: `pip` compares versions across both `--index-url` and `--extra-index-url` and installs whichever has the highest version number. Point `index-url` exclusively to your internal registry proxy (Artifactory, Nexus, Cloudsmith, or Devpi) and configure upstream fallback rules on the proxy server, not on the client.
3. **Reserve internal names**: Where scoping is not supported, block internal prefixes on the proxy so requests for them never leave your network.

## Disabling Lifecycle Scripts

Most malicious npm packages execute payloads during `postinstall`. Set `ignore-scripts=true` in every repository's `.npmrc` (see `baselines/.npmrc`). When a specific native addon (such as `esbuild` or `sharp`) genuinely needs its build step, run its rebuild explicitly in a controlled step rather than enabling scripts globally.

## Update Cooldowns

Compromised package versions are usually detected and pulled within 24 to 72 hours. Configure Renovate with `"minimumReleaseAge": "3 days"` (see `baselines/renovate.json`) so routine updates wait out the initial exposure window, while `vulnerabilityAlerts` keep `0 days` so real CVE fixes land immediately.

---

Maintained by [Protector47](https://github.com/Protector47) | https://www.protector47.com/
