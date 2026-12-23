# 07. Container and Base Image Supply Chain

A clean application lockfile does not help if your container ships an unpatched Debian layer, runs as root, and pulls `python:3.12` by mutable tag on every build.

## Base Image Rules

1. **Use minimal or distroless bases**: Prefer Chainguard, Google Distroless, or slim official images. Fewer OS packages mean fewer CVEs and no shell or package manager left inside production containers.
2. **Pin base images by SHA256 digest**: Write `FROM python:3.12-slim@sha256:...` instead of `FROM python:3.12-slim`. Let Renovate open automated digest update PRs weekly.
3. **Separate build and runtime stages**: Use multi-stage Dockerfiles so compilers, git, curl, private registry tokens, and build tools stay out of the final runtime layer.
4. **Never bake secrets into layers**: Use BuildKit secret mounts (`--mount=type=secret,id=pip_conf,target=/etc/pip.conf`) when installing private dependencies so credentials never persist in image history.

## Verifying Third-Party Binaries in Dockerfiles

If a Dockerfile downloads a binary directly with `curl`, verify its SHA-256 checksum in the same `RUN` layer:

```dockerfile
ARG TOOL_VERSION=1.2.3
ARG TOOL_SHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
RUN curl -fsSL "https://example.com/tool-${TOOL_VERSION}.tar.gz" -o /tmp/tool.tar.gz \
 && echo "${TOOL_SHA256}  /tmp/tool.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/tool.tar.gz -C /usr/local/bin \
 && rm -f /tmp/tool.tar.gz
```

## Rebuild Cadence

Even when application code does not change, OS libraries receive security patches. Schedule a weekly automated rebuild and re-attestation pipeline for all active production container images so base layer fixes roll out continuously.

---

Maintained by [Protector47](https://github.com/Protector47) | https://www.protector47.com/
