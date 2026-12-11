# ADR 0053: Zero-Dockerfile Builds and Maintained Image Builder — Paketo CNB + Rootless Buildah vs. Railpack vs. Generated Dockerfiles

- Status: Accepted
- Date: 2026-12-11

## Context

Swirl Cloud needs two closely linked build capabilities (`TODO.md` §49 and §56):

1. **Zero-Dockerfile builds** for 9 developer runtimes (`java`, `node`, `python`, `go`, `rust`, `php`, `ruby`, `dotnet`, `static`), matching Clever Cloud and Heroku's zero-boilerplate developer experience while producing hardened, reproducible, non-root OCI images that pass Swirl Cloud's Pod Security Standards (`restricted`) and Trivy vulnerability policies.
2. **A maintained, unprivileged OCI image builder** replacing Kaniko (which stopped receiving upstream maintenance fixes) for repositories that *do* ship their own `Dockerfile`, plus **rebase-without-rebuild** so base OS CVE patches reach running images in minutes without compiling application source code again.

Three candidate approaches were evaluated against language coverage, reproducible builds, ABI-safe base rebasing, open-source licence, image size, build latency on Swirl Cloud CI runners, and builder security updates:

| Criterion | Cloud Native Buildpacks (Paketo, CNCF) + Rootless Buildah | Railpack (Railway) | Generated Dockerfiles + Rootless Buildah |
|---|---|---|---|
| **Licence** | Apache-2.0 (CNCF Graduated / Incubating ecosystem) | MIT | GPL-3.0 (in-repo) + Apache-2.0 (Buildah) |
| **9-runtime coverage** | Native Paketo buildpacks for Java, Node, Python, Go, Rust, PHP, Ruby, .NET, Web Servers | Strong for web apps; smaller enterprise/Java/.NET buildpack ecosystem | Manual maintenance of 9+ templates |
| **Reproducible builds** | Built-in (`SOURCE_DATE_EPOCH=0`, deterministic OCI layers, SBOM attached per layer) | Partial; depends on Nix/mise snapshots | Requires manual pinning in every generated template |
| **Rebase without rebuild** | First-class OCI stack ABI contract (`io.buildpacks.stack.id`) enabling instant `crane rebase` / `pack rebase` layer swap | No formal OCI stack rebase contract | Impossible without rebuilding `RUN` layers |
| **Builder security updates** | Signed Paketo builder/run-image releases mirrored into Harbor/Registry; Trivy-scanned | Coupled to upstream Nix/Railpack cadence | Swirl Cloud must track every base image & language installer |
| **Dockerfile fallback** | Rootless **Buildah** (`--storage-driver=vfs` or overlay in ephemeral KubeVirt runner VM, §54) | Separate builder needed | Native |

## Decision

1. **Adopt Cloud Native Buildpacks (Paketo, Apache-2.0)** as the default zero-Dockerfile build engine for repositories without a `Dockerfile`:
   - `scripts/detect-app-source.py` detects all 9 runtimes, validates runtime versions against [`config/runtime-support.yaml`](../../config/runtime-support.yaml) (warning within 90 days of EOL and refusing builds past EOL), and emits a deterministic Paketo CNB `build-plan.json` plus a compact `swirl-app.yaml`.
   - Base-image OS CVE remediation uses **OCI layer rebasing** (`scripts/lib/image_rebase.py`) preserving application layers untouched and tracking exact closed Critical/High CVEs for the vulnerability report.
2. **Adopt rootless Buildah (Apache-2.0)** as the maintained replacement for Kaniko for repositories that explicitly supply a `Dockerfile` and for multi-architecture (`linux/amd64`, `linux/arm64`) manifest builds (`scripts/lib/cloud_arch.py`).
3. **Keep Railpack out of the critical path** as an optional importer source only (`scripts/import-app.py` converts `railway.json`/`railway.toml` to `swirl-app.yaml`), avoiding Nix/mise air-gap mirroring complexity under `SOVEREIGNTY_MODE=strict|airgap`.

## Rationale

- **Rebase-without-rebuild is a decisive security & compliance advantage:** Under CRA and NIS2 vulnerability deadlines (15 days Critical, 30 days High), rebasing hundreds of tenant images onto a patched run image in minutes without touching application source code directly lowers exposure windows and closes findings deterministically.
- **Air-gap and sovereign-mirror friendliness:** Paketo builders, buildpack packages, and Buildah run images are plain OCI artifacts that mirror cleanly into Swirl Cloud's internal registry and offline transfer bundles (`scripts/lib/edge_airgap_bundle.py`).
- **One builder for custom Dockerfiles and dual-arch builds:** Rootless Buildah runs cleanly inside ephemeral KubeVirt CI runner VMs (`scripts/lib/cozystack_driver.py`) without privileged Docker daemons and natively supports `buildah manifest` for `x86_64` + `arm64`.
- **No bespoke runtime template sprawl:** Adopting Paketo honors the adopt-first rule (`TODO.md` §66) instead of maintaining custom Dockerfiles across 9 language ecosystems.

## Consequences

- **Easier:** Zero-Dockerfile onboarding across 9 runtimes, reproducible OCI builds with automatic CycloneDX/SPDX SBOM metadata, minute-scale base-image CVE rebasing, and seamless Kaniko retirement.
- **Harder / Constrained:** Paketo builder/run images must be mirrored and digest-pinned on each platform release cadence, and repositories requiring exotic native OS packages still supply an explicit `Dockerfile` built by rootless Buildah.
- **Verification:** Covered offline by `tests/test-detect-app-source.py`, `tests/test-image-rebase.py`, `tests/test-cloud-arch.py`, and `tests/test-import-app.py`.
