# nais/attest-sign

A GitHub Action that generates a Software Bill of Materials (SBOM), creates attestations, and signs Docker images using container signing best practices.

## Overview

This action automates container image supply chain security by:
- Generating SBOMs in CycloneDX format with Trivy
- Signing images with cosign
- Creating attestations for vulnerability scanning results
- Caching database artifacts for performance optimization

**Prerequisites:**
- A **Linux runner** (x86_64 or arm64). The action installs Trivy, cosign and cyclonedx-cli as Linux binaries and uses `sudo`; it does not run on macOS or Windows runners.
- Authentication to the registry where attestations and signatures are uploaded.

## Inputs

| Input | Required | Default | Description |
|-------|----------|---------|-------------|
| `image_ref` | ✅ Yes | - | Full image reference in the form `<image>@<digest>` (e.g., `europe-north1-docker.pkg.dev/nais-io/nais/images/app@sha256:abc123...`) |
| `sbom` | ❌ No | `auto-generate-for-me-please.json` | Path to existing SBOM in CycloneDX format. If not provided, SBOM is auto-generated from the image manifest. |
| `additional_sboms` | ❌ No | `''` | Newline-separated list of extra CycloneDX SBOM files to merge with the primary SBOM before attestation. Missing files fail the action. |
| `sbom_check` | ❌ No | `warn` | How the SBOM is normalized and checked before attestation: `warn` normalizes it and reports schema errors and lint findings without failing the build; `error` normalizes it and fails the build on a schema error or a lint **problem** (a broken dependency graph) — advisory **notes** (components sharing a `purl`, an unreviewed spec version) never fail; `off` skips normalization and checking entirely (SBOM merge still runs if `additional_sboms` is set). See [How It Works](#how-it-works) §6. |
| `base_image` | ❌ No | `true` | Attest the image's base image (its final `FROM`), found in BuildKit's SLSA provenance. Best effort: never fails the build. See [Base image attestation](#base-image-attestation). |
| `trivy_java_db_repositories` | ❌ No | `europe-north1-docker.pkg.dev/nais-io/github-ptc/aquasecurity/trivy-java-db:1,public.ecr.aws/aquasecurity/trivy-java-db,ghcr.io/aquasecurity/trivy-java-db:1` | Comma-separated list of container registries to use for Trivy Java DB mirror fallback |

## Outputs

| Output | Description |
|--------|-------------|
| `sbom` | Path to the generated, provided, or merged SBOM in CycloneDX JSON format |
| `base_image` | The attested base image as JSON, e.g. `{"name":"cgr.dev/chainguard/static","tag":"latest","digest":"sha256:…"}`; empty if none was attested |

## Usage

### Basic Example

```yaml
env:
  registry: "some.registry/images"
  image: "myimage"

jobs:
  build_push_sign:
    runs-on: "ubuntu-latest"
    steps:
      - name: "Checkout"
        uses: actions/checkout@v4

      - name: "Authenticate to Google Cloud"
        # ... your authentication step ...

      - name: "Login to registry"
        # ... your registry login step ...

      - name: "Build and push"
        id: "build_push"
        # ... your build and push step ...
        # Must output 'digest' (e.g., sha256:abc123...)

      - name: "Attest and sign"
        uses: nais/attest-sign@v1.x.x
        with:
          image_ref: ${{ env.registry }}/${{ env.image }}@${{ steps.build_push.outputs.digest }}
```

### With Pre-generated SBOM

```yaml
- name: "Attest and sign"
  uses: nais/attest-sign@v1.x.x
  with:
    image_ref: ${{ env.registry }}/${{ env.image }}@${{ steps.build_push.outputs.digest }}
    sbom: ./sbom.json
```

### With merged SBOMs

```yaml
- name: "Attest and sign"
  uses: nais/attest-sign@v1.x.x
  with:
    image_ref: ${{ env.registry }}/${{ env.image }}@${{ steps.build_push.outputs.digest }}
    sbom: auto-generate-for-me-please.json
    additional_sboms: |
      frontend-sbom.json
      backend-sbom.json
```

Use this when you want one combined CycloneDX SBOM with both image dependencies and application dependencies. `byosbom` still accepts one file, so this action merges the SBOMs before attestation.

## How It Works

1. **Validation**: Ensures the image reference is in the correct format (`<image>@<digest>`)
2. **Trivy Java DB Caching**: Fetches and caches the Trivy Java database using multiple repository mirrors to avoid rate limiting
3. **SBOM Generation**: Uses a pinned Trivy release to scan the image and generate a CycloneDX SBOM unless one is provided
4. **SBOM Merge**: Merges the primary SBOM with any extra CycloneDX SBOM files if `additional_sboms` is set
5. **SBOM Normalization**: Unless `sbom_check: off`:
   - folds duplicate components (exact same `bom-ref`) into one, unioning their `properties`, and de-duplicates / merges `dependencies` and `dependsOn` entries. Trivy emits a package as several components sharing one `bom-ref` when it is present in multiple image layers, which makes the BOM invalid and causes downstream consumers such as Dependency-Track to reject the attestation.
   - leaves SBOM files without these duplicates byte-for-byte unchanged. When duplicates are found, the normalized JSON may have different formatting and array order.
   - preserves the declared CycloneDX version. Trivy emits CycloneDX 1.7 from v0.71, which is supported by Dependency-Track 4.14.4.

   In `warn` mode a normalization failure is logged and the SBOM is attested as-is; in `error` mode it fails the build.
6. **SBOM Validation**: Unless `sbom_check: off`, runs CycloneDX schema validation and lint checks on the normalized SBOM. Findings come in two tiers: **problems** (schema-invalid BOM, or a dependency graph that references an unknown `bom-ref`) fail the build under `sbom_check: error`; **notes** (multiple components sharing a `purl` — which Trivy emits for multi-parent packages and which strict consumers such as Dependency-Track may reject — and CycloneDX spec versions outside the reviewed range 1.4–1.7) are reported for visibility but never fail the build. `warn` reports both tiers without failing.
7. **Security Signing**: Uses cosign (v3.1.4) to sign the image and create attestations with the final SBOM
8. **Base Image Attestation**: Unless `base_image: false`, attests the image's base image (see below)
9. **Output**: Returns the final SBOM path and the attested base image for downstream use

Trivy is installed directly from GitHub Releases and checked against pinned SHA-256 hashes before installation. This is a temporary workaround for the upstream installer's `get.trivy.dev` dependency. Installation and scan failures still fail the build. When updating Trivy, change only the version and both architecture hashes in `scripts/trivy-release.sh`.

### Base image attestation

`docker/build-push-action` attaches SLSA provenance to the image index by default. It names every
image the build pulled, in any stage, but not which one is the final `FROM`.
`scripts/base-image.sh` reads the provenance of the `linux/amd64` image (else the first image in
the index) and picks the named image whose layers the image's layers start with; with several,
the longest prefix wins, so `FROM my-base` beats the image `my-base` was built from. Docker Hub
images are read through `mirror.gcr.io` when it has them.

The result is attested with cosign, keyless like the SBOM, as predicate type
`https://nais.io/attestations/base-image/v1`:

```json
{"name": "cgr.dev/chainguard/static", "tag": "latest", "digest": "sha256:…"}
```

Docker Hub images are named `docker.io/<namespace>/<name>`. `tag` is empty if the build referred
to the base by digest only, or by several tags. Verify it like the SBOM attestation:

```bash
cosign verify-attestation --type https://nais.io/attestations/base-image/v1 \
  --certificate-identity-regexp '^https://github.com/<org>/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <image>@<digest>
```

The step runs after the image is signed and its SBOM attested, and never fails the build:

- No attestation is made, with a notice, when the base cannot be known: the image is not an
  index, has no provenance (provenance disabled, or the `docker` build driver), no named image is
  a base of it (`FROM scratch`), or two different images fit equally well (`FROM` an image that
  only adds labels).
- Any other failure is a warning and no attestation: an unreachable registry, or any named image
  that cannot be read, since it might be the base. A guess could attest the wrong base.
- Finding the base is cut off after 2 minutes and attesting it after 5. `scripts/deadline.sh`
  stops the command and every process it started, so no `oras` or `cosign` outlives the step.

### Performance Optimization

- **Multi-mirror Java DB**: Automatically falls back through multiple registries if the primary source is unavailable or rate-limited
- **Database Caching**: Caches the Trivy Java DB between runs to significantly reduce scan time
- **Cache Key Strategy**: Uses the Trivy Java DB digest as cache key to automatically update when the database is refreshed (weekly)

## Security Considerations

- Image references must include a digest (`@sha256:...`) for reproducibility
- Provided SBOM files must exist before the action runs, except `auto-generate-for-me-please.json`
- Missing files in `additional_sboms` fail the action immediately
- All dependencies (cosign, Trivy, ORAS) are pinned to specific versions
- Signatures and attestations are stored in the container registry alongside the image

## Caching Strategy

The action caches the `trivy-java-db` artifact which is updated weekly by the Trivy project. For optimal security updates:
- Cache is automatically invalidated when the database digest changes
- No manual cache management is required
- Significantly reduces GitHub API rate limiting impact on subsequent runs

## Commit Message Convention

Releases are managed by [release-please](https://github.com/googleapis/release-please) based on [Conventional Commits](https://www.conventionalcommits.org/). Commit type determines the changelog section and version bump, so use the type that matches the actual change:

- `fix:` — bug fixes (patch bump)
- `feat:` — new features (minor bump)
- `build(deps):` / `chore(deps):` — pinned tool or dependency version bumps (e.g. Trivy, cosign), including manual updates that aren't from Dependabot
- `chore:`, `docs:`, `style:`, `refactor:`, `test:`, `ci:` — no release triggered

Do not use `fix:` for a version bump alone; it misrepresents the change as a bug fix in the changelog.
