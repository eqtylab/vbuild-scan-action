# vbuild-scan-action

A reusable GitHub Action for security, compliance, and license scanning with optional TEE-attested provenance via [vbuild](https://github.com/eqtylab/vbuild).

This repo contains three actions:

| Action | Path | Purpose |
|--------|------|---------|
| **Scan** | `eqtylab/vbuild-code-scanning@master` | Trivy, Veracode, and ReversingLabs scanning |
| **Cosign Attest** | `eqtylab/vbuild-code-scanning/cosign-attest@master` | Sign and attest scan results to a container image |
| **Verify** | `eqtylab/vbuild-code-scanning/verify@master` | Verify all attestations on a container image |

## Scan Action

Runs Trivy vulnerability scanning with optional Veracode SAST/container scanning and ReversingLabs Spectra analysis. Supports both filesystem (`trivy fs`) and image (`trivy image`) scanning.

### Usage

```yaml
- uses: eqtylab/vbuild-code-scanning@master
  with:
    sarif: true
    attest: true        # vbuild TEE attestation (requires vbuild runner)
    image: my-image     # scan a container image instead of filesystem
    veracode: true
    veracode-api-id: ${{ secrets.VERACODE_API_ID }}
    veracode-api-key: ${{ secrets.VERACODE_API_KEY }}
    rl-scanner: true
    rl-encoded-license: ${{ secrets.RLSECURE_ENCODED_LICENSE }}
    rl-site-key: ${{ secrets.RLSECURE_SITE_KEY }}
```

### Inputs

| Input | Description | Default |
|-------|-------------|---------|
| `trivy-severity` | Comma-separated Trivy severities that fail the build | `HIGH,CRITICAL` |
| `sarif` | Generate a SARIF report | `false` |
| `attest` | Attest scan results with vbuild (requires TEE runner) | `false` |
| `signer` | DID signer for vbuild attestation | `vcomp-notary` |
| `artifact-name` | Name for the provenance artifact | `code-scan-provenance` |
| `results-artifact-name` | Name for the scan results artifact | `scan-results` |
| `license-scanning` | Enable license scanning (reports restricted/unknown licenses) | `false` |
| `license-severity` | Severities for license scanning (UNKNOWN = unidentifiable) | `HIGH,CRITICAL,UNKNOWN` |
| `ignored-licenses` | Comma-separated licenses to ignore | `''` |
| `cargo-vendor` | Vendor Rust sources for license detection (filesystem scans only) | `false` |
| `upload-artifact` | Upload scan results as a GitHub Actions artifact | `true` |
| `install-trivy` | Install Trivy if not already in PATH | `true` |
| `trivy-version` | Trivy version to install | `0.69.3` |
| `image` | Docker image to scan (uses `trivy image` instead of `trivy fs`) | `''` |
| `registry-username` | Container registry username for pulling images (falls back to `TRIVY_USERNAME` env var). Required when `image` is set and the registry is private. | `''` |
| `registry-password` | Container registry password/token for pulling images (falls back to `TRIVY_PASSWORD` env var). Required when `image` is set and the registry is private. | `''` |
| `misconfig` | Enable Trivy misconfiguration scanning (Helm, Dockerfile, Terraform, etc.) — filesystem scans only | `false` |
| `exclude-dirs` | Space-separated directories to exclude from Veracode and ReversingLabs source zips | `''` |
| `veracode` | Enable Veracode scanning (pipeline scan for source, container scan for images) | `false` |
| `veracode-severity` | Severities that fail the build. Pipeline: `Very High, High, Medium, Low, Very Low`. Container: `Critical, High, Medium`. A value containing a space needs inner single quotes to survive the pipeline scan action's shell interpolation, e.g. `"'Very High,High'"`. The default is a container severity set that pipeline scans reject. | `Critical,High` |
| `veracode-baseline` | Path to a pipeline scan results file whose findings are treated as known. Matching flaws are filtered out and only additional flaws fail the build. | `''` |
| `veracode-api-id` | Veracode API ID | `''` |
| `veracode-api-key` | Veracode API Key | `''` |
| `rl-scanner` | Enable ReversingLabs Spectra scanning | `false` |
| `rl-encoded-license` | Base64-encoded rl-secure license | `''` |
| `rl-site-key` | ReversingLabs site key | `''` |
| `rl-package-url` | ReversingLabs package URL (`project/package@version`) | `ci/scan@latest` |
| `rl-triage-file` | Path to a repository-level rl-secure policy file (e.g. `.rl-secure/triage.policy`) used to triage/suppress findings. Copied to `<store>/.rl-secure/.repository-policy.info` before scanning. See [rl-secure policy configuration](https://docs.secure.software/cli/configuration/policy-configuration). | `''` |
| `zap` | Enable OWASP ZAP baseline DAST scan against a running web target | `false` |
| `zap-target` | URL of the running application to scan (required when `zap: true`) | `''` |
| `zap-rules-file` | Optional path to a ZAP rules config file to tune alert severities | `''` |
| `zap-version` | OWASP ZAP version to install | `2.16.1` |
| `zap-spider-max-duration` | Spider max duration in minutes for the ZAP baseline scan | `5` |

### Image scanning credentials

When `image` is set, the action authenticates to the registry to pull the image for:
- Trivy image scanning (uses registry API directly, no local pull required)
- ReversingLabs scanning (requires the image to be exportable via `docker save` or `buildah push oci-archive`)
- Veracode container scanning (uses registry API directly)

For private registries, pass `registry-username`/`registry-password` inputs, or set `TRIVY_USERNAME`/`TRIVY_PASSWORD` as step-level env vars. The action uses these for `docker login` / `buildah login` before pulling, and Trivy reads `TRIVY_USERNAME`/`TRIVY_PASSWORD` natively.

### Outputs

- **Step summary** with scan results from all enabled scanners
- **`scan-results/`** directory containing:
  - `trivy-results.sarif` — SARIF report (when `sarif: true`)
  - `security-scan-output.txt` — Trivy vulnerability output
  - `license-scan-output.txt` — license scan output (when `license-scanning: true`)
  - `veracode-pipeline-results.json` — Veracode findings (when `veracode: true`, source scan)
  - `veracode-results.sarif` — Veracode SARIF (when `veracode: true`, source scan)
  - `veracode-container-results.json` — Veracode findings (when `veracode: true`, image scan)
  - `rl-results.json` — ReversingLabs report (when `rl-scanner: true`)
  - `rl-results.sarif` — ReversingLabs SARIF (when `rl-scanner: true`)
  - `rl-report/` — Full RL reports including HTML viewer
- **VBuild provenance artifact** with SLSA attestation and Sigstore signature (when `attest: true`)

### Exit Code

The action fails (non-zero exit) if any enabled scanner reports high/critical findings:
- **Trivy**: fails on HIGH/CRITICAL vulnerabilities
- **Veracode Pipeline Scan**: fails on Very High/High severity flaws
- **Veracode Container Scan**: fails on high/critical severity findings
- **ReversingLabs**: fails based on rl-secure policy (quality status)

---

## Cosign Attest Action

Signs a container image and attests scan results using [cosign](https://github.com/sigstore/cosign) with keyless Sigstore signing. Use this after pushing an image to attach scan results as OCI attestations.

### Usage

```yaml
- uses: eqtylab/vbuild-code-scanning/cosign-attest@master
  with:
    image: ghcr.io/eqtylab/my-service:sha-abc1234
    scan-results-path: scan-results
    vbuild-manifest: provenance/vbuild-manifest.json  # optional
```

Requires `id-token: write` permission for keyless signing and registry login before use.

### Inputs

| Input | Description | Default |
|-------|-------------|---------|
| `image` | Docker image reference to attest (required) | — |
| `scan-results-path` | Path to scan-results directory | `scan-results` |
| `vbuild-manifest` | Path to vbuild-manifest.json for provenance attestation | `''` |
| `cosign-version` | Cosign version to install | `2.4.3` |
| `sign-image` | Cosign sign the image (base signature) | `true` |

### Attestation Types

The action attests whichever result files exist in the scan-results directory:

| File | Attestation Type |
|------|-----------------|
| `trivy-results.sarif` | `vuln` |
| `veracode-pipeline-results.json` or `veracode-container-results.json` | `https://veracode.com/scan/v1` |
| `rl-results.json` | `https://reversinglabs.com/spectra/v1` |
| `rl-results.sarif` | `https://reversinglabs.com/spectra/sarif/v1` |
| vbuild-manifest.json (via `vbuild-manifest` input) | `https://eqtylab.io/vbuild/manifest/v1` |

### Example: Scan, Push, Attest

```yaml
jobs:
  build-scan-push:
    runs-on: vbuild
    permissions:
      contents: read
      id-token: write
    outputs:
      image_tag: ${{ steps.tag.outputs.tag }}
    steps:
      - uses: actions/checkout@v4

      - run: make image.all

      - name: Scan local image
        uses: eqtylab/vbuild-code-scanning@master
        with:
          image: my-service
          sarif: true
          attest: true
          signer: vcomp-notary

      - run: make image.all.push

  cosign-attest:
    needs: build-scan-push
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: code-scan-provenance-results
          path: scan-results/

      - uses: actions/download-artifact@v4
        with:
          name: code-scan-provenance
          path: provenance/

      - name: Log in to registry
        run: echo "${{ secrets.GHCR_PAT }}" | docker login ghcr.io -u ${{ github.actor }} --password-stdin

      - uses: eqtylab/vbuild-code-scanning/cosign-attest@master
        with:
          image: ghcr.io/eqtylab/my-service:${{ needs.build-scan-push.outputs.image_tag }}
          vbuild-manifest: provenance/vbuild-manifest.json
```

---

## Verify Action

Verifies cosign signature and all scan attestations on a container image. Use this as a gate before promoting or deploying an image.

### Usage

```yaml
- uses: eqtylab/vbuild-code-scanning/verify@master
  with:
    image: ghcr.io/eqtylab/my-service:sha-abc1234
```

Requires `id-token: write` permission for cosign verification.

### Inputs

| Input | Description | Default |
|-------|-------------|---------|
| `image` | Docker image reference to verify (required) | — |
| `certificate-identity` | Regexp to match certificate identity | auto-derived from `github.repository` |
| `certificate-oidc-issuer` | Expected OIDC issuer | `https://token.actions.githubusercontent.com` |
| `cosign-version` | Cosign version to install | `2.4.3` |
| `verify-signature` | Verify cosign image signature | `true` |
| `verify-trivy` | Verify Trivy scan attestation | `true` |
| `verify-veracode` | Verify Veracode scan attestation | `true` |
| `verify-rl` | Verify ReversingLabs scan attestation | `true` |
| `verify-vbuild` | Verify vbuild TEE provenance attestation | `true` |

### Example: Verify Before Deploy

```yaml
jobs:
  verify-and-deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - name: Verify all attestations
        uses: eqtylab/vbuild-code-scanning/verify@master
        with:
          image: ghcr.io/eqtylab/my-service:1.2.3

      - name: Deploy
        run: # only runs if all attestations are verified
```

To skip specific verifications (e.g., if ReversingLabs wasn't used):

```yaml
- uses: eqtylab/vbuild-code-scanning/verify@master
  with:
    image: ghcr.io/eqtylab/my-service:1.2.3
    verify-rl: false
```
