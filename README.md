# vbuild-scan-action

A reusable GitHub Action for security, compliance, and license scanning with optional TEE-attested provenance via [vbuild](https://github.com/eqtylab/vbuild).

## Versions

The planned first release is `v0.1.0`. Once published, pin all three actions to
that full version, for example `eqtylab/vbuild-scan-action@v0.1.0` or
`eqtylab/vbuild-scan-action/verify@v0.1.0`. Until then, `master` tracks unreleased
work, and existing `@master` references continue to work after releases are
introduced. See [CONTRIBUTING.md](CONTRIBUTING.md#releasing) for the release process.

## Scan credentials

With `attest: true`, VBuild initializes before scanning and finalizes in its post
step, including when a scan fails. Each completed scan appends a signed
`ComponentAttestation` whose subject contains:

```json
{
  "id": "urn:cid:<evaluated-resource>",
  "component": {
    "type": "EvaluationReportV1",
    "producer": "Trivy",
    "producerInfo": { "version": "<observed-version>" },
    "result": "pass",
    "report": "urn:cid:<embedded-report>"
  }
}
```

The report has signed name/asset metadata and is a computation output. Version
information is omitted when unavailable (ZAP's comes from the `@version` field
of its report, not from the `zap-version` input). `pass` means the completed
scanner met the configured policy; it does not mean the resource is free of
vulnerabilities. Credential proof verification is separate from that claim.
Per scanner, a result is only issued when it is established as follows:

| Scanner | `fail` | `pass` |
|---|---|---|
| Trivy (vulnerability, license, misconfiguration) | non-zero exit **and** the JSON report (`trivy-results.json`, `trivy-license-results.json`, `trivy-misconfig-results.json`) lists findings at the configured severities | exit 0 and no such findings in the report |
| Veracode pipeline scan | the scan completed (`scan_status: SUCCESS`), the action failed, and the results (the scanner's filtered results when present, which apply `veracode-baseline`) contain findings at `veracode-severity` | it completed, the action succeeded, and there are none |
| Veracode container scan | the severity check reported matches at `veracode-severity` and the results contain them | it reported none and the results contain none |
| ReversingLabs | `rl-secure scan` completed and the rl-json report's `report.info.file.quality.status` is `fail` | it completed and the status is `pass` |
| ZAP | the automation plan completed (exit 0, or 2 for plan warnings) and the report has alerts at or above `zap-fail-on-risk` | it completed and has no such alerts; with an empty `zap-fail-on-risk` a completed plan is a pass |
| Veracode DAST | downloaded results contain findings at or above the `veracode-dast-fail-on-severity` threshold | they contain none (a CLI exit 1 is accepted only alongside findings, which is how the CLI reports them) |

Anything else — a Trivy exit 1 without findings in its report (for example a
database download or registry error), a failed Veracode pipeline scan without
qualifying findings, a ZAP plan error (exit 1), a missing or unparseable report, an
unrecognised severity, a results file not produced by this run — is recorded
as `error` and no credential is issued. The text logs remain embedded as
evidence but never back a credential.

Repository scans evaluate the recorded input CID, and only for the tree VBuild
recorded. As each repository scanner's step begins (Trivy, the Trivy
misconfiguration scan, the Veracode upload and the ReversingLabs archive), the
action computes the working tree's CID the way VBuild computed the input CID
(`scripts/scanned-tree-cid.sh`: the same `vbuild-cli cid compute ./` against a
throwaway session, leaving out only `input-metadata.json`, which VBuild writes
afterwards, and the action's own top-level `scan-results/` and `rl-*`
directories). If the tree differs from the input CID, or cannot be identified,
that scanner's result is an error and gets no credential. A repository that
itself contains one of those paths therefore never gets repository
credentials. With `cargo-vendor: true`, the license scan additionally reads the
vendored dependency sources, which are not part of the input CID.

Image scans first resolve
`image` once to an immutable reference (`name@sha256:…`; an input pinned by
digest keeps its digest) with docker, skopeo or crane, and every
scanner scans that reference. The subject is an embedded image descriptor
holding that manifest digest plus the digests Trivy observed. Trivy's report
must list the manifest digest among its `RepoDigests`; a report without
repository digests, or no Trivy report at all, leaves the image unconfirmed.
The descriptor's CID identifies the descriptor, not the image bytes. A local image
that was never pushed is identified by its config digest instead, which must
equal the `ImageID` in Trivy's report and is re-checked after scanning. An
image that cannot be resolved or confirmed gets no credentials. Web
scans evaluate an embedded target descriptor: the ZAP target URL (with the
sites ZAP reported), or the Veracode DAST webhook and analysis run ID.
Policy thresholds are recorded in report metadata. Background Veracode DAST
runs are marked pending and receive no completed-result credential.
`scan-credentials-status.json` records issued, pending, and error outcomes.

The action uses vbuild-action `v0.18.0`, which includes the session-bound CLI,
scan credential support, keyless cosign signing and `parent-output-cids`.

Run `python3 -m unittest discover -s tests -v`; set `VBUILD_TEST_CLI` to a built
`vbuild` binary (vbuild-action's `dist/cli/vbuild`) to include the native integration tests (image/report credentials and the scanned-tree CID).

This repo contains three actions:

| Action | Path | Purpose |
|--------|------|---------|
| **Scan** | `eqtylab/vbuild-scan-action@master` | Trivy, Veracode, and ReversingLabs scanning |
| **Cosign Attest** | `eqtylab/vbuild-scan-action/cosign-attest@master` | Sign and attest scan results to a container image |
| **Verify** | `eqtylab/vbuild-scan-action/verify@master` | Verify all attestations on a container image |

## Scan Action

Runs Trivy vulnerability scanning with optional Veracode SAST/container scanning and ReversingLabs Spectra analysis. Supports both filesystem (`trivy fs`) and image (`trivy image`) scanning.

### Usage

```yaml
- uses: eqtylab/vbuild-scan-action@master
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
| `parent-jobs` | Job IDs in this run whose VBuild manifests this scan chains onto, such as the job that built the scanned image; their outputs become inputs of the scan (requires `attest: true`). With vbuild-action's `output-image` in that job, the built image and the scanned image are the same node | `''` |
| `cosign` | Attest the scan results and this job's VBuild manifest to `image` with cosign, signed as `cosign-signer` says; the image itself is not signed. Writes the Trivy SARIF report even without `sarif: true`. Needs `image`, `attest: true`, `packages: write` and a registry login in `~/.docker/config.json` before this step. The tag is resolved when the job ends; pass a digest reference to bind exactly the scanned image. The manifest uses vbuild-action's `https://eqtylab.io/vbuild/manifest/v1` type | `false` |
| `cosign-signer` | `keyless` (default): a Sigstore certificate for the job's GitHub identity, uploaded to the public Rekor log; needs `id-token: write`. `notary`: this job's notary key, off Rekor (verify with `--insecure-ignore-tlog=true`); the `verify` action checks only keyless signatures | `keyless` |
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
| `veracode-severity` | Severities that fail the build. Pipeline: `Very High, High, Medium, Low, Very Low`. Container: `Critical, High, Medium`. A value containing a space needs inner single quotes to survive the pipeline scan action's shell interpolation, e.g. `"'Very High,High'"`. Empty picks the set for the scan type: `'Very High,High'` for a pipeline scan (no `image`), `Critical,High` for a container scan. | `''` |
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
| `zap-fail-on-risk` | Lowest ZAP alert risk (`high`, `medium`, `low`, `informational`) that fails the build and the attested ZAP result. Empty reports alerts without failing on them. | `high` |
| `zap-spider-max-duration` | Spider max duration in minutes for the ZAP baseline scan | `5` |

### Image scanning credentials

When `image` is set, the action authenticates to the registry to pull the image for:
- Trivy image scanning (uses registry API directly, no local pull required)
- ReversingLabs scanning (requires the image to be exportable via `docker save` or `buildah push oci-archive`)
- Veracode container scanning (uses registry API directly)

For private registries, pass `registry-username`/`registry-password` inputs, or set `TRIVY_USERNAME`/`TRIVY_PASSWORD` as step-level env vars. The action uses these for `docker login` / `buildah login` before pulling, and Trivy reads `TRIVY_USERNAME`/`TRIVY_PASSWORD` natively (variables you set take precedence over the inputs). The inputs are passed only to the steps that use them; they are not exported to later steps of the job.

### Outputs

- **Step summary** with scan results from all enabled scanners
- **`scan-results/`** directory containing:
  - `trivy-results.sarif` — SARIF report (when `sarif: true`)
  - `security-scan-output.txt` — Trivy vulnerability output
  - `license-scan-output.txt` — license scan output (when `license-scanning: true`)
  - `trivy-results.json`, `trivy-license-results.json`, `trivy-misconfig-results.json` — Trivy JSON reports backing the credentials (when `attest: true`)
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
- **ReversingLabs**: fails when `rl-secure scan` does not complete (the policy quality status is reported in the summary and, with `attest: true`, decides the credential result)
- **Errors**: an unrecognised severity, an unparseable result, or a Veracode DAST run whose results cannot be evaluated fails the action rather than passing

---

## Cosign Attest Action

Signs a container image and attests scan results using [cosign](https://github.com/sigstore/cosign) with keyless Sigstore signing. Use this after pushing an image to attach scan results as OCI attestations.

### Usage

```yaml
- uses: eqtylab/vbuild-scan-action/cosign-attest@master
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
        uses: eqtylab/vbuild-scan-action@master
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

      - uses: eqtylab/vbuild-scan-action/cosign-attest@master
        with:
          image: ghcr.io/eqtylab/my-service:${{ needs.build-scan-push.outputs.image_tag }}
          vbuild-manifest: provenance/vbuild-manifest.json
```

---

## Verify Action

Verifies cosign signature and all scan attestations on a container image. Use this as a gate before promoting or deploying an image.

### Usage

```yaml
- uses: eqtylab/vbuild-scan-action/verify@master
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
        uses: eqtylab/vbuild-scan-action/verify@master
        with:
          image: ghcr.io/eqtylab/my-service:1.2.3

      - name: Deploy
        run: # only runs if all attestations are verified
```

To skip specific verifications (e.g., if ReversingLabs wasn't used):

```yaml
- uses: eqtylab/vbuild-scan-action/verify@master
  with:
    image: ghcr.io/eqtylab/my-service:1.2.3
    verify-rl: false
```
