# vbuild-scan-action

A reusable GitHub Action for security, compliance, and license scanning with optional TEE-attested provenance via [vbuild](https://github.com/eqtylab/vbuild).

## Usage

```yaml
- uses: eqtylab/vbuild-scan-action@v1
  with:
    sarif: true    # generate SARIF report
    attest: true   # attest results with vbuild (requires TEE runner)
```

## Inputs

| Input | Description | Default |
|-------|-------------|---------|
| `severity` | Comma-separated severities to scan for | `HIGH,CRITICAL` |
| `sarif` | Generate a SARIF report | `false` |
| `attest` | Attest scan results with vbuild (requires TEE runner) | `false` |
| `signer` | DID signer for vbuild attestation | `vcomp-notary` |
| `artifact-name` | Name for the provenance artifact | `code-scan-provenance` |
| `license-scanning` | Enable license scanning (restricted/unknown licenses only) | `false` |
| `license-severity` | Severities for license scanning (`UNKNOWN` = unidentifiable) | `HIGH,CRITICAL,UNKNOWN` |
| `ignored-licenses` | Comma-separated licenses to ignore (e.g. `LGPL-2.1,MIT`) | `''` |
| `cargo-vendor` | Vendor Rust dependency sources before scanning so trivy detects licenses from source files via `--license-full` (requires `cargo` in PATH) | `false` |
| `install-trivy` | Install Trivy if not already in PATH | `true` |

## Outputs

- **Step summary** with scan results and vulnerability counts
- **`scan-results/security-scan-output.txt`** — vulnerability scan output
- **`scan-results/license-scan-output.txt`** — license scan output (when `license-scanning: true`)
- **`scan-results/trivy-results.sarif`** — SARIF report (when `sarif: true`)
- **VBuild provenance artifact** with SLSA attestation and Sigstore signature (when `attest: true`)

## Example: PR + Main Branch Pattern

A typical setup runs two jobs — a lightweight PR check and a comprehensive attested scan on main:

```yaml
jobs:
  scan-pr:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: eqtylab/vbuild-scan-action@v1
        with:
          sarif: false
          attest: false

  scan-main:
    if: github.ref == 'refs/heads/main'
    runs-on: vbuild  # TEE-enabled runner
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@v4
      - uses: eqtylab/vbuild-scan-action@v1
        with:
          sarif: true
          attest: true
        continue-on-error: true  # report findings without blocking
```

## Using with Nix

If your project provides Trivy via a Nix dev shell, set `install-trivy: false` and export the dev shell to `PATH` first:

```yaml
- name: Build nix shell and export to PATH
  run: nix develop .#default -c bash -c 'echo $PATH' | tr ':' '\n' >> $GITHUB_PATH

- uses: eqtylab/vbuild-scan-action@v1
  with:
    install-trivy: false
```

This ensures the same Trivy version is used in CI as locally via the Nix dev shell.

## Viewing Attested Results

After a run with `attest: true`, the workflow summary includes a **VBuild Viewer** link to visualize the integrity graph, provenance chain, and embedded scan artifacts. Open the link in Firefox or Chrome (very long URL — some browsers may not handle it).
