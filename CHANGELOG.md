# Changelog

## [Unreleased]

## [0.3.0] - 2026-11-10

### Changed

- **Breaking:** `cosign: true` signs keyless by default, so the attestations name the
  repository and workflow and the `verify` action can check them; the job
  needs `id-token: write`. `cosign-signer: notary` keeps the notary key.
- Uses vbuild-action `v0.18.0`.

### Fixed

- An image scan chained with `parent-jobs` onto the job that built the image no
  longer describes the image a second time. The image's node keeps the build's
  single metadata record, so viewers no longer show one of two differing names.
  The scan's resolved manifest digest moves to its report's metadata
  (`imageManifestDigest`). Needs vbuild-action's `parent-output-cids` output.

## [0.2.0] - 2026-11-04

### Added

- `cosign: true` attests an image scan's results and its VBuild manifest to the scanned image with cosign, signed through the runner notary with the job's own key (vbuild-action `cosign-image`), so no OIDC token or Fulcio certificate is involved. It writes the Trivy SARIF report even without `sarif: true`, and fails early without `attest: true` and an image. The `verify` action can't check these attestations yet.

### Changed

- Update vbuild-action from `v0.16.0` to `v0.17.0`.

## [0.1.0] - 2026-10-28

### Changed

- Update vbuild-action from development runtime `42b9662f10cf35f45b7ed611182454c6d947c18a` to release `v0.16.0`.

### Added

- Add changelog-based release preparation, version tags and GitHub releases for all three actions. The first release will be `v0.1.0`.

- `veracode-severity` defaults to the set for the scan type: `'Very High,High'` for a pipeline (source) scan, `Critical,High` for a container scan. The old default, `Critical,High`, is a container set: a source scan that left it unset ran the pipeline scan with severities it does not recognise, so its Very High and High findings did not fail the build, and its Veracode credential was an error ("unrecognised pipeline scan severity 'Critical'"). An explicit value is used as given.
- Start VBuild before scanners run and append signed `ComponentAttestation` / `EvaluationReportV1` credentials to its final manifest.
- Register embedded, named scan reports as computation outputs, preserving failing scan results and excluding incomplete background analyses from completed claims.
- Identify scanned container images with immutable OCI/config digests instead of attesting repository bytes as the image.
- Issue a Trivy, ReversingLabs, Veracode pipeline/container, ZAP, or Veracode DAST result only when its structured report establishes it; scanner errors, unknown severities, and unparseable or stale results are recorded as errors.
- Resolve an attested image to one digest that every scanner scans, and attest web scans against a descriptor of the scanned target.
- Add `zap-fail-on-risk` (default `high`) to fail on ZAP alerts at or above a risk level.
- Issue repository scan credentials only when the tree each scanner read has the CID VBuild recorded as the input; a workspace changed after VBuild recorded it is an error.
- Cross-check the Veracode container severity check against the matches in its report, and confirm an image's manifest digest from Trivy's `RepoDigests` (a local image's config digest from its `ImageID`) instead of accepting it unverified.
- Add `parent-jobs` to chain a scan onto earlier VBuild jobs in the run, so an image scan links to the job that built the image.
- Register a scanned container image with asset type `Binary`, which the viewer recognizes, instead of `Container`, identified by its image ID alone (`{"imageId":…,"type":"OCIImage"}`, the bytes vbuild-action's `output-image` writes); its reference and digests move to its metadata. A scan chained with `parent-jobs` onto the job that built the image takes that job's image output as its input.
- Pass inputs to run scripts through environment variables instead of interpolating them into the scripts, and stop exporting `registry-username`/`registry-password` to later steps through `GITHUB_ENV`.

[Unreleased]: https://github.com/eqtylab/vbuild-scan-action/compare/v0.3.0...master
[0.3.0]: https://github.com/eqtylab/vbuild-scan-action/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/eqtylab/vbuild-scan-action/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/eqtylab/vbuild-scan-action/releases/tag/v0.1.0
