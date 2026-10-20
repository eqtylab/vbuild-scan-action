# Contributing to vbuild-scan-action

The scan, cosign-attest and verify actions are composite actions. Release tags
point directly at source commits; there is no build step or generated branch.
All three actions share the same version.

Run the tests with `python3 -m unittest discover -s tests -v`. Set
`VBUILD_TEST_CLI` to a built `vbuild-cli` to include the native integration tests.
[Test scan action](.github/workflows/test.yaml) also checks real TEE credentials.

## Changelog

Add user-visible changes under `Unreleased` in [CHANGELOG.md](CHANGELOG.md), using
the Keep a Changelog categories (`Added`, `Changed`, `Fixed`, `Removed`,
`Deprecated`, `Security`) as needed. Mark incompatible changes with **Breaking:**
and explain the migration. Ordinary PRs do not assign release dates or versions.

The Git tag is the action version. Use full versions such as `v0.1.0`; there
are no moving major-version tags. `v0.1.0` is the planned first release: the
action has no previous releases and its interface is still evolving. Later
releases follow Semantic Versioning, with incompatible changes incrementing
the minor version while the major version is zero.

## Releasing

Before the first release, replace the development VBuild runtime pin in
`action.yaml` and `.github/workflows/test.yaml` with a reviewed vbuild-action
release that includes scan credentials. The current pin and its source are
documented in the README. Confirm that Test scan action passes on `master`.

Stable releases use the same two-step process as vbuild-action:

1. Run [Prepare release](.github/workflows/prepare-release.yml) with the version,
   initially `v0.1.0`. It moves the `Unreleased` entries into a dated section,
   updates links and opens a `Release v0.1.0` PR from `release/v0.1.0` to `master`.
   Enable **Allow GitHub Actions to create and approve pull requests** in the
   repository's Actions settings first.
2. Review the release notes and date. GitHub does not start checks for PRs
   opened with its workflow token; run Test scan action and Changelog on the
   release branch from the Actions tab, or close and reopen the PR.
3. Merge the PR. [Release](.github/workflows/release.yml) tags the merged source
   and creates a GitHub release using that version's changelog section.

For a candidate such as `v0.1.0-rc.1`, run Release by hand with the version and
source ref. Candidates keep their notes under `Unreleased` and are marked as
pre-releases. Their initial release notes identify the source commit.

If tagging succeeds but publishing fails, rerun the failed job or dispatch
Release with the same version. It publishes the existing tag using that tag's
changelog; it does not move the tag. Already published versions are rejected.
Older stable versions are not marked Latest. An ordinary changelog merge does
not recreate deleted GitHub releases.
