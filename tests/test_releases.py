from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/eqtylab/vbuild-scan-action"
INITIAL = f"""# Changelog

## [Unreleased]

### Added

- First scan release.

[Unreleased]: {REPO}/commits/master
"""


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.changelog = self.directory / "CHANGELOG.md"
        self.changelog.write_text(INITIAL)

    def prepare(self, version="v0.1.0"):
        return subprocess.run(
            ["node", str(ROOT / "scripts/release-changelog.mjs"), version, "2026-10-20"],
            cwd=self.directory, capture_output=True, text=True,
        )

    def notes(self, version="v0.1.0"):
        return subprocess.run(
            [str(ROOT / "scripts/release-notes.sh"), version, str(self.changelog)],
            capture_output=True, text=True,
        )

    def test_first_release(self):
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.changelog.read_text(), f"""# Changelog

## [Unreleased]

## [0.1.0] - 2026-10-20

### Added

- First scan release.

[Unreleased]: {REPO}/compare/v0.1.0...master
[0.1.0]: {REPO}/releases/tag/v0.1.0
""")
        result = self.notes()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "### Added\n\n- First scan release.")

    def test_next_release_preserves_history(self):
        self.assertEqual(self.prepare().returncode, 0)
        self.changelog.write_text(self.changelog.read_text().replace(
            "## [Unreleased]\n", "## [Unreleased]\n\n### Fixed\n\n- Fix a scan.\n",
        ))
        result = self.prepare("v0.1.1")
        self.assertEqual(result.returncode, 0, result.stderr)
        text = self.changelog.read_text()
        self.assertIn("## [Unreleased]\n\n## [0.1.1] - 2026-10-20", text)
        self.assertIn(f"[Unreleased]: {REPO}/compare/v0.1.1...master", text)
        self.assertIn(f"[0.1.1]: {REPO}/compare/v0.1.0...v0.1.1", text)
        self.assertIn("## [0.1.0] - 2026-10-20\n\n### Added\n\n- First scan release.", text)
        self.assertEqual(self.notes("v0.1.1").stdout.strip(), "### Fixed\n\n- Fix a scan.")

    def test_invalid_preparation_leaves_changelog_unchanged(self):
        cases = [
            ("v0.1.0-rc.1", INITIAL, "stable versions only"),
            ("0.1.0", INITIAL, "stable versions only"),
            ("v0.1.0", INITIAL.replace("- First scan release.", ""), "no entries"),
            ("v0.1.0", INITIAL.replace("## [Unreleased]", "## Unreleased"), "heading"),
            ("v0.1.0", INITIAL.replace("/commits/master", "/tree/master"), "link"),
            ("v0.1.0", INITIAL + "\n## [0.1.0] - 2026-10-19\n", "already has"),
        ]
        for version, text, error in cases:
            with self.subTest(version=version, error=error):
                self.changelog.write_text(text)
                result = self.prepare(version)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
                self.assertEqual(self.changelog.read_text(), text)

    def test_notes_unwrap_prose_and_preserve_code(self):
        self.changelog.write_text("""# Changelog
## [Unreleased]
## [0.1.0] - 2026-10-20
### Added

- A scan with
  a wrapped description.

```yaml
uses: eqtylab/vbuild-scan-action@v0.1.0
```

## [0.0.1] - 2026-10-19
- Older notes must not be included.
""")
        result = self.notes()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), """### Added

- A scan with a wrapped description.

```yaml
uses: eqtylab/vbuild-scan-action@v0.1.0
```""")

    def test_missing_empty_or_unclosed_notes_fail(self):
        for text in [INITIAL, "## [0.1.0]\n\n### Added\n", "## [0.1.0]\n\n```\n- Unclosed.\n"]:
            with self.subTest(text=text):
                self.changelog.write_text(text)
                self.assertNotEqual(self.notes().returncode, 0)

    def test_stable_heading_is_required_but_candidates_use_unreleased(self):
        script = str(ROOT / "scripts/check-changelog.sh")
        result = subprocess.run([script, "v0.1.0", str(self.changelog)], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.prepare().returncode, 0)
        for version in ["v0.1.0", "v0.2.0-rc.1"]:
            result = subprocess.run([script, version, str(self.changelog)], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
