import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("claims", Path(__file__).resolve().parents[1] / "scripts/issue-credentials.py")
claims = importlib.util.module_from_spec(spec)
spec.loader.exec_module(claims)


class ClaimsTest(unittest.TestCase):
    def test_success_is_not_inferred_from_missing_exit_code(self):
        self.assertIsNone(claims.result_for({"STEP": "success"}, "EXIT", "STEP"))
        self.assertEqual(claims.result_for({"STEP": "failure"}, "EXIT", "STEP"), "fail")
        self.assertEqual(claims.result_for({"STEP": "success", "EXIT": "0"}, "EXIT", "STEP"), "pass")
        self.assertEqual(claims.result_for({"STEP": "success", "EXIT": "1"}, "EXIT", "STEP"), "fail")

    def test_veracode_policy_success_requires_completed_execution(self):
        env = {"SCAN_VERACODE_OUTCOME": "success"}
        self.assertIsNone(claims.result_for(env, None, "SCAN_VERACODE_OUTCOME"))
        env["SCAN_VERACODE_EXECUTION_OUTCOME"] = "failure"
        self.assertEqual(claims.result_for(env, None, "SCAN_VERACODE_OUTCOME"), "fail")
        env["SCAN_VERACODE_EXECUTION_OUTCOME"] = "success"
        self.assertEqual(claims.result_for(env, None, "SCAN_VERACODE_OUTCOME"), "pass")

    def test_checked_exit_codes_never_pass_on_error(self):
        env = {"STEP": "failure", "SCAN_VERACODE_OUTCOME": "failure", "SCAN_VERACODE_EXECUTION_OUTCOME": "success"}
        for code, expected in (("0", "pass"), ("1", "fail"), ("2", None), (None, None)):
            if code is not None:
                env["VERACODE_DAST_EXIT_CODE"] = env["VERACODE_CONTAINER_EXIT_CODE"] = code
            self.assertEqual(claims.result_for(env, "VERACODE_DAST_EXIT_CODE", "STEP"), expected)
            self.assertEqual(claims.result_for(env, "VERACODE_CONTAINER_EXIT_CODE", "SCAN_VERACODE_OUTCOME"), expected)
        env["SCAN_VERACODE_EXECUTION_OUTCOME"] = "failure"
        env["VERACODE_CONTAINER_EXIT_CODE"] = "0"
        self.assertIsNone(claims.result_for(env, "VERACODE_CONTAINER_EXIT_CODE", "SCAN_VERACODE_OUTCOME"))

    def test_trivy_result_must_match_structured_report(self):
        with tempfile.TemporaryDirectory() as temp:
            report = Path(temp) / "trivy-results.json"
            findings = {"SchemaVersion": 2, "Results": [{"Vulnerabilities": [{"Severity": "LOW"}, {"Severity": "HIGH"}]}]}
            report.write_text(json.dumps(findings))
            env = {"SCAN_TRIVY_SEVERITY": "HIGH,CRITICAL"}
            self.assertEqual(claims.assess("trivy", "fail", report, env), "fail")
            with self.assertRaises(claims.Unverified):
                claims.assess("trivy", "pass", report, env)
            report.write_text(json.dumps({"SchemaVersion": 2, "Results": [{"Vulnerabilities": [{"Severity": "LOW"}]}]}))
            self.assertEqual(claims.assess("trivy", "pass", report, env), "pass")
            with self.assertRaises(claims.Unverified):
                claims.assess("trivy", "fail", report, env)
            report.write_text(json.dumps({"SchemaVersion": 2, "Results": [{"Misconfigurations": [{"Severity": "HIGH", "Status": "PASS"}]}]}))
            with self.assertRaises(claims.Unverified):
                claims.assess("trivy-misconfig", "fail", report, env)
            report.write_text(json.dumps({"SchemaVersion": 2, "Results": [{"Licenses": [{"Severity": "UNKNOWN"}]}]}))
            self.assertEqual(claims.assess("trivy-license", "fail", report, {"SCAN_LICENSE_SEVERITY": "HIGH,UNKNOWN"}), "fail")
            for broken in ("{}", "not json", "[]"):
                report.write_text(broken)
                with self.assertRaises(claims.Unverified):
                    claims.assess("trivy", "pass", report, env)

    def test_reversinglabs_result_comes_from_policy_status(self):
        with tempfile.TemporaryDirectory() as temp:
            report = Path(temp) / "rl-results.json"
            for status in ("pass", "fail"):
                report.write_text(json.dumps({"report": {"info": {"file": {"quality": {"status": status}}}}}))
                self.assertEqual(claims.assess("reversinglabs", "pass", report, {}), status)
            with self.assertRaises(claims.Unverified):
                claims.assess("reversinglabs", "fail", report, {})  # rl-secure scan step failed
            for body in ({}, {"report": {"info": {"file": {"quality": {"status": "warning"}}}}}):
                report.write_text(json.dumps(body))
                with self.assertRaises(claims.Unverified):
                    claims.assess("reversinglabs", "pass", report, {})

    def test_veracode_pipeline_result_needs_a_completed_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            report = Path(temp) / "veracode-pipeline-results.json"
            env = {"SCAN_VERACODE_SEVERITY": "Very High, High"}
            def check(body, result, extra=None):
                report.write_text(json.dumps(body))
                return claims.assess("veracode", result, report, {**env, **(extra or {})})
            high = {"scan_status": "SUCCESS", "findings": [{"severity": 2}, {"severity": 4}]}
            self.assertEqual(check(high, "fail"), "fail")
            self.assertEqual(check({"scan_status": "SUCCESS", "findings": [{"severity": 3}]}, "pass"), "pass")
            for body, result, extra in [
                    ({"scan_status": "SUCCESS", "findings": [{"severity": 3}]}, "fail", None),  # action errored
                    (high, "pass", None),
                    ({"scan_status": "FAILURE", "findings": [{"severity": 5}]}, "fail", None),
                    ({"findings": []}, "pass", None),
                    (high, "fail", {"SCAN_VERACODE_SEVERITY": "Critical,High"}),  # container severities
                    (high, "fail", {"SCAN_VERACODE_BASELINE": "baseline.json"})]:  # no filtered output
                with self.assertRaises(claims.Unverified):
                    check(body, result, extra)
            # The scanner's filtered output (baseline applied) decides when present.
            (Path(temp) / "veracode-pipeline-filtered-results.json").write_text(json.dumps({"findings": []}))
            self.assertEqual(check(high, "pass", {"SCAN_VERACODE_BASELINE": "baseline.json"}), "pass")
            # Without a baseline it is ignored: the action writes an empty one whenever the scanner wrote none.
            self.assertEqual(check(high, "fail"), "fail")
            report.write_text("not json")
            with self.assertRaises(claims.Unverified):
                claims.assess("veracode", "fail", report, env)

    def test_zap_result_comes_from_alerts_after_a_completed_plan(self):
        with tempfile.TemporaryDirectory() as temp:
            report = Path(temp) / "zap-report.json"
            report.write_text(json.dumps({"site": [{"alerts": [{"riskcode": "2"}, {"riskcode": "1"}]}]}))
            done = {"SCAN_ZAP_OUTCOME": "success", "ZAP_SCAN_EXIT_CODE": "0"}
            self.assertEqual(claims.assess_zap(report, {**done, "SCAN_ZAP_FAIL_ON_RISK": "medium"}), "fail")
            self.assertEqual(claims.assess_zap(report, {**done, "SCAN_ZAP_FAIL_ON_RISK": "High"}), "pass")
            self.assertEqual(claims.assess_zap(report, {**done, "ZAP_SCAN_EXIT_CODE": "2"}), "pass")  # plan warnings, no policy
            for env in ({**done, "ZAP_SCAN_EXIT_CODE": "1"}, {**done, "ZAP_SCAN_EXIT_CODE": "3"}, {**done, "SCAN_ZAP_OUTCOME": "failure"},
                        {**done, "SCAN_ZAP_FAIL_ON_RISK": "severe"}):
                with self.assertRaises(claims.Unverified):
                    claims.assess_zap(report, env)
            for body in ("{}", "not json", json.dumps({"site": [{"alerts": [{"name": "x"}]}]})):
                report.write_text(body)
                with self.assertRaises(claims.Unverified):
                    claims.assess_zap(report, {**done, "SCAN_ZAP_FAIL_ON_RISK": "low"})

    def fake_cli(self, root):
        calls = root / "calls.jsonl"
        cli = root / "cli"
        cli.write_text("#!/usr/bin/env python3\nimport sys,json\nfrom pathlib import Path\n"
                       f"p=Path({str(calls)!r})\n"
                       "args=sys.argv[1:]\n"
                       "entry={'args':args}\n"
                       "if '--subject' in args: entry['subject']=json.loads(Path(args[args.index('--subject')+1]).read_text())\n"
                       "if '--metadata' in args: entry['metadata']=json.loads(Path(args[args.index('--metadata')+1]).read_text())\n"
                       "if args[0]=='input': entry['raw']=Path(args[2]).read_text(); entry['descriptor']=json.loads(entry['raw'])\n"
                       "with p.open('a') as f: f.write(json.dumps(entry)+'\\n')\n"
                       "print({'output':'report-cid','input':'target-cid'}.get(args[0],'urn:cid:statement-id'))\n")
        cli.chmod(0o755)
        return cli, calls

    def test_every_supported_scanner_issues_and_preserves_failures(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            reports = root / "scan-results"
            reports.mkdir()
            cli, calls = self.fake_cli(root)
            env = {**os.environ, "VBUILD_CLI": str(cli), "VBUILD_INPUT_CID": "repo-cid", "RUNNER_TEMP": temp,
                   "SCAN_TRIVY_OUTCOME": "success", "TRIVY_SCAN_EXIT_CODE": "1", "SCAN_TRIVY_SEVERITY": "HIGH,CRITICAL",
                   "SCAN_LICENSE": "true", "TRIVY_LICENSE_EXIT_CODE": "0", "SCAN_MISCONFIG": "true",
                   "SCAN_MISCONFIG_OUTCOME": "success", "MISCONFIG_SCAN_EXIT_CODE": "0", "SCAN_VERACODE": "true",
                   "SCAN_VERACODE_OUTCOME": "failure", "SCAN_VERACODE_SEVERITY": "'Very High, High'", "SCAN_RL": "true", "SCAN_RL_OUTCOME": "success",
                   "SCAN_ZAP": "true", "SCAN_ZAP_OUTCOME": "success", "SCAN_ZAP_TARGET": "https://app.example.test",
                   "SCAN_ZAP_VERSION": "input-version", "ZAP_SCAN_EXIT_CODE": "2", "SCAN_ZAP_FAIL_ON_RISK": "high", "SCAN_VDAST": "true",
                   "SCAN_VDAST_WAIT": "true", "SCAN_VDAST_OUTCOME": "success", "SCAN_VDAST_WEBHOOK": "hook-uuid",
                   "VERACODE_DAST_EXIT_CODE": "0", "SCAN_TREE_CID_TRIVY": "repo-cid", "SCAN_TREE_CID_MISCONFIG": "repo-cid",
                   "SCAN_TREE_CID_VERACODE": "repo-cid", "SCAN_TREE_CID_RL": "repo-cid"}
            trivy = {"SchemaVersion": 2, "Results": [{"Vulnerabilities": [{"Severity": "HIGH"}]}]}
            for name, body in [("trivy-results.json", trivy), ("trivy-license-results.json", {"SchemaVersion": 2}),
                               ("trivy-misconfig-results.json", {"SchemaVersion": 2}), ("veracode-pipeline-results.json", {"scan_status": "SUCCESS", "findings": [{"severity": 4}]}),
                               ("rl-results.json", {"report": {"info": {"file": {"quality": {"status": "fail"}}}}}),
                               ("zap-report.json", {"@version": "2.16.1", "site": [{"@name": "https://app.example.test", "alerts": [{"riskcode": "3"}]}]}),
                               ("veracode-dast-results.json", {"total_count": 0}),
                               ("veracode-dast-run.json", {"webhook": "hook-uuid", "analysis_run_id": "507959"})]:
                (reports / name).write_text(json.dumps(body))
            self.assertEqual(claims.issue(env, reports), 0)
            entries = [json.loads(line) for line in calls.read_text().splitlines()]
            subjects = [e["subject"] for e in entries if "subject" in e]
            self.assertEqual(len(subjects), 7)
            self.assertEqual([s["component"]["result"] for s in subjects], ["fail", "pass", "pass", "fail", "fail", "fail", "pass"])
            self.assertEqual([s["id"] for s in subjects], ["urn:cid:repo-cid"] * 5 + ["urn:cid:target-cid"] * 2)
            self.assertTrue(all(s["component"]["report"] == "urn:cid:report-cid" for s in subjects))
            self.assertEqual(subjects[5]["component"]["producerInfo"], {"version": "2.16.1"})
            descriptors = [e["descriptor"] for e in entries if "descriptor" in e]
            self.assertEqual(descriptors, [
                {"type": "WebTarget", "url": "https://app.example.test", "scannedSites": ["https://app.example.test"]},
                {"type": "VeracodeDastTarget", "webhook": "hook-uuid", "analysisRunId": "507959"}])
            self.assertTrue(all(e["metadata"]["assetType"] == "WebTarget" for e in entries if "descriptor" in e))
            # Reports are Documents with flat metadata values, which viewers print as text.
            reports_metadata = [e["metadata"] for e in entries if e["args"][0] == "output"]
            self.assertEqual(len(reports_metadata), 7)
            self.assertTrue(all(m["assetType"] == "Document" for m in reports_metadata))
            self.assertTrue(all(not isinstance(v, (dict, list)) for m in reports_metadata for v in m.values()))
            self.assertEqual(reports_metadata[0]["severity"], "HIGH,CRITICAL")

    def test_repository_results_require_the_attested_tree(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            reports = root / "scan-results"
            reports.mkdir()
            cli, calls = self.fake_cli(root)
            (reports / "trivy-results.json").write_text(json.dumps({"SchemaVersion": 2}))
            (reports / "trivy-misconfig-results.json").write_text(json.dumps({"SchemaVersion": 2}))
            env = {**os.environ, "VBUILD_CLI": str(cli), "VBUILD_INPUT_CID": "repo-cid", "RUNNER_TEMP": temp,
                   "SCAN_TRIVY_OUTCOME": "success", "TRIVY_SCAN_EXIT_CODE": "0", "SCAN_MISCONFIG": "true",
                   "SCAN_MISCONFIG_OUTCOME": "success", "MISCONFIG_SCAN_EXIT_CODE": "0",
                   "SCAN_TREE_CID_TRIVY": "repo-cid", "SCAN_TREE_CID_MISCONFIG": "changed-cid"}
            self.assertEqual(claims.issue(env, reports), 1)
            statuses = json.loads((reports / "scan-credentials-status.json").read_text())
            self.assertEqual([(s["scanner"], s["status"]) for s in statuses], [("trivy", "issued"), ("trivy-misconfig", "error")])
            self.assertIn("changed-cid", statuses[1]["reason"])
            # A tree that could not be identified is no better than a changed one.
            del env["SCAN_TREE_CID_MISCONFIG"]
            self.assertEqual(claims.issue(env, reports), 1)
            statuses = json.loads((reports / "scan-credentials-status.json").read_text())
            self.assertEqual(statuses[1]["status"], "error")
            subjects = [json.loads(line).get("subject") for line in calls.read_text().splitlines()]
            self.assertEqual(sum(1 for s in subjects if s), 2)  # trivy, once per run

    def test_veracode_container_result_must_match_report(self):
        with tempfile.TemporaryDirectory() as temp:
            report = Path(temp) / "veracode-container-results.json"
            env = {"SCAN_IMAGE": "example.test/image:tag", "SCAN_VERACODE_SEVERITY": "Critical, 'High'"}
            def check(severities, result, extra=None):
                report.write_text(json.dumps({"vulnerabilities": {"matches": [{"vulnerability": {"severity": s}} for s in severities]}}))
                return claims.assess("veracode", result, report, {**env, **(extra or {})})
            self.assertEqual(check(["Medium", "High"], "fail"), "fail")
            self.assertEqual(check(["Medium"], "pass"), "pass")
            for severities, result, extra in [(["Medium"], "fail", None), (["Critical"], "pass", None),
                                              (["High"], "fail", {"SCAN_VERACODE_SEVERITY": "Very High"}),
                                              (["High"], "fail", {"SCAN_VERACODE_SEVERITY": ""})]:
                with self.assertRaises(claims.Unverified):
                    check(severities, result, extra)
            for body in ({}, {"vulnerabilities": {}}, {"vulnerabilities": {"matches": [{}]}}):
                report.write_text(json.dumps(body))
                with self.assertRaises(claims.Unverified):
                    claims.assess("veracode", "pass", report, env)

    def test_zap_version_is_not_taken_from_the_input(self):
        with tempfile.TemporaryDirectory() as temp:
            report = Path(temp) / "zap-report.json"
            report.write_text("{}")
            self.assertIsNone(claims.tool_version("OWASP ZAP", {"SCAN_ZAP_VERSION": "2.16.1"}, report))

    def test_errored_scans_receive_no_credential(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            reports = root / "scan-results"
            reports.mkdir()
            cli, calls = self.fake_cli(root)
            # Trivy exited 1 after a DB download error: only the text log exists.
            (reports / "security-scan-output.txt").write_text("FATAL: failed to download vulnerability DB")
            # Trivy license scan exited 1 but its report shows no finding.
            (reports / "trivy-license-results.json").write_text(json.dumps({"SchemaVersion": 2, "Results": []}))
            (reports / "veracode-container-results.json").write_text("{}")
            (reports / "veracode-dast-results.json").write_text("{}")
            (reports / "veracode-dast-run.json").write_text(json.dumps({"webhook": "w", "analysis_run_id": "1"}))
            env = {**os.environ, "VBUILD_CLI": str(cli), "VBUILD_INPUT_CID": "repo-cid", "RUNNER_TEMP": temp,
                   "SCAN_TRIVY_OUTCOME": "success", "TRIVY_SCAN_EXIT_CODE": "1", "SCAN_LICENSE": "true",
                   "TRIVY_LICENSE_EXIT_CODE": "1", "SCAN_VDAST": "true", "SCAN_VDAST_WAIT": "true",
                   "SCAN_VDAST_OUTCOME": "success", "VERACODE_DAST_EXIT_CODE": "2"}
            self.assertEqual(claims.issue(env, reports), 1)
            statuses = json.loads((reports / "scan-credentials-status.json").read_text())
            self.assertEqual([(s["scanner"], s["status"]) for s in statuses],
                             [("trivy", "error"), ("trivy-license", "error"), ("veracode-dast", "error")])
            self.assertFalse(calls.exists() and any("subject" in json.loads(line) for line in calls.read_text().splitlines()))

    def test_file_cid_matches_vbuild_cli(self):
        # BLAKE3 test vector, and an image node CID from a real vbuild manifest.
        self.assertEqual(claims.blake3(b"").hex(), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        descriptor = b'{"imageId":"sha256:5c76682d3418b62c8153a25c8b1c1f612bb7d3e0c08c775882416e30aa044343","type":"OCIImage"}'
        self.assertEqual(claims.file_cid(descriptor), "bafkr4iaq3ovrsb2onbnbk6b6fahlwzmkelvghxfnaimlon65nebcqhmtqq")

    def test_image_from_a_parent_build_is_not_described_again(self):
        digest = "sha256:" + "b" * 64
        identity = '{"imageId":"sha256:' + "c" * 64 + '","type":"OCIImage"}'
        image_cid = claims.file_cid(identity.encode())
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            reports = root / "scan-results"
            reports.mkdir()
            cli, calls = self.fake_cli(root)
            env = {**os.environ, "VBUILD_CLI": str(cli), "VBUILD_INPUT_CID": "repo-cid", "RUNNER_TEMP": temp,
                   "VBUILD_PARENT_OUTPUT_CIDS": "other-cid," + image_cid,
                   "SCAN_IMAGE": "example.test/image:tag", "SCAN_IMAGE_REF": "example.test/image@" + digest,
                   "SCAN_IMAGE_DIGEST": digest, "SCAN_TRIVY_OUTCOME": "success", "TRIVY_SCAN_EXIT_CODE": "0"}
            (reports / "trivy-results.json").write_text(json.dumps({"SchemaVersion": 2, "Metadata": {"RepoDigests": ["example.test/image@" + digest], "ImageID": "sha256:" + "c" * 64}}))
            self.assertEqual(claims.issue(env, reports), 0)
            entries = [json.loads(line) for line in calls.read_text().splitlines()]
            self.assertFalse(any(e["args"][0] == "input" for e in entries))
            self.assertEqual(next(e["subject"] for e in entries if "subject" in e)["id"], "urn:cid:" + image_cid)
            report = next(e["metadata"] for e in entries if e["args"][0] == "output")
            self.assertEqual(report["imageManifestDigest"], digest)

    def test_image_subject_uses_the_resolved_digest(self):
        digest = "sha256:" + "b" * 64
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            reports = root / "scan-results"
            reports.mkdir()
            cli, calls = self.fake_cli(root)
            env = {**os.environ, "VBUILD_CLI": str(cli), "VBUILD_INPUT_CID": "repo-cid", "RUNNER_TEMP": temp,
                   "SCAN_IMAGE": "example.test/image:tag", "SCAN_IMAGE_REF": "example.test/image@" + digest,
                   "SCAN_IMAGE_DIGEST": digest, "SCAN_TRIVY_OUTCOME": "success", "TRIVY_SCAN_EXIT_CODE": "0"}
            trivy = reports / "trivy-results.json"
            trivy.write_text(json.dumps({"SchemaVersion": 2, "Metadata": {"RepoDigests": ["example.test/image@" + digest], "ImageID": "sha256:" + "c" * 64}}))
            self.assertEqual(claims.issue(env, reports), 0)
            entries = [json.loads(line) for line in calls.read_text().splitlines()]
            # The identity is the image ID alone, in vbuild-action's output-image bytes.
            image_json = next(e["raw"] for e in entries if "descriptor" in e)
            self.assertEqual(image_json, '{"imageId":"sha256:' + "c" * 64 + '","type":"OCIImage"}')
            metadata = next(e["metadata"] for e in entries if "descriptor" in e)
            # Binary is the viewer's type for a runnable artifact; it has no Container type.
            self.assertEqual(metadata["assetType"], "Binary")
            self.assertEqual(metadata["manifestDigest"], digest)
            self.assertEqual(metadata["reference"], "example.test/image@" + digest)
            self.assertEqual(metadata["name"], "example.test/image@" + digest)
            self.assertEqual(next(e["subject"] for e in entries if "subject" in e)["id"], "urn:cid:target-cid")
            # Trivy reporting another digest, or no resolution at all, is an error.
            trivy.write_text(json.dumps({"SchemaVersion": 2, "Metadata": {"RepoDigests": ["example.test/image@sha256:" + "d" * 64]}}))
            self.assertEqual(claims.issue(env, reports), 1)
            self.assertEqual(claims.issue({**env, "SCAN_IMAGE_DIGEST": ""}, reports), 1)
            statuses = json.loads((reports / "scan-credentials-status.json").read_text())
            self.assertEqual([s["status"] for s in statuses], ["error", "error"])
            # Without repository digests from Trivy the resolved digest is unconfirmed.
            for metadata in ({"ImageID": "sha256:" + "c" * 64}, {"RepoDigests": []}, None):
                trivy.write_text(json.dumps({"SchemaVersion": 2, **({"Metadata": metadata} if metadata is not None else {})}))
                self.assertEqual(claims.issue(env, reports), 1)
                statuses = json.loads((reports / "scan-credentials-status.json").read_text())
                self.assertEqual(statuses[0]["scanner"], "image-subject")
            trivy.unlink()
            self.assertEqual(claims.issue(env, reports), 1)
            # A never-pushed local image is identified by a stable config digest.
            config = "sha256:" + "c" * 64
            trivy.write_text(json.dumps({"SchemaVersion": 2, "Metadata": {"ImageID": config}}))
            local = {**env, "SCAN_IMAGE_DIGEST": "", "SCAN_IMAGE_REF": "example.test/image:tag", "SCAN_IMAGE_CONFIG_DIGEST": config}
            self.assertEqual(claims.issue({**local, "SCAN_IMAGE_CONFIG_DIGEST_AFTER": config}, reports), 0)
            self.assertEqual(claims.issue({**local, "SCAN_IMAGE_CONFIG_DIGEST_AFTER": "sha256:" + "e" * 64}, reports), 1)
            # The config digest is confirmed only by the ImageID Trivy reports.
            trivy.write_text(json.dumps({"SchemaVersion": 2, "Metadata": {}}))
            self.assertEqual(claims.issue({**local, "SCAN_IMAGE_CONFIG_DIGEST_AFTER": config}, reports), 1)

    @unittest.skipUnless(os.environ.get("VBUILD_TEST_CLI"), "set VBUILD_TEST_CLI for the real CLI integration")
    def test_scanned_tree_cid_matches_the_input_cid_until_the_tree_changes(self):
        script = Path(__file__).resolve().parents[1] / "scripts/scanned-tree-cid.sh"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cli = os.environ["VBUILD_TEST_CLI"]
            session, tree = root / "session", root / "tree"
            session.mkdir(mode=0o700)
            (tree / "src").mkdir(parents=True)
            (tree / "src/main.rs").write_text("fn main() {}")
            (tree / ".hidden").write_text("dot files count")
            # What vbuild-action does: write .cidignore, compute the input CID, then write its metadata.
            (tree / ".cidignore").write_text(".git/\n.cidignore\n")
            input_cid = subprocess.check_output([cli, "--session", str(session), "cid", "compute", "./"], cwd=tree, text=True).strip()
            (tree / "input-metadata.json").write_text("{}")
            wrapper = root / "vbuild-cli"
            wrapper.write_text(f"#!/bin/sh\nexec '{cli}' --session '{session}' --append-only \"$@\"\n")
            wrapper.chmod(0o755)
            env = {**os.environ, "RUNNER_TEMP": temp}
            def tree_cid():
                return subprocess.run(["bash", str(script), str(wrapper)], cwd=tree, env=env, capture_output=True, text=True)
            # The action's own reports do not count; .cidignore is restored afterwards.
            (tree / "scan-results").mkdir()
            (tree / "scan-results/trivy-results.json").write_text("{}")
            self.assertEqual(tree_cid().stdout.strip(), input_cid)
            self.assertEqual((tree / ".cidignore").read_text(), ".git/\n.cidignore\n")
            (tree / "src/main.rs").write_text("fn main() { evil() }")
            self.assertNotEqual(tree_cid().stdout.strip(), input_cid)
            (tree / "src/main.rs").write_text("fn main() {}")
            # Only the action's top-level paths are left out.
            (tree / "src/scan-results").mkdir()
            (tree / "src/scan-results/added.rs").write_text("")
            self.assertNotEqual(tree_cid().stdout.strip(), input_cid)
            (tree / "src/scan-results/added.rs").unlink()
            self.assertEqual(tree_cid().stdout.strip(), input_cid)
            # Ignoring more than VBuild did would hide changes.
            (tree / ".cidignore").write_text(".git/\n.cidignore\nsrc/\n")
            self.assertNotEqual(tree_cid().returncode, 0)

    @unittest.skipUnless(os.environ.get("VBUILD_TEST_CLI"), "set VBUILD_TEST_CLI for the real CLI integration")
    def test_actual_cli_embeds_reports_and_registers_typed_image_credentials(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            reports = root / "scan-results"
            reports.mkdir()
            cli = os.environ["VBUILD_TEST_CLI"]
            env = {**os.environ, "VBUILD_CLI": cli, "VBUILD_SESSION": str(root / "session"), "RUNNER_TEMP": temp,
                   "VBUILD_SOFT_KEY": "3f1c2e5a9b7d4c6f8a2e9d1b0c4a5f7e6d8b9a0c1e2f3a4b5c6d7e8f90123456"}
            def run(*args):
                return subprocess.check_output([cli, *args], env=env, text=True).strip()
            run("init", "--signer", "soft-key")
            (root / "code").write_text("code")
            env["VBUILD_INPUT_CID"] = run("cid", "compute", str(root / "code"))
            digest = "sha256:" + "a" * 64
            env.update({"SCAN_IMAGE": "example.test/image:tag", "SCAN_IMAGE_REF": "example.test/image@" + digest, "SCAN_IMAGE_DIGEST": digest,
                        "SCAN_TRIVY_OUTCOME": "success", "TRIVY_SCAN_EXIT_CODE": "1"})
            (reports / "trivy-results.json").write_text(json.dumps({"SchemaVersion": 2, "Metadata": {"RepoDigests": ["example.test/image@" + digest], "ImageID": "sha256:" + "b" * 64},
                                                                    "Results": [{"Vulnerabilities": [{"Severity": "HIGH"}]}]}))
            self.assertEqual(claims.issue(env, reports), 0)
            status = json.loads((reports / "scan-credentials-status.json").read_text())[0]
            self.assertNotEqual(status["subjectId"], "urn:cid:" + env["VBUILD_INPUT_CID"])
            # The scanned image is the node vbuild-action's output-image registers for the same image ID.
            (root / "output-image.json").write_text('{"imageId":"sha256:' + "b" * 64 + '","type":"OCIImage"}')
            self.assertEqual(status["subjectId"], "urn:cid:" + run("cid", "compute", str(root / "output-image.json")))
            output = run("cid", "compute", str(reports))
            compute = run("integrity", "add-computation-statement", "--input", env["VBUILD_INPUT_CID"], "--output", output)
            path = root / "manifest.json"
            run("manifest", "generate", "--file", str(path))
            manifest = json.loads(path.read_text())
            self.assertIn(status["subjectId"], manifest["statements"][compute]["input"])
            self.assertIn("urn:cid:" + status["reportCid"], manifest["statements"][compute]["output"])
            self.assertIn(status["reportCid"], manifest["blobs"])
            credential = manifest["statements"][status["statementId"]]["credential"]
            self.assertIn("ComponentAttestation", credential["type"])
            self.assertEqual(credential["credentialSubject"]["component"]["result"], "fail")


if __name__ == "__main__":
    unittest.main()
