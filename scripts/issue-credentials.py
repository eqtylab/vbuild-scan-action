#!/usr/bin/env python3
"""Scanner-specific claims; VBuild handles hashing, signing, and registration."""
import base64
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

# Steps that record 0 (pass), 1 (findings at the configured severity) or 2
# (the check could not be completed). Code 2 never yields a result.
CHECKED_EXIT_CODES = {"VERACODE_CONTAINER_EXIT_CODE", "VERACODE_DAST_EXIT_CODE"}
# Trivy exits 1 for findings and for errors alike, so its structured report
# decides which one a non-zero exit was.
TRIVY_FINDINGS = {"trivy": ("Vulnerabilities", "SCAN_TRIVY_SEVERITY"), "trivy-license": ("Licenses", "SCAN_LICENSE_SEVERITY"), "trivy-misconfig": ("Misconfigurations", "SCAN_TRIVY_SEVERITY")}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# Veracode pipeline scan severities (findings carry the number).
PIPELINE_SEVERITIES = {"veryhigh": 5, "high": 4, "medium": 3, "low": 2, "verylow": 1, "informational": 0}
# Veracode container scan severities, as the severity check step accepts them.
CONTAINER_SEVERITIES = {"critical", "high", "medium", "low", "negligible", "unknown"}
# ZAP alert riskcodes; the automation framework exits 0 (ok), 1 (plan errors) or
# 2 (plan warnings). Alerts never set the exit code, the report decides.
ZAP_RISKS = {"high": 3, "medium": 2, "low": 1, "informational": 0, "info": 0}
# The working tree each repository scanner read, identified when its step began
# the way VBuild identified the input it attests (scripts/scanned-tree-cid.sh).
SCANNED_TREES = {"trivy": "SCAN_TREE_CID_TRIVY", "trivy-license": "SCAN_TREE_CID_TRIVY", "trivy-misconfig": "SCAN_TREE_CID_MISCONFIG", "veracode": "SCAN_TREE_CID_VERACODE", "reversinglabs": "SCAN_TREE_CID_RL"}


class Unverified(Exception):
    """The scan finished, but its report cannot establish a result."""


IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
CHUNK_START, CHUNK_END, ROOT = 1, 2, 8
M = 0xFFFFFFFF

def g(v, a, b, c, d, x, y):
    v[a] = (v[a] + v[b] + x) & M; v[d] ^= v[a]; v[d] = ((v[d] >> 16) | (v[d] << 16)) & M
    v[c] = (v[c] + v[d]) & M; v[b] ^= v[c]; v[b] = ((v[b] >> 12) | (v[b] << 20)) & M
    v[a] = (v[a] + v[b] + y) & M; v[d] ^= v[a]; v[d] = ((v[d] >> 8) | (v[d] << 24)) & M
    v[c] = (v[c] + v[d]) & M; v[b] ^= v[c]; v[b] = ((v[b] >> 7) | (v[b] << 25)) & M

def compress(cv, block, length, flags):
    m = list(struct.unpack("<16I", block))
    v = list(cv) + list(IV[:4]) + [0, 0, length, flags]
    for r in range(7):
        g(v, 0, 4, 8, 12, m[0], m[1]); g(v, 1, 5, 9, 13, m[2], m[3])
        g(v, 2, 6, 10, 14, m[4], m[5]); g(v, 3, 7, 11, 15, m[6], m[7])
        g(v, 0, 5, 10, 15, m[8], m[9]); g(v, 1, 6, 11, 12, m[10], m[11])
        g(v, 2, 7, 8, 13, m[12], m[13]); g(v, 3, 4, 9, 14, m[14], m[15])
        m = [m[i] for i in PERM]
    return [v[i] ^ v[i + 8] for i in range(8)]

def blake3(data):
    # BLAKE3 for one chunk, enough for an image descriptor; vbuild-cli's
    # workflow interface does not expose `cid compute`.
    assert len(data) <= 1024, "single-chunk inputs only"
    blocks = [data[i:i + 64] for i in range(0, len(data), 64)] or [b""]
    cv = IV
    for i, block in enumerate(blocks):
        flags = (CHUNK_START if i == 0 else 0) | (CHUNK_END | ROOT if i == len(blocks) - 1 else 0)
        cv = compress(cv, block.ljust(64, b"\0"), len(block), flags)
    return struct.pack("<8I", *cv)

def file_cid(data):
    """The CID vbuild-cli gives a small file: CIDv1, raw codec, BLAKE3, base32."""
    raw = bytes([0x01, 0x55, 0x1E, 0x20]) + blake3(data)
    return "b" + base64.b32encode(raw).decode().lower().rstrip("=")


def enabled(env, name):
    return env.get(name) == "true"


def specs(env):
    image = bool(env.get("SCAN_IMAGE"))
    return [
        ("trivy", "Trivy", True, ["trivy-results.json"], "TRIVY_SCAN_EXIT_CODE", "SCAN_TRIVY_OUTCOME", {"severity": env.get("SCAN_TRIVY_SEVERITY")}),
        ("trivy-license", "Trivy", enabled(env, "SCAN_LICENSE"), ["trivy-license-results.json"], "TRIVY_LICENSE_EXIT_CODE", "SCAN_TRIVY_OUTCOME", {"severity": env.get("SCAN_LICENSE_SEVERITY"), "ignoredLicenses": env.get("SCAN_IGNORED_LICENSES")}),
        ("trivy-misconfig", "Trivy", enabled(env, "SCAN_MISCONFIG") and not image, ["trivy-misconfig-results.json"], "MISCONFIG_SCAN_EXIT_CODE", "SCAN_MISCONFIG_OUTCOME", {"severity": env.get("SCAN_TRIVY_SEVERITY")}),
        ("veracode", "Veracode", enabled(env, "SCAN_VERACODE"), ["veracode-container-results.json" if image else "veracode-pipeline-results.json"], "VERACODE_CONTAINER_EXIT_CODE" if image else None, "SCAN_VERACODE_OUTCOME", {"severity": env.get("SCAN_VERACODE_SEVERITY"), "baseline": env.get("SCAN_VERACODE_BASELINE")}),
        ("reversinglabs", "ReversingLabs", enabled(env, "SCAN_RL"), ["rl-results.json"], None, "SCAN_RL_OUTCOME", {}),
        ("zap", "OWASP ZAP", enabled(env, "SCAN_ZAP"), ["zap-report.json"], "ZAP_SCAN_EXIT_CODE", "SCAN_ZAP_OUTCOME", {"target": env.get("SCAN_ZAP_TARGET"), "failOnRisk": env.get("SCAN_ZAP_FAIL_ON_RISK")}),
        ("veracode-dast", "Veracode DAST", enabled(env, "SCAN_VDAST"), ["veracode-dast-results.json"], "VERACODE_DAST_EXIT_CODE", "SCAN_VDAST_OUTCOME", {"severity": env.get("SCAN_VDAST_SEVERITY")}),
    ]


def result_for(env, code_name, outcome_name):
    outcome = env.get(outcome_name, "skipped")
    if outcome not in ("success", "failure"):
        return None
    if outcome_name == "SCAN_VERACODE_OUTCOME":
        execution = env.get("SCAN_VERACODE_EXECUTION_OUTCOME")
        if code_name and execution != "success":
            return None  # The severity check cannot outrank a scan that did not complete.
    if code_name in CHECKED_EXIT_CODES:
        code = env.get(code_name)
        if code not in ("0", "1"):
            return None
        return "pass" if code == "0" else "fail"
    if outcome == "failure":
        return "fail"
    if code_name:
        code = env.get(code_name)
        if code is None or not re.fullmatch(r"\d+", code):
            return None  # Missing exit status cannot establish a pass.
        return "pass" if int(code) == 0 else "fail"
    if outcome_name == "SCAN_VERACODE_OUTCOME":
        if execution == "failure":
            return "fail"
        if execution != "success":
            return None
    return "pass"


def load_json(path):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Unverified(f"{Path(path).name} is not a readable JSON report: {error}")
    if not isinstance(value, dict):
        raise Unverified(f"{Path(path).name} is not a JSON object")
    return value


def trivy_findings(report, field, severities):
    """Count findings Trivy reported at the configured severities."""
    if "SchemaVersion" not in report:
        raise Unverified("not a Trivy JSON report")
    results = report.get("Results") or []
    if not isinstance(results, list):
        raise Unverified("Trivy Results is not a list")
    wanted = {s.strip().upper() for s in (severities or "").split(",") if s.strip()}
    count = 0
    for entry in results:
        for finding in (entry or {}).get(field) or []:
            if field == "Misconfigurations" and finding.get("Status", "FAIL") != "FAIL":
                continue
            if not wanted or str(finding.get("Severity", "")).upper() in wanted:
                count += 1
    return count


def assess(name, result, report_path, env):
    """Confirm the step result against the structured report, or raise."""
    if name in TRIVY_FINDINGS:
        field, severity_name = TRIVY_FINDINGS[name]
        count = trivy_findings(load_json(report_path), field, env.get(severity_name))
        if result == "pass" and count:
            raise Unverified(f"exit status 0 but the report lists {count} finding(s)")
        if result == "fail" and not count:
            raise Unverified("non-zero exit without findings in the report; the scan errored")
        return result
    if name == "reversinglabs":
        if result != "pass":
            raise Unverified("rl-secure scan did not complete")
        quality = ((load_json(report_path).get("report") or {}).get("info") or {}).get("file") or {}
        status = (quality.get("quality") or {}).get("status")
        if status not in ("pass", "fail"):
            raise Unverified(f"report has no policy status (report.info.file.quality.status={status!r})")
        return status
    if name == "veracode" and not env.get("SCAN_IMAGE"):
        return assess_pipeline(result, report_path, env)
    if name == "veracode":
        return assess_container(result, report_path, env)
    if name == "zap":
        return assess_zap(report_path, env)
    if report_path.suffix == ".json":
        load_json(report_path)
    return result


def assess_pipeline(result, report_path, env):
    """A pipeline scan action failure is only a result when the scan completed with findings."""
    report = load_json(report_path)
    if report.get("scan_status") != "SUCCESS":
        raise Unverified(f"pipeline scan did not complete (scan_status={report.get('scan_status')!r})")
    wanted = set()
    for token in (env.get("SCAN_VERACODE_SEVERITY") or "").split(","):
        key = re.sub(r"[\s'\"_-]", "", token).lower()
        if not key:
            continue
        if key not in PIPELINE_SEVERITIES:
            raise Unverified(f"unrecognised pipeline scan severity {token.strip()!r}")
        wanted.add(PIPELINE_SEVERITIES[key])
    if not wanted:
        raise Unverified("no pipeline scan severity configured")
    # Baseline filtering happens inside the scanner, so only its filtered output
    # reflects it. Without a baseline the filtered file proves nothing: the
    # pipeline scan action writes an empty one whenever the scanner wrote none.
    if env.get("SCAN_VERACODE_BASELINE"):
        filtered = report_path.parent / "veracode-pipeline-filtered-results.json"
        if not filtered.is_file():
            raise Unverified("baseline set but the scanner wrote no filtered results")
        report = load_json(filtered)
    findings = report.get("findings") or []
    if not isinstance(findings, list):
        raise Unverified("findings is not a list")
    count = sum(1 for f in findings if isinstance(f, dict) and isinstance(f.get("severity"), int) and f["severity"] in wanted)
    if result == "fail" and not count:
        raise Unverified("the pipeline scan action failed without findings at the configured severities")
    if result == "pass" and count:
        raise Unverified(f"the pipeline scan action passed with {count} finding(s) at the configured severities")
    return result


def assess_container(result, report_path, env):
    """The severity check's exit code must agree with the matches in the report."""
    wanted = set()
    for token in (env.get("SCAN_VERACODE_SEVERITY") or "").split(","):
        key = token.strip(" '\"").lower()
        if not key:
            continue
        if key not in CONTAINER_SEVERITIES:
            raise Unverified(f"unrecognised container scan severity {token.strip()!r}")
        wanted.add(key)
    if not wanted:
        raise Unverified("no container scan severity configured")
    vulnerabilities = load_json(report_path).get("vulnerabilities")
    if not isinstance(vulnerabilities, dict) or "matches" not in vulnerabilities:
        raise Unverified("container results have no vulnerabilities.matches")
    matches = vulnerabilities["matches"] or []
    if not isinstance(matches, list):
        raise Unverified("vulnerabilities.matches is not a list")
    try:
        count = sum(1 for match in matches if str(match["vulnerability"]["severity"]).lower() in wanted)
    except (KeyError, TypeError):
        raise Unverified("container results contain a match without a vulnerability severity")
    if result == "fail" and not count:
        raise Unverified("the severity check failed without matches at the configured severities")
    if result == "pass" and count:
        raise Unverified(f"the severity check passed with {count} match(es) at the configured severities")
    return result


def scanned_tree(name, env, subject_cid):
    """A repository result is about the attested input only if the scanner read that tree."""
    tree = env.get(SCANNED_TREES[name])
    if not tree:
        raise Unverified("the tree the scanner read could not be identified")
    if tree != subject_cid:
        raise Unverified(f"the scanner read tree {tree}, not the attested input {subject_cid}; the workspace changed after VBuild recorded it")


def assess_zap(report_path, env):
    """Derive ZAP's result from its report's alerts, once the plan completed."""
    if env.get("SCAN_ZAP_OUTCOME") != "success" or env.get("ZAP_SCAN_EXIT_CODE") not in ("0", "2"):
        raise Unverified(f"ZAP automation plan did not complete (exit {env.get('ZAP_SCAN_EXIT_CODE')})")
    sites = load_json(report_path).get("site")
    if not isinstance(sites, list):
        raise Unverified("zap-report.json has no site list")
    risk = (env.get("SCAN_ZAP_FAIL_ON_RISK") or "").strip().lower()
    if not risk:
        return "pass"  # No alert policy configured: completion is the policy.
    if risk not in ZAP_RISKS:
        raise Unverified(f"unrecognised zap-fail-on-risk {risk!r}")
    try:
        count = sum(1 for site in sites for alert in site.get("alerts") or [] if int(alert["riskcode"]) >= ZAP_RISKS[risk])
    except (AttributeError, KeyError, TypeError, ValueError):
        raise Unverified("zap-report.json alerts lack a valid riskcode")
    return "fail" if count else "pass"


def tool_version(producer, env, report_path):
    if producer == "Trivy":
        try:
            output = subprocess.check_output(["trivy", "--version"], text=True, timeout=10, stderr=subprocess.DEVNULL)
            match = re.search(r"^Version:\s*(\S+)", output, re.M)
            return match[1] if match else None
        except (OSError, subprocess.SubprocessError):
            return None
    if producer == "OWASP ZAP":
        try:
            version = load_json(report_path).get("@version")
        except Unverified:
            return None
        return version if isinstance(version, str) and version else None
    return None


def image_descriptor(env, directory):
    """Identify the image every scanner was given, cross-checked against Trivy."""
    digest = env.get("SCAN_IMAGE_DIGEST") or None
    expected_config = env.get("SCAN_IMAGE_CONFIG_DIGEST") or None
    trivy = directory / "trivy-results.json"
    if not trivy.is_file():
        raise RuntimeError("no Trivy report to confirm which image was scanned")
    metadata = load_json(trivy).get("Metadata") or {}
    repo_digests = metadata.get("RepoDigests") or []
    config_digest = metadata.get("ImageID") or None
    if not isinstance(repo_digests, list):
        raise RuntimeError("Trivy RepoDigests is not a list")
    if digest:
        if not DIGEST.fullmatch(digest):
            raise RuntimeError(f"invalid image digest {digest!r}")
        # A manifest digest is confirmed only by Trivy reporting it among the repository digests.
        if not repo_digests:
            raise RuntimeError(f"Trivy reported no repository digests to confirm {digest}")
        if not any(isinstance(d, str) and d.endswith("@" + digest) for d in repo_digests):
            raise RuntimeError(f"Trivy scanned {repo_digests}, not {digest}")
    elif expected_config:
        # A local image is confirmed only by the config digest (ImageID) Trivy reports.
        if config_digest != expected_config:
            raise RuntimeError(f"Trivy scanned image {config_digest}, not {expected_config}")
        if env.get("SCAN_IMAGE_CONFIG_DIGEST_AFTER") != expected_config:
            raise RuntimeError("local image tag changed during the scan")
    else:
        raise RuntimeError("image was not resolved to an immutable digest")
    if not isinstance(config_digest, str) or not DIGEST.fullmatch(config_digest):
        raise RuntimeError(f"Trivy reported no usable image ID ({config_digest!r})")
    # The identity is the image ID alone, in the bytes vbuild-action's
    # output-image writes, so a build job's image output and this scan's input
    # are the same node; how it was referenced and pulled goes in the metadata.
    identity = {"imageId": config_digest, "type": "OCIImage"}
    details = {"image": env["SCAN_IMAGE"], "reference": env.get("SCAN_IMAGE_REF") or env["SCAN_IMAGE"], "manifestDigest": digest, "repoDigests": repo_digests}
    return identity, details


def target_descriptor(name, env, directory, report_path):
    """Describe the web target a DAST scanner evaluated."""
    if name == "zap":
        target = env.get("SCAN_ZAP_TARGET")
        if not target:
            raise RuntimeError("ZAP target URL unavailable")
        sites = [site.get("@name") for site in load_json(report_path).get("site") or [] if isinstance(site, dict) and site.get("@name")]
        return {"type": "WebTarget", "url": target, "scannedSites": sites}
    run = load_json(directory / "veracode-dast-run.json")
    webhook, run_id = env.get("SCAN_VDAST_WEBHOOK") or run.get("webhook"), run.get("analysis_run_id")
    if not webhook or not run_id:
        raise RuntimeError("Veracode DAST target webhook or analysis run unavailable")
    return {"type": "VeracodeDastTarget", "webhook": webhook, "analysisRunId": str(run_id)}


def issue(env=os.environ, directory=Path("scan-results")):
    directory.mkdir(parents=True, exist_ok=True)
    cli = env.get("VBUILD_CLI", "vbuild-cli")
    subject_cid = env.get("VBUILD_INPUT_CID")
    if not subject_cid:
        raise RuntimeError("VBuild did not expose its input CID")
    status = []
    failed = False
    versions = {}
    with tempfile.TemporaryDirectory(prefix="scan-claims-", dir=env.get("RUNNER_TEMP")) as temporary:
        temporary = Path(temporary)

        def run(*args):
            value = subprocess.check_output([cli, *map(str, args)], text=True, env=dict(env)).strip()
            if not value:
                raise RuntimeError("VBuild returned no identifier")
            return value

        def write(name, value):
            # Compact, in insertion order: an image's identity must match
            # vbuild-action's output-image bytes exactly.
            path = temporary / name
            path.write_text(json.dumps(value, separators=(",", ":")), encoding="utf-8")
            return path

        def register(kind, descriptor, name, asset_type, details=None):
            # The descriptor's CID identifies the descriptor, which names the
            # evaluated resource; digests and URLs inside it remain explicit.
            return run("input", "add", write(kind + ".json", descriptor), "--metadata", write(kind + "-metadata.json", {"name": name, "assetType": asset_type, **descriptor, **(details or {})}))

        # Image scans attest the immutable image descriptor, not repository bytes.
        image_subject = None
        if env.get("SCAN_IMAGE"):
            try:
                identity, details = image_descriptor(env, directory)
                image_cid = file_cid(json.dumps(identity, separators=(",", ":")).encode())
                # A parent build job already registered and described this
                # image; describing it again gives its node a second record.
                if image_cid in env.get("VBUILD_PARENT_OUTPUT_CIDS", "").split(","):
                    image_subject = image_cid
                else:
                    image_subject = register("image", identity, details["reference"], "Binary", details)
            except (OSError, ValueError, RuntimeError, Unverified, subprocess.SubprocessError) as error:
                status.append({"scanner": "image-subject", "status": "error", "reason": str(error)})
                failed = True

        for name, producer, active, reports, code_name, outcome_name, criteria in specs(env):
            if not active:
                continue
            if name == "veracode-dast" and not enabled(env, "SCAN_VDAST_WAIT"):
                status.append({"scanner": name, "status": "pending", "reason": "background analysis has not completed"})
                continue
            result = result_for(env, code_name, outcome_name)
            report = next((directory / filename for filename in reports if (directory / filename).is_file()), None)
            if result is None or report is None:
                status.append({"scanner": name, "status": "error", "reason": "no completed scan status or report"})
                failed = True
                continue
            about_image = bool(env.get("SCAN_IMAGE")) and name in ("trivy", "trivy-license", "veracode", "reversinglabs")
            if about_image and image_subject is None:
                status.append({"scanner": name, "status": "error", "reason": "image identity unavailable"})
                failed = True
                continue
            try:
                result = assess(name, result, report, env)
                if about_image:
                    subject_id = image_subject
                elif name in ("zap", "veracode-dast"):
                    subject_id = register(name + "-target", target_descriptor(name, env, directory, report), "Scanned Web Target", "WebTarget")
                else:
                    scanned_tree(name, env, subject_cid)
                    subject_id = subject_cid
                metadata = {"name": {"trivy": "Trivy Report", "trivy-license": "Trivy License Report", "trivy-misconfig": "Trivy Misconfiguration Report"}.get(name, producer + " Report"), "assetType": "Document", "producer": producer, "scanKind": name, "result": result}
                # Flat keys: viewers print metadata values as text, not nested objects.
                metadata.update({k: v for k, v in criteria.items() if v})
                if code_name:
                    metadata["exitCode"] = env.get(code_name)
                if about_image:
                    metadata["image"] = env.get("SCAN_IMAGE_REF") or env["SCAN_IMAGE"]
                    if details["manifestDigest"]:
                        metadata["imageManifestDigest"] = details["manifestDigest"]
                report_cid = run("output", "add", report, "--metadata", write("metadata.json", metadata))
                component = {"type": "EvaluationReportV1", "producer": producer, "result": result, "report": "urn:cid:" + report_cid}
                version_key = (producer, report) if producer == "OWASP ZAP" else producer
                if version_key not in versions:
                    versions[version_key] = tool_version(producer, env, report)
                if versions[version_key]:
                    component["producerInfo"] = {"version": versions[version_key]}
                subject = {"id": "urn:cid:" + subject_id, "component": component}
                statement_id = run("credential", "issue", "--credential-type", "ComponentAttestation", "--subject", write("subject.json", subject))
                status.append({"scanner": name, "status": "issued", "result": result, "reportCid": report_cid, "statementId": statement_id, "subjectId": subject["id"]})
            except (OSError, ValueError, RuntimeError, Unverified, subprocess.SubprocessError) as error:
                status.append({"scanner": name, "status": "error", "reason": str(error)})
                failed = True
    (directory / "scan-credentials-status.json").write_text(json.dumps(status, indent=2), encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(issue())
