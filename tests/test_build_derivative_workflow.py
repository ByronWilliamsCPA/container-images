"""Static tests for .github/workflows/build-derivative-images.yml (A3, T3).

The derivative workflow builds, smoke-tests, scans and SBOMs custom_derivative
images. It must never publish: no registry push, no signing, no registry
login, no id-token or packages permission. These tests parse the workflow with
PyYAML (so YAML comments never count) and strip shell comments from `run:`
scripts before any "must contain" check, so a comment cannot satisfy an
assertion. Each check is a plain function over the parsed workflow, and the
negative tests feed it a mutated copy to prove the check actually fails.

Nothing here runs the workflow; GitHub Actions does that. The one exception
is the shell blocks that guard the matrix values and the publish refusal: those
are extracted from the parsed YAML and executed with bash against crafted
inputs, because a static look cannot prove a regex check rejects a value that
holds a newline.
"""

from __future__ import annotations

import copy
import os
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).parent.parent
WORKFLOWS = REPO / ".github" / "workflows"
WORKFLOW = WORKFLOWS / "build-derivative-images.yml"
MIRROR = WORKFLOWS / "mirror-hardened-images.yml"
SMOKE = "smoke.sh"

SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
USES_LINE_RE = re.compile(r"uses:\s*(\S+)\s*(#.*)?$")
EXPR_RE = re.compile(r"\$\{\{")
MATRIX_EXPR_RE = re.compile(r"\$\{\{\s*matrix\.")
EVENT_EXPR_RE = re.compile(r"\$\{\{\s*github\.event\.")

# Shell commands that publish, sign, attest or log in. Checked against the raw
# run text (comments included), which is the stricter direction for a ban.
FORBIDDEN_RUN_RES = [
    re.compile(r"\bdocker\s+(image\s+)?push\b"),
    re.compile(r"\bdocker\s+login\b"),
    re.compile(r"--push\b"),
    re.compile(r"\bpush=true\b"),
    re.compile(r"\bcosign\b"),
    re.compile(r"\bcrane\b"),
    re.compile(r"\bskopeo\b"),
    re.compile(r"\boras\b"),
    re.compile(r"\bregctl\b"),
    re.compile(r"\bgh\s+attestation\b"),
    re.compile(r"\bhelm\s+(push|registry\s+login)\b"),
    # A buildx exporter that pushes, however it is spelled.
    re.compile(r"\btype=registry\b"),
    re.compile(r"\bdocker\s+buildx\s+imagetools\b"),
    re.compile(r"\bimagetools\s+create\b"),
    re.compile(r"\bpodman\s+(login|push)\b"),
    re.compile(r"\bbuildah\s+(login|push)\b"),
    re.compile(r"\bnerdctl\s+(login|push)\b"),
    re.compile(r"\bdocker\s+compose\s+push\b"),
    re.compile(r"\bdocker\s+trust\b"),
    # Credentials for any of the above.
    re.compile(r"\bgithub\.token\b"),
    re.compile(r"\bGITHUB_TOKEN\b"),
    re.compile(r"\bsecrets\."),
]

# Actions that push, sign, attest or log in.
FORBIDDEN_ACTIONS = (
    "docker/login-action",
    "docker/build-push-action",
    "sigstore/cosign-installer",
    "actions/attest-build-provenance",
    "actions/attest-sbom",
    "actions/attest",
    "redhat-actions/push-to-registry",
)

ALLOWED_PERMISSION_SETS = ({}, {"contents": "read"})

REQUIRED_PR_PATHS = {
    "images/postgis-17-debian13/**",
    "catalog/images.yaml",
    "scripts/build_matrix.py",
    "scripts/validate_catalog_schema.py",
    "scripts/dockerfile_pins.py",
    # What the scanner gate reads: severities, ignore-unfixed and CVE exceptions.
    "catalog/policies.yaml",
    "scripts/load_scanner_policy.py",
    ".github/workflows/build-derivative-images.yml",
}

# The only step env the two Trivy steps may set: read the image from the local
# daemon, never from a registry.
TRIVY_STEP_ENV = {"TRIVY_IMAGE_SRC": "docker"}
CANCEL_IN_PROGRESS = "${{ github.event_name == 'pull_request' }}"
BUILD_JOB_IF = "needs.prepare.outputs.derivative_count != '0'"
GATE_IMAGE_REF = "${{ steps.inputs.outputs.image_ref }}"

# Every value the "Check build inputs" step takes from the matrix.
MATRIX_INPUTS = (
    "ROW_ID",
    "DOCKERFILE",
    "BUILD_CONTEXT",
    "BASE_REF",
    "BASE_DIGEST",
    "PLATFORM",
    "PUBLISH_ENABLED",
)

GOOD_INPUTS = {
    "ROW_ID": "postgis-17-debian13",
    "DOCKERFILE": "images/postgis-17-debian13/Dockerfile",
    "BUILD_CONTEXT": "images/postgis-17-debian13",
    "BASE_REF": "ghcr.io/byronwilliamscpa/dhi-postgres:17-debian13",
    "BASE_DIGEST": "sha256:" + "a" * 64,
    "PLATFORM": "linux/amd64",
    "PUBLISH_ENABLED": "false",
}
GOOD_OUTPUT_KEYS = {
    "image_ref",
    "sbom_file",
    "row_id",
    "base_ref",
    "base_digest",
    "publish_enabled",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def load(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def triggers(wf: dict[str, Any]) -> dict[str, Any]:
    """The `on:` block. PyYAML 1.1 parses the bare key `on` as boolean True."""
    block = wf.get("on", wf.get(True))
    if isinstance(block, str):
        return {block: None}
    if isinstance(block, list):
        return dict.fromkeys(block)
    assert isinstance(block, dict), "workflow has no `on:` block"
    return block


def jobs(wf: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return wf["jobs"]


def steps(wf: dict[str, Any]) -> list[dict[str, Any]]:
    return [s for job in jobs(wf).values() for s in job.get("steps", [])]


def run_scripts(wf: dict[str, Any]) -> list[str]:
    return [s["run"] for s in steps(wf) if "run" in s]


def strip_shell_comments(script: str) -> str:
    """Drop full-line comments and trailing ` # ...` comments.

    Used only for "must contain" checks, where removing too much is the safe
    direction: a required command can never be satisfied by a comment.
    """
    kept = []
    for line in script.splitlines():
        if line.lstrip().startswith("#"):
            continue
        kept.append(re.sub(r"\s+#.*$", "", line))
    return "\n".join(kept)


def uses_refs(wf: dict[str, Any]) -> list[str]:
    refs = [s["uses"] for s in steps(wf) if "uses" in s]
    refs += [job["uses"] for job in jobs(wf).values() if "uses" in job]
    return refs


def build_job(wf: dict[str, Any]) -> dict[str, Any]:
    matrix_jobs = [j for j in jobs(wf).values() if "strategy" in j]
    assert len(matrix_jobs) == 1, "expected exactly one matrix (build) job"
    return matrix_jobs[0]


def step_named(job: dict[str, Any], fragment: str) -> dict[str, Any]:
    found = [s for s in job["steps"] if fragment.lower() in s.get("name", "").lower()]
    assert len(found) == 1, f"expected one step named like {fragment!r}"
    return found[0]


# ---------------------------------------------------------------------------
# Checks (each returns a list of problems; empty means compliant)
# ---------------------------------------------------------------------------


def permission_problems(wf: dict[str, Any]) -> list[str]:
    problems = []
    if "permissions" not in wf:
        problems.append("no top-level permissions block")
    blocks = [("top-level", wf.get("permissions", {}))]
    blocks += [
        (name, j["permissions"]) for name, j in jobs(wf).items() if "permissions" in j
    ]
    for where, perms in blocks:
        if perms not in ALLOWED_PERMISSION_SETS:
            problems.append(
                f"{where}: permissions {perms!r} broader than contents: read"
            )
    for name, job in jobs(wf).items():
        if "permissions" not in job:
            problems.append(f"{name}: job has no explicit permissions")
    return problems


def trigger_problems(wf: dict[str, Any]) -> list[str]:
    on = triggers(wf)
    problems = []
    for banned in ("pull_request_target", "workflow_run"):
        if banned in on:
            problems.append(f"trigger {banned} is not allowed")
    for required in ("pull_request", "workflow_dispatch", "schedule"):
        if required not in on:
            problems.append(f"missing trigger {required}")
    return problems


def pinning_problems(wf: dict[str, Any]) -> list[str]:
    return [
        ref
        for ref in uses_refs(wf)
        if not ref.startswith("./") and not SHA_PIN_RE.match(ref)
    ]


def publish_problems(wf: dict[str, Any]) -> list[str]:
    problems = []
    for script in run_scripts(wf):
        for pattern in FORBIDDEN_RUN_RES:
            if pattern.search(script):
                problems.append(f"run step matches {pattern.pattern}")
    for ref in uses_refs(wf):
        if ref.split("@", 1)[0].startswith(FORBIDDEN_ACTIONS):
            problems.append(f"uses {ref}")
    for step in steps(wf):
        push = (step.get("with") or {}).get("push")
        if push not in (None, False, "false"):
            problems.append(f"step {step.get('name')!r} sets push: {push!r}")
    for name, job in jobs(wf).items():
        if "environment" in job:
            problems.append(f"{name}: uses a deployment environment")
    return problems


def secret_problems(wf: dict[str, Any]) -> list[str]:
    """Any secret or token reference in a parsed value (comments are gone).

    Covers `secrets.*`, the job token (`github.token`, `GITHUB_TOKEN`), and a
    job that calls a reusable workflow or passes `secrets:` on.
    """
    problems = []
    dumped = yaml.safe_dump(wf)
    for pattern in (r"\bsecrets\.", r"\bgithub\.token\b", r"\bGITHUB_TOKEN\b"):
        if re.search(pattern, dumped):
            problems.append(f"references {pattern}")
    for name, job in jobs(wf).items():
        for key in ("secrets", "uses"):
            if key in job:
                problems.append(f"{name}: job-level {key}")
    return problems


def continue_on_error_problems(wf: dict[str, Any]) -> list[str]:
    """No job or step may turn a failure into a pass."""
    problems = []
    for name, job in jobs(wf).items():
        if job.get("continue-on-error", False) is not False:
            problems.append(f"{name}: continue-on-error")
        for step in job.get("steps", []):
            if step.get("continue-on-error", False) is not False:
                problems.append(f"{name}/{step.get('name')}: continue-on-error")
    return problems


def trivy_steps(wf: dict[str, Any]) -> list[dict[str, Any]]:
    return [s for s in steps(wf) if s.get("uses", "").startswith("aquasecurity/trivy")]


def trivy_problems(wf: dict[str, Any]) -> list[str]:
    """Both Trivy steps scan the local image, from the daemon, and always run."""
    problems = []
    found = trivy_steps(wf)
    if len(found) != 2:
        problems.append(f"expected 2 trivy steps, found {len(found)}")
    for step in found:
        label = step.get("name")
        if step.get("env") != TRIVY_STEP_ENV:
            problems.append(f"{label}: env {step.get('env')!r} is not {TRIVY_STEP_ENV}")
        if (step.get("with") or {}).get("image-ref") != GATE_IMAGE_REF:
            problems.append(f"{label}: image-ref is not the locally built image")
        if "if" in step:
            problems.append(f"{label}: step is conditional")
    scopes = [("workflow", wf.get("env"))]
    scopes += [(name, job.get("env")) for name, job in jobs(wf).items()]
    for where, env in scopes:
        for key in env or {}:
            if key.startswith("TRIVY_"):
                problems.append(f"{where}: sets {key}")
    return problems


def concurrency_problems(wf: dict[str, Any]) -> list[str]:
    conc = wf.get("concurrency") or {}
    problems = []
    if "pull_request.number" not in str(conc.get("group")):
        problems.append("concurrency group is not per pull request")
    if conc.get("cancel-in-progress") != CANCEL_IN_PROGRESS:
        problems.append(f"cancel-in-progress is {conc.get('cancel-in-progress')!r}")
    return problems


def build_gate_problems(wf: dict[str, Any]) -> list[str]:
    cond = build_job(wf).get("if")
    return [] if cond == BUILD_JOB_IF else [f"build job if is {cond!r}"]


def refusal_step_problems(wf: dict[str, Any]) -> list[str]:
    """The refusal step must be unconditional, blocking, and read the row."""
    step = step_named(build_job(wf), "refuse publish")
    problems = []
    if "if" in step:
        problems.append("refusal step is conditional")
    if step.get("continue-on-error", False) is not False:
        problems.append("refusal step is non-blocking")
    if step.get("env", {}).get("PUBLISH_ENABLED") != "${{ matrix.publish_enabled }}":
        problems.append("refusal step does not read matrix.publish_enabled")
    return problems


def run_interpolation_problems(wf: dict[str, Any]) -> list[str]:
    """`${{ ... }}` inside run: is expanded before the shell parses it, so it is
    banned outright, comments included (Actions expands those too)."""
    return [
        s.get("name", "?") for s in steps(wf) if "run" in s and EXPR_RE.search(s["run"])
    ]


def matrix_step_problems(wf: dict[str, Any]) -> list[str]:
    calls = [
        strip_shell_comments(script)
        for script in run_scripts(wf)
        if "scripts/build_matrix.py" in strip_shell_comments(script)
    ]
    if not calls:
        return ["no step runs scripts/build_matrix.py"]
    return (
        []
        if all("--derivatives" in call for call in calls)
        else ["build_matrix.py is run without --derivatives"]
    )


# ---------------------------------------------------------------------------
# Running an extracted shell block
# ---------------------------------------------------------------------------


def run_block(
    script: str, env: dict[str, str], cwd: Path
) -> subprocess.CompletedProcess[str]:
    """Run a `run:` script the way Actions does: bash -eo pipefail."""
    full_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(cwd),
        "GITHUB_SHA": "0" * 40,
        **env,
    }
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        env=full_env,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def run_inputs_check(
    wf: dict[str, Any], tmp_path: Path, **overrides: str
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Execute "Check build inputs" in a scratch repo; return result and outputs."""
    script = step_named(build_job(wf), "check build inputs")["run"]
    inputs = {**GOOD_INPUTS, **overrides}
    dockerfile = tmp_path / GOOD_INPUTS["DOCKERFILE"]
    dockerfile.parent.mkdir(parents=True, exist_ok=True)
    dockerfile.write_text("FROM scratch\n")
    output = tmp_path / "github_output"
    output.write_text("")
    result = run_block(script, {**inputs, "GITHUB_OUTPUT": str(output)}, tmp_path)
    return result, output.read_text()


def run_refusal(wf: dict[str, Any], tmp_path: Path, publish_enabled: str) -> int:
    script = step_named(build_job(wf), "refuse publish")["run"]
    env = {"ROW_ID": "x", "PUBLISH_ENABLED": publish_enabled}
    return run_block(script, env, tmp_path).returncode


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def wf() -> dict[str, Any]:
    assert WORKFLOW.is_file(), f"{WORKFLOW} is missing"
    return load(WORKFLOW)


@pytest.fixture(scope="module")
def raw() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# The workflow as committed
# ---------------------------------------------------------------------------


class TestNeverPublishes:
    def test_permissions_no_broader_than_contents_read(self, wf):
        assert permission_problems(wf) == []

    def test_no_push_sign_attest_or_login(self, wf):
        assert publish_problems(wf) == []

    def test_no_secrets(self, wf):
        assert secret_problems(wf) == []

    def test_no_id_token_or_packages_permission(self, wf):
        blocks = [wf.get("permissions")] + [
            j.get("permissions") for j in jobs(wf).values()
        ]
        for perms in blocks:
            if isinstance(perms, dict):
                assert "id-token" not in perms
                assert "packages" not in perms
                assert "write" not in perms.values()

    def test_no_step_or_job_continues_on_error(self, wf):
        assert continue_on_error_problems(wf) == []

    def test_refusal_step_is_unconditional_and_blocking(self, wf):
        assert refusal_step_problems(wf) == []

    def test_refusal_step_passes_a_disabled_row(self, wf, tmp_path):
        assert run_refusal(wf, tmp_path, "false") == 0

    @pytest.mark.parametrize("value", ["true", "yes", "", "False", "false "])
    def test_refusal_step_fails_anything_but_false(self, wf, tmp_path, value):
        assert run_refusal(wf, tmp_path, value) == 1

    def test_build_loads_locally_and_never_pushes(self, wf):
        build = step_named(build_job(wf), "build image")
        script = strip_shell_comments(build["run"])
        assert re.search(r"\bdocker\s+(buildx\s+)?build\b", script)
        assert "--load" in script
        assert "--push" not in build["run"]


class TestTriggers:
    def test_triggers(self, wf):
        assert trigger_problems(wf) == []

    def test_pull_request_paths_cover_the_inputs(self, wf):
        paths = set(triggers(wf)["pull_request"]["paths"])
        assert REQUIRED_PR_PATHS <= paths

    def test_schedule_is_at_most_weekly(self, wf):
        crons = [entry["cron"] for entry in triggers(wf)["schedule"]]
        assert len(crons) == 1
        minute, hour, dom, month, dow = crons[0].split()
        assert minute.isdigit() and hour.isdigit()
        assert (dom, month) == ("*", "*")
        assert dow.isdigit(), "day-of-week must name a single day (weekly)"

    def test_workflow_dispatch_takes_no_inputs(self, wf):
        assert not (triggers(wf)["workflow_dispatch"] or {}).get("inputs")


class TestHygiene:
    def test_actions_pinned_by_full_sha(self, wf):
        assert pinning_problems(wf) == []

    def test_pinned_shas_already_used_by_other_workflows(self, wf):
        """No invented SHAs: every action@sha here appears in a sibling workflow."""
        known = set()
        for path in WORKFLOWS.glob("*.yml"):
            if path != WORKFLOW:
                known.update(uses_refs(load(path)))
        assert [ref for ref in uses_refs(wf) if ref not in known] == []

    def test_every_uses_line_has_a_version_comment(self, raw):
        lines = [ln for ln in raw.splitlines() if USES_LINE_RE.search(ln.strip())]
        assert lines
        for line in lines:
            match = USES_LINE_RE.search(line.strip())
            assert match and match.group(2), f"no version comment: {line.strip()}"

    def test_no_expression_inside_run(self, wf):
        assert run_interpolation_problems(wf) == []

    def test_no_matrix_or_event_expression_inside_run(self, wf):
        for script in run_scripts(wf):
            assert not MATRIX_EXPR_RE.search(script)
            assert not EVENT_EXPR_RE.search(script)

    def test_checkout_does_not_persist_credentials(self, wf):
        checkouts = [
            s for s in steps(wf) if s.get("uses", "").startswith("actions/checkout@")
        ]
        assert checkouts
        for step in checkouts:
            assert step["with"]["persist-credentials"] is False

    def test_every_job_has_a_timeout(self, wf):
        for name, job in jobs(wf).items():
            assert isinstance(job.get("timeout-minutes"), int), name

    def test_concurrency_cancels_superseded_pr_runs_only(self, wf):
        assert concurrency_problems(wf) == []


class TestMatrix:
    def test_matrix_step_uses_derivatives(self, wf):
        assert matrix_step_problems(wf) == []

    def test_build_job_skips_cleanly_on_empty_matrix(self, wf):
        assert build_gate_problems(wf) == []

    def test_rows_are_never_dropped_on_publish_enabled(self, wf):
        """Every row is built: publish_enabled gates nothing but the refusal."""
        job = build_job(wf)
        assert "publish_enabled" not in str(job.get("if", ""))
        assert "include" not in str(job["strategy"].get("matrix", ""))
        assert "exclude" not in str(job["strategy"])
        for step in job["steps"]:
            assert "publish_enabled" not in str(step.get("if", ""))

    def test_publish_gate_reads_the_row_and_can_fail(self, wf):
        job = build_job(wf)
        gate = step_named(job, "refuse publish")
        assert gate["env"]["PUBLISH_ENABLED"] == "${{ matrix.publish_enabled }}"
        script = strip_shell_comments(gate["run"])
        assert "exit 1" in script

    def test_summary_carries_publish_enabled(self, wf):
        job = build_job(wf)
        summary = step_named(job, "job summary")
        assert (
            summary["env"]["PUBLISH_ENABLED"]
            == "${{ steps.inputs.outputs.publish_enabled }}"
        )
        script = strip_shell_comments(summary["run"])
        assert "GITHUB_STEP_SUMMARY" in script
        assert "publishing disabled" in script

    def test_always_run_steps_read_no_raw_matrix_values(self, wf):
        """A step that runs after a failed input check must not print raw values.

        `if: always()` steps run even when "Check build inputs" rejected the
        row, so their env may carry only validated step outputs.
        """
        for step in build_job(wf)["steps"]:
            if "run" in step and "always()" in str(step.get("if", "")):
                for key, value in (step.get("env") or {}).items():
                    assert "matrix." not in str(value), f"{step['name']}: {key}"


class TestVerification:
    def test_smoke_script_runs_on_the_built_image(self, wf):
        smoke = step_named(build_job(wf), "smoke")
        script = strip_shell_comments(smoke["run"])
        assert SMOKE in script and "IMAGE_REF" in script
        assert "if" not in smoke, "the smoke test must run on every build"

    def test_trivy_gate_matches_the_mirror_policy(self, wf):
        """Same severities, exit code, ignore-unfixed and ignore file wiring."""
        ours = step_named(build_job(wf), "trivy gate")
        mirror_gate = step_named(
            load(MIRROR)["jobs"]["mirror-dhi"], "trivy promotion gate"
        )
        assert ours["uses"] == mirror_gate["uses"]
        mine = {k: v for k, v in ours["with"].items() if k != "image-ref"}
        theirs = {k: v for k, v in mirror_gate["with"].items() if k != "image-ref"}
        assert mine == theirs
        assert mine["exit-code"] == "1"

    def test_policy_loaded_from_catalog(self, wf):
        policy = step_named(build_job(wf), "load scanner policy")
        script = strip_shell_comments(policy["run"])
        assert "scripts/load_scanner_policy.py" in script
        assert "catalog/policies.yaml" in script

    def test_sbom_uploaded_with_short_retention(self, wf):
        uploads = [
            s
            for s in build_job(wf)["steps"]
            if s.get("uses", "").startswith("actions/upload-artifact@")
        ]
        sbom = [s for s in uploads if "sbom" in s["with"]["name"]]
        assert len(sbom) == 1
        assert int(sbom[0]["with"]["retention-days"]) <= 30
        for step in uploads:
            assert int(step["with"]["retention-days"]) <= 30

    def test_sbom_generated_with_pinned_syft(self, wf):
        sbom = step_named(build_job(wf), "sbom with syft")
        script = strip_shell_comments(sbom["run"])
        assert "anchore/syft:${SYFT_VERSION}@sha256:${SYFT_SHA256}" in script
        assert wf["env"]["SYFT_SHA256"] == load(MIRROR)["env"]["SYFT_SHA256"]
        assert wf["env"]["SYFT_VERSION"] == load(MIRROR)["env"]["SYFT_VERSION"]


class TestBuildInputsCheck:
    """ "Check build inputs" is executed with bash against crafted values."""

    def test_every_matrix_value_is_covered(self, wf):
        step = step_named(build_job(wf), "check build inputs")
        from_matrix = {key for key, val in step["env"].items() if "matrix." in str(val)}
        assert from_matrix == set(MATRIX_INPUTS)
        loop = re.search(r"for name in ([A-Z_ ]+); do", step["run"])
        assert loop, "no line-break loop over the matrix values"
        assert set(loop.group(1).split()) == from_matrix

    def test_uses_whole_value_matching_not_grep(self, wf):
        script = strip_shell_comments(
            step_named(build_job(wf), "check build inputs")["run"]
        )
        assert "=~" in script
        assert "$'\\n'" in script and "$'\\r'" in script
        assert "grep" not in script
        assert "printf" not in script

    def test_good_row_passes_and_writes_exactly_the_expected_outputs(
        self, wf, tmp_path
    ):
        result, output = run_inputs_check(wf, tmp_path)
        assert result.returncode == 0, result.stdout + result.stderr
        lines = output.splitlines()
        assert {line.split("=", 1)[0] for line in lines} == GOOD_OUTPUT_KEYS
        assert len(lines) == len(GOOD_OUTPUT_KEYS)
        assert "image_ref=derivative-ci/postgis-17-debian13:" + "0" * 40 in lines
        assert "publish_enabled=false" in lines

    @pytest.mark.parametrize("name", MATRIX_INPUTS)
    @pytest.mark.parametrize(
        "suffix",
        [
            "\nsbom_file=../../etc/x\n::warning::injected",
            "\nimage_ref=docker.io/evil/img:tag\nz=",
            "\n",
            "\r",
            "\r\n::error::injected",
        ],
        ids=["inject-output", "inject-image-ref", "trailing-lf", "cr", "crlf"],
    )
    def test_line_break_in_any_matrix_value_is_rejected(
        self, wf, tmp_path, name, suffix
    ):
        result, output = run_inputs_check(
            wf, tmp_path, **{name: GOOD_INPUTS[name] + suffix}
        )
        assert result.returncode == 1, result.stdout
        assert output == "", "a rejected row must write nothing to GITHUB_OUTPUT"
        assert "::warning::injected" not in result.stdout
        assert "::error::injected" not in result.stdout

    def test_line_break_at_the_start_is_rejected(self, wf, tmp_path):
        result, output = run_inputs_check(
            wf, tmp_path, ROW_ID="x\n" + GOOD_INPUTS["ROW_ID"]
        )
        assert result.returncode == 1 and output == ""

    @pytest.mark.parametrize(
        ("name", "value"),
        [
            ("ROW_ID", "Postgis"),
            ("ROW_ID", "-postgis"),
            ("ROW_ID", "a" * 65),
            ("ROW_ID", "a;touch x"),
            ("ROW_ID", "a b"),
            ("ROW_ID", ""),
            ("BUILD_CONTEXT", "images/.."),
            ("BUILD_CONTEXT", "images/."),
            ("BUILD_CONTEXT", "images/a/b"),
            ("BUILD_CONTEXT", "/images/a"),
            ("BUILD_CONTEXT", "other/a"),
            ("DOCKERFILE", "images/postgis-17-debian13/Other"),
            ("BASE_REF", "docker.io/evil/img:tag"),
            ("BASE_REF", "ghcr.io/someoneelse/img:tag"),
            ("BASE_REF", "ghcr.io/byronwilliamscpa/dhi-postgres"),
            ("BASE_REF", "ghcr.io/byronwilliamscpa/dhi-postgres:17 x"),
            ("BASE_DIGEST", "sha256:abc"),
            ("BASE_DIGEST", "sha256:" + "A" * 64),
            ("BASE_DIGEST", "sha256:" + "a" * 65),
            ("PLATFORM", "linux/arm64"),
            ("PLATFORM", "linux/arm/v7"),
            ("PLATFORM", "linux/amd64,linux/arm64"),
            ("PLATFORM", "amd64"),
            ("PUBLISH_ENABLED", "yes"),
            ("PUBLISH_ENABLED", "True"),
            ("PUBLISH_ENABLED", ""),
        ],
    )
    def test_bad_shapes_are_rejected(self, wf, tmp_path, name, value):
        result, output = run_inputs_check(wf, tmp_path, **{name: value})
        assert result.returncode == 1, result.stdout
        assert output == ""

    def test_publish_enabled_true_passes_the_input_check(self, wf, tmp_path):
        """Refusing a true row is the later step's job, after it was verified."""
        result, output = run_inputs_check(wf, tmp_path, PUBLISH_ENABLED="true")
        assert result.returncode == 0
        assert "publish_enabled=true" in output.splitlines()

    def test_missing_dockerfile_is_rejected(self, wf, tmp_path):
        script = step_named(build_job(wf), "check build inputs")["run"]
        output = tmp_path / "out"
        output.write_text("")
        result = run_block(
            script, {**GOOD_INPUTS, "GITHUB_OUTPUT": str(output)}, tmp_path
        )
        assert result.returncode == 1
        assert output.read_text() == ""


class TestTrivyAndConcurrency:
    def test_trivy_steps_scan_the_local_image_from_the_daemon(self, wf):
        assert trivy_problems(wf) == []


# ---------------------------------------------------------------------------
# The checks themselves reject bad workflows (mutation tests)
# ---------------------------------------------------------------------------


def _mutated(wf: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy(wf)


class TestChecksRejectMutations:
    @pytest.mark.parametrize(
        "perms",
        [
            {"contents": "write"},
            {"contents": "read", "id-token": "write"},
            {"contents": "read", "packages": "write"},
            "write-all",
            "read-all",
        ],
    )
    def test_broad_job_permissions_rejected(self, wf, perms):
        bad = _mutated(wf)
        build_job(bad)["permissions"] = perms
        assert permission_problems(bad)

    def test_broad_top_level_permissions_rejected(self, wf):
        bad = _mutated(wf)
        bad["permissions"] = {"contents": "read", "id-token": "write"}
        assert permission_problems(bad)

    def test_pull_request_target_rejected(self, wf):
        bad = _mutated(wf)
        triggers(bad)["pull_request_target"] = None
        assert trigger_problems(bad)

    def test_unpinned_action_rejected(self, wf):
        bad = _mutated(wf)
        build_job(bad)["steps"][0]["uses"] = "step-security/harden-runner@v2"
        assert pinning_problems(bad)

    @pytest.mark.parametrize(
        "script",
        [
            'docker push "${IMAGE_REF}"',
            'printf %s "$T" | docker login ghcr.io -u x --password-stdin',
            'docker buildx build --push -t "${IMAGE_REF}" .',
            'cosign sign --yes "${IMAGE_REF}"',
            'crane copy "${A}" "${B}"',
        ],
    )
    def test_publish_commands_rejected(self, wf, script):
        bad = _mutated(wf)
        build_job(bad)["steps"].append({"name": "x", "run": script})
        assert publish_problems(bad)

    def test_publish_actions_rejected(self, wf):
        bad = _mutated(wf)
        build_job(bad)["steps"].append(
            {"uses": "docker/login-action@" + "0" * 40, "with": {"registry": "ghcr.io"}}
        )
        assert publish_problems(bad)

    def test_push_true_input_rejected(self, wf):
        bad = _mutated(wf)
        build_job(bad)["steps"].append(
            {"uses": "x/y@" + "0" * 40, "with": {"push": True}}
        )
        assert publish_problems(bad)

    def test_matrix_expression_in_run_rejected(self, wf):
        bad = _mutated(wf)
        build_job(bad)["steps"].append({"name": "x", "run": 'echo "${{ matrix.id }}"'})
        assert run_interpolation_problems(bad)

    def test_event_expression_in_run_rejected(self, wf):
        bad = _mutated(wf)
        build_job(bad)["steps"].append(
            {"name": "x", "run": "echo ${{ github.event.pull_request.title }}"}
        )
        assert run_interpolation_problems(bad)

    def test_matrix_without_derivatives_rejected(self, wf):
        bad = _mutated(wf)
        for step in steps(bad):
            if "run" in step and "build_matrix.py" in step["run"]:
                step["run"] = step["run"].replace("--derivatives", "")
        assert matrix_step_problems(bad)

    def test_derivatives_only_in_a_comment_rejected(self, wf):
        bad = _mutated(wf)
        for step in steps(bad):
            if "run" in step and "build_matrix.py" in step["run"]:
                step["run"] = (
                    "# --derivatives\n"
                    "python3 scripts/build_matrix.py catalog/images.yaml"
                    "  # --derivatives\n"
                )
        assert matrix_step_problems(bad)

    def test_secret_reference_rejected(self, wf):
        bad = _mutated(wf)
        build_job(bad)["steps"].append(
            {"name": "x", "env": {"T": "${{ secrets.X }}"}, "run": "true"}
        )
        assert secret_problems(bad)

    @pytest.mark.parametrize(
        "script",
        [
            'docker buildx build --output type=registry,name="${IMAGE_REF}" .',
            'docker buildx build --output=type=registry,push=true -t "${T}" .',
            'docker buildx imagetools create -t "${A}" "${B}"',
            'podman login ghcr.io -u x --password-stdin <<< "${T}"',
            'podman push "${IMAGE_REF}"',
            'buildah push "${IMAGE_REF}" docker://x',
            'nerdctl push "${IMAGE_REF}"',
            "docker compose push",
            'echo "${GITHUB_TOKEN}" > /tmp/t',
            'echo "${{ github.token }}"',
        ],
    )
    def test_more_publish_commands_rejected(self, wf, script):
        bad = _mutated(wf)
        build_job(bad)["steps"].append({"name": "x", "run": script})
        assert publish_problems(bad)

    @pytest.mark.parametrize(
        "env",
        [{"GH_TOKEN": "${{ github.token }}"}, {"T": "${{ secrets.GITHUB_TOKEN }}"}],
    )
    def test_token_in_env_rejected(self, wf, env):
        bad = _mutated(wf)
        build_job(bad)["steps"].append({"name": "x", "env": env, "run": "true"})
        assert secret_problems(bad)

    def test_reusable_workflow_call_rejected(self, wf):
        bad = _mutated(wf)
        jobs(bad)["publish"] = {
            "uses": "./.github/workflows/publish-approved-image.yml",
            "secrets": "inherit",  # pragma: allowlist secret
        }
        problems = secret_problems(bad)
        assert any("job-level uses" in p for p in problems)
        assert any("job-level secrets" in p for p in problems)

    @pytest.mark.parametrize("fragment", ["run smoke", "trivy gate", "refuse publish"])
    @pytest.mark.parametrize("value", [True, "true", "${{ always() }}"])
    def test_continue_on_error_on_a_step_rejected(self, wf, fragment, value):
        bad = _mutated(wf)
        step_named(build_job(bad), fragment)["continue-on-error"] = value
        assert continue_on_error_problems(bad)

    def test_continue_on_error_on_the_build_job_rejected(self, wf):
        bad = _mutated(wf)
        build_job(bad)["continue-on-error"] = True
        assert continue_on_error_problems(bad)

    @pytest.mark.parametrize(
        "env",
        [
            {"TRIVY_IMAGE_SRC": "remote"},
            {"TRIVY_IMAGE_SRC": "docker", "TRIVY_SCANNERS": "misconfig"},
            {"TRIVY_IMAGE_SRC": "docker", "TRIVY_SKIP_DB_UPDATE": "true"},
            {},
        ],
    )
    def test_trivy_gate_env_change_rejected(self, wf, env):
        bad = _mutated(wf)
        gate = step_named(build_job(bad), "trivy gate")
        if env:
            gate["env"] = env
        else:
            del gate["env"]
        assert trivy_problems(bad)

    def test_trivy_gate_scanning_another_image_rejected(self, wf):
        bad = _mutated(wf)
        step_named(build_job(bad), "trivy gate")["with"]["image-ref"] = "docker.io/x:1"
        assert trivy_problems(bad)

    def test_trivy_gate_made_conditional_rejected(self, wf):
        bad = _mutated(wf)
        step_named(build_job(bad), "trivy gate")["if"] = "false"
        assert trivy_problems(bad)

    def test_trivy_env_at_job_level_rejected(self, wf):
        bad = _mutated(wf)
        build_job(bad)["env"] = {"TRIVY_SCANNERS": "misconfig"}
        assert trivy_problems(bad)

    def test_refusal_step_if_false_rejected(self, wf):
        bad = _mutated(wf)
        step_named(build_job(bad), "refuse publish")["if"] = "false"
        assert refusal_step_problems(bad)

    def test_refusal_step_neutered_in_the_script_fails_when_run(self, wf, tmp_path):
        """`if false; then` keeps `exit 1` in the text but never takes it."""
        bad = _mutated(wf)
        step = step_named(build_job(bad), "refuse publish")
        step["run"] = step["run"].replace(
            '[ "${PUBLISH_ENABLED}" != "false" ]', "false"
        )
        assert step["run"] != step_named(build_job(wf), "refuse publish")["run"]
        assert run_refusal(bad, tmp_path, "true") == 0, "mutation must be a no-op"
        assert run_refusal(wf, tmp_path, "true") == 1

    def test_refusal_step_reading_another_value_rejected(self, wf):
        bad = _mutated(wf)
        step_named(build_job(bad), "refuse publish")["env"]["PUBLISH_ENABLED"] = "false"
        assert refusal_step_problems(bad)

    @pytest.mark.parametrize(
        "value",
        [
            "${{ github.event_name != 'pull_request' }}",
            "true",
            False,
            "${{ github.event_name == 'pull_request' || true }}",
        ],
    )
    def test_cancel_in_progress_change_rejected(self, wf, value):
        bad = _mutated(wf)
        bad["concurrency"]["cancel-in-progress"] = value
        assert concurrency_problems(bad)

    @pytest.mark.parametrize(
        "cond",
        [
            "needs.prepare.outputs.derivative_count == '0'",
            "always()",
            "needs.prepare.outputs.derivative_count != '0' || true",
        ],
    )
    def test_build_job_if_change_rejected(self, wf, cond):
        bad = _mutated(wf)
        build_job(bad)["if"] = cond
        assert build_gate_problems(bad)
