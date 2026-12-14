"""Static tests for .github/workflows/build-derivative-images.yml (A3, T3).

The derivative workflow builds, smoke-tests, scans and SBOMs custom_derivative
images. It must never publish: no registry push, no signing, no registry
login, no id-token or packages permission. These tests parse the workflow with
PyYAML (so YAML comments never count) and strip shell comments from `run:`
scripts before any "must contain" check, so a comment cannot satisfy an
assertion. Each check is a plain function over the parsed workflow, and the
negative tests feed it a mutated copy to prove the check actually fails.

Nothing here runs the workflow; GitHub Actions does that.
"""

from __future__ import annotations

import copy
import re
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
    ".github/workflows/build-derivative-images.yml",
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
    """Any `secrets.` reference in a parsed value (comments are already gone)."""
    dumped = yaml.safe_dump(wf)
    return ["references secrets"] if re.search(r"\bsecrets\.", dumped) else []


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

    def test_concurrency_cancels_superseded_pr_runs(self, wf):
        conc = wf["concurrency"]
        assert "pull_request.number" in conc["group"]
        assert "pull_request" in str(conc["cancel-in-progress"])


class TestMatrix:
    def test_matrix_step_uses_derivatives(self, wf):
        assert matrix_step_problems(wf) == []

    def test_build_job_skips_cleanly_on_empty_matrix(self, wf):
        cond = build_job(wf)["if"]
        assert "derivative_count" in cond and "'0'" in cond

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
        assert summary["env"]["PUBLISH_ENABLED"] == "${{ matrix.publish_enabled }}"
        script = strip_shell_comments(summary["run"])
        assert "GITHUB_STEP_SUMMARY" in script
        assert "publishing disabled" in script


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
