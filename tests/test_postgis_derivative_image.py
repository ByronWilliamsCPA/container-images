"""Static tests for images/postgis-17-debian13 (the PostGIS derivative image).

Covers: every FROM pinned by sha256 digest (and the checker rejects an
unpinned one), no :latest, no pipe-to-shell downloads, no remote ADD,
COPY --from only from local stages, the base digest label matching the FROM
pin, a non-root final USER, the entrypoint wrapper's shell discipline, the
smoke script being executable, the wrapper's init-state handling (the
completion marker, the refusal of incomplete clusters, prompt signal exits),
the health check naming the configured role, and the README documenting the
pac caveats. These read files only; behaviour is proven by smoke.sh against a
built image.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
from dockerfile_pins import (  # noqa: E402
    DIGEST_RE,
    from_refs,
    instructions,
    unpinned_from_refs,
)

IMAGE_DIR = Path(__file__).parent.parent / "images" / "postgis-17-debian13"
DOCKERFILE = IMAGE_DIR / "Dockerfile"
WRAPPER = IMAGE_DIR / "entrypoint-wrapper.sh"
HEALTHCHECK = IMAGE_DIR / "healthcheck.sh"
COLLECT = IMAGE_DIR / "collect-postgis.sh"
SMOKE = IMAGE_DIR / "smoke.sh"
README = IMAGE_DIR / "README.md"

EM_DASH = "\u2014"
PIPE_TO_SHELL_RE = re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(ba|da|z)?sh\b")


@pytest.fixture(scope="module")
def dockerfile() -> str:
    return DOCKERFILE.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Dockerfile pinning and supply-chain hygiene
# ---------------------------------------------------------------------------


class TestDockerfilePinning:
    def test_every_from_is_digest_pinned(self, dockerfile: str):
        """Every external FROM carries @sha256:<64 hex>; stage names are allowed."""
        assert unpinned_from_refs(dockerfile) == []

    def test_at_least_two_external_bases(self, dockerfile: str):
        """Both the runtime and the builder are external, pinned images."""
        external = [r for r in from_refs(dockerfile) if DIGEST_RE.search(r)]
        assert len(external) >= 2

    @pytest.mark.parametrize(
        "sample",
        [
            "FROM debian:trixie-slim\n",
            "FROM debian:trixie-slim AS builder\nFROM builder\n",
            "FROM --platform=linux/amd64 debian@sha256:abc\n",
            "FROM ghcr.io/x/y:1@sha256:" + "0" * 64 + " AS a\nFROM debian:latest\n",
        ],
    )
    def test_checker_rejects_unpinned_from(self, sample: str):
        """The pinning checker itself flags unpinned or malformed references."""
        assert unpinned_from_refs(sample) != []

    def test_no_latest_tag(self, dockerfile: str):
        """No FROM reference uses the :latest tag."""
        assert not [r for r in from_refs(dockerfile) if ":latest" in r]

    def test_no_syntax_directive(self, dockerfile: str):
        """A `# syntax=` line would pull a frontend image by tag (unpinned)."""
        assert not re.search(r"^#\s*syntax\s*=", dockerfile, re.MULTILINE)

    def test_no_remote_add(self, dockerfile: str):
        """ADD must not fetch from a URL."""
        for keyword, args in instructions(dockerfile):
            if keyword == "ADD":
                assert not re.search(r"\b(https?|ftp)://", args)

    def test_copy_from_only_local_stages(self, dockerfile: str):
        """COPY --from names a stage, never an external image reference."""
        stages = set()
        for keyword, args in instructions(dockerfile):
            if keyword == "FROM":
                parts = args.split()
                if len(parts) >= 3 and parts[1].upper() == "AS":
                    stages.add(parts[2])
            if keyword == "COPY":
                match = re.search(r"--from=(\S+)", args)
                if match:
                    assert match.group(1) in stages

    def test_base_digest_label_matches_runtime_from(self, dockerfile: str):
        """The OCI base.digest label is the digest the runtime stage pins."""
        runtime = next(
            r for r in from_refs(dockerfile) if "dhi-postgres:17-debian13@" in r
        )
        digest = runtime.split("@", 1)[1]
        assert f'org.opencontainers.image.base.digest="{digest}"' in dockerfile

    def test_final_user_is_uid_70(self, dockerfile: str):
        """The last USER instruction runs the image as uid 70, not root."""
        users = [a for k, a in instructions(dockerfile) if k == "USER"]
        assert users and users[-1].split(":")[0] == "70"

    def test_dhi_labels_neutralised(self, dockerfile: str):
        """Inherited DHI provenance labels are blanked on the derivative."""
        for key in ("name", "version", "definition", "variant", "url"):
            assert f'com.docker.dhi.{key}=""' in dockerfile

    def test_hardening_class_label(self, dockerfile: str):
        assert 'homelab.hardening.class="database"' in dockerfile

    def test_healthcheck_runs_the_role_aware_script(self, dockerfile: str):
        """A bare pg_isready probes as role postgres and logs FATAL per check."""
        checks = [a for k, a in instructions(dockerfile) if k == "HEALTHCHECK"]
        assert len(checks) == 1
        assert checks[0].endswith('CMD ["/usr/local/bin/healthcheck.sh"]')
        copies = [a for k, a in instructions(dockerfile) if k == "COPY"]
        assert "--chmod=0755 healthcheck.sh /usr/local/bin/healthcheck.sh" in copies


# ---------------------------------------------------------------------------
# Shell scripts
# ---------------------------------------------------------------------------


def first_code_line(text: str) -> str:
    """First line that is not the shebang, a comment, or blank."""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            return stripped
    return ""


def code_lines(text: str) -> list[str]:
    """Stripped lines that are not blank and not full-line comments."""
    return [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def line_index(lines: list[str], pattern: str, start: int = 0) -> int:
    """Index of the first code line at or after start matching the regex."""
    for index, line in enumerate(lines[start:], start):
        if re.search(pattern, line):
            return index
    pytest.fail(f"no code line matches {pattern!r}")


def function_body(lines: list[str], name: str) -> list[str]:
    """Code lines of a top-level `name() {` ... `}` shell function."""
    start = line_index(lines, rf"^{re.escape(name)}\(\)\s*\{{$")
    end = lines.index("}", start)
    return lines[start + 1 : end]


@pytest.fixture(scope="module")
def wrapper_lines() -> list[str]:
    return code_lines(WRAPPER.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "path", [WRAPPER, HEALTHCHECK, COLLECT, SMOKE], ids=lambda p: p.name
)
def test_scripts_have_no_pipe_to_shell(path: Path):
    """No curl|sh or wget|sh style download-and-run in any script."""
    assert not PIPE_TO_SHELL_RE.search(path.read_text(encoding="utf-8"))


def test_pipe_to_shell_pattern_matches_known_bad():
    """Guard the guard: the regex recognises the forms it must reject."""
    for bad in ("curl -fsSL https://x | sh", "wget -qO- https://x |bash"):
        assert PIPE_TO_SHELL_RE.search(bad)


class TestWrapper:
    def test_starts_with_set_eu(self):
        """The first statement is `set -eu` (optionally with more flags)."""
        assert first_code_line(WRAPPER.read_text(encoding="utf-8")).startswith(
            "set -eu"
        )

    def test_execs_upstream_entrypoint(self, wrapper_lines: list[str]):
        """Signals reach postgres because the wrapper replaces itself last."""
        assert "UPSTREAM=/usr/local/bin/docker-entrypoint.sh" in wrapper_lines
        assert wrapper_lines[-1] == 'exec "$UPSTREAM" "$@"'

    def test_marker_lives_in_the_data_dir(self, wrapper_lines: list[str]):
        """Init state travels with the volume (the rootfs is read-only)."""
        assert 'MARKER="$PGDATA/.entrypoint-wrapper-init-complete"' in wrapper_lines
        assert 'SENTINEL="$PGDATA/.entrypoint-wrapper-init-incomplete"' in wrapper_lines

    def test_marker_written_only_after_init_and_clean_stop(
        self, wrapper_lines: list[str]
    ):
        """Order: scripts loop, server stop, postmaster reaped, marker, exec."""
        loop = line_index(wrapper_lines, r'^for f in "\$INITDIR"/\*; do$')
        loop_end = wrapper_lines.index("done", loop)
        stop = line_index(
            wrapper_lines,
            r'^pg_ctl -D "\$PGDATA" -m fast -w stop > /dev/null$',
            loop_end,
        )
        reap = line_index(wrapper_lines, r'^wait "\$pid"$', loop_end)
        exit_trap_off = line_index(wrapper_lines, r"^trap - EXIT$", reap)
        marker = line_index(wrapper_lines, r'^mv -f "\$SENTINEL" "\$MARKER"$')
        assert loop < loop_end < stop < reap < exit_trap_off < marker
        assert marker < len(wrapper_lines) - 1
        # Nothing else creates the marker.
        writes = [i for i, line in enumerate(wrapper_lines) if '"$MARKER"' in line]
        assert [i for i in writes if not wrapper_lines[i].startswith("if ")] == [marker]

    def test_plain_exec_requires_marker_and_pg_version(self, wrapper_lines: list[str]):
        """PG_VERSION alone must not count as initialised."""
        version = line_index(
            wrapper_lines, r'^if \[ -s "\$PGDATA/PG_VERSION" \]; then$'
        )
        assert wrapper_lines[version + 1] == 'if [ -e "$MARKER" ]; then'
        assert wrapper_lines[version + 2] == 'exec "$UPSTREAM" "$@"'
        assert wrapper_lines[version + 4].startswith("refuse ")
        # The PG_VERSION test is never OR-ed into a plain-exec shortcut.
        assert not [
            line for line in wrapper_lines if "PG_VERSION" in line and "||" in line
        ]

    def test_incomplete_sentinel_refuses_before_anything_runs(
        self, wrapper_lines: list[str]
    ):
        sentinel = line_index(wrapper_lines, r'^if \[ -e "\$SENTINEL" \]; then$')
        assert wrapper_lines[sentinel + 1].startswith("refuse ")
        first_upstream_run = line_index(wrapper_lines, r'"\$UPSTREAM" "\$@" -c')
        assert sentinel < first_upstream_run
        assert "exit 1" in function_body(wrapper_lines, "refuse")

    def test_signal_traps_exit_nonzero(self, wrapper_lines: list[str]):
        """TERM and INT end the wrapper, they do not just kill and carry on."""
        traps = {
            m.group(2): m.group(1)
            for line in wrapper_lines
            if (m := re.match(r"^trap '([^']*)' (TERM|INT)$", line))
        }
        assert traps == {"TERM": "exit 143", "INT": "exit 130"}

    def test_traps_installed_before_the_init_server_starts(
        self, wrapper_lines: list[str]
    ):
        """As PID 1, bash ignores TERM and INT that have no handler."""
        start = line_index(
            wrapper_lines, r'^"\$UPSTREAM" "\$@" -c listen_addresses= &$'
        )
        for pattern in (
            r"^trap fail_init EXIT$",
            r"^trap '.*' TERM$",
            r"^trap '.*' INT$",
        ):
            assert line_index(wrapper_lines, pattern) < start

    def test_exit_handler_stops_server_and_marks_incomplete(
        self, wrapper_lines: list[str]
    ):
        body = function_body(wrapper_lines, "fail_init")
        assert body[0] == "local rc=$?"
        assert any(re.search(r"pg_ctl .*-m fast .*stop", line) for line in body)
        assert ': > "$SENTINEL" 2> /dev/null && marked=yes' in body
        assert body[-1] == 'exit "$rc"'
        assert "rc=1" in body

    def test_scripts_run_in_background_and_are_waited_on(
        self, wrapper_lines: list[str]
    ):
        """A foreground child would defer the TERM/INT trap until it returns."""
        for launch in (r'^"\$f" &$', r"^psql .* -f \"\$f\" > /dev/null &$"):
            index = line_index(wrapper_lines, launch)
            assert wrapper_lines[index + 1] == "child=$!"
            assert wrapper_lines[index + 2] == 'wait "$child"'

    def test_root_is_refused_not_passed_to_upstream(self, wrapper_lines: list[str]):
        """Root must not depend on the base lacking gosu: refuse explicitly."""
        root = line_index(wrapper_lines, r'^if \[ "\$\(id -u\)" -eq 0 \]; then$')
        assert wrapper_lines[root + 1].startswith("refuse ")
        assert "uid 70" in wrapper_lines[root + 1]
        assert wrapper_lines[root + 2] == "fi"
        assert root < line_index(wrapper_lines, r'^if \[ -e "\$SENTINEL" \]; then$')
        assert root > line_index(wrapper_lines, r"^refuse\(\) \{$")
        # The only exec of upstream before the first start is the marker path.
        execs = [i for i, ln in enumerate(wrapper_lines[:root]) if "exec " in ln]
        assert execs == []

    def test_sql_init_results_never_reach_the_log(self, wrapper_lines: list[str]):
        """Result rows may carry sensitive data: stdout of psql is discarded."""
        psql = [ln for ln in wrapper_lines if ln.startswith("psql ")]
        assert len(psql) == 1
        assert psql[0].endswith('-f "$f" > /dev/null &')
        assert "2>&1" not in psql[0]

    def test_failure_message_matches_what_was_written(self, wrapper_lines: list[str]):
        """The words "marked incomplete" appear only when the sentinel exists."""
        body = function_body(wrapper_lines, "fail_init")
        assert ': > "$SENTINEL" 2> /dev/null && marked=yes' in body
        said = [i for i, ln in enumerate(body) if "marked incomplete" in ln]
        assert len(said) == 1
        assert body[said[0] - 1] == 'if [ "$marked" = yes ]; then'
        assert any("no incomplete marker was written" in ln for ln in body)
        assert any("could not be written" in ln for ln in body)

    def test_no_eval_or_xtrace(self):
        """No eval, and no xtrace that would print environment values."""
        text = WRAPPER.read_text(encoding="utf-8")
        assert not re.search(r"\beval\b", text)
        assert not re.search(r"set\s+-[a-z]*x", text)

    def test_wrapper_is_the_entrypoint(self, dockerfile: str):
        assert 'ENTRYPOINT ["/usr/local/bin/entrypoint-wrapper.sh"]' in dockerfile


class TestHealthcheck:
    def test_starts_with_set_eu(self):
        text = HEALTHCHECK.read_text(encoding="utf-8")
        assert first_code_line(text).startswith("set -eu")

    def test_names_configured_role_and_database(self):
        """The probe never falls back to the OS user name as the role."""
        lines = code_lines(HEALTHCHECK.read_text(encoding="utf-8"))
        assert lines[-1] == (
            'exec pg_isready -q -h 127.0.0.1 -p 5432 -U "$user" -d "$db"'
        )
        assert 'user="$(read_var POSTGRES_USER postgres)"' in lines
        assert 'db="$(read_var POSTGRES_DB "$user")"' in lines


class TestSmoke:
    def test_smoke_exists_and_is_executable(self):
        assert SMOKE.is_file()
        assert os.access(SMOKE, os.X_OK)

    def test_smoke_starts_with_set_eu(self):
        assert first_code_line(SMOKE.read_text(encoding="utf-8")).startswith("set -eu")

    def test_smoke_asserts_root_refusal_and_log_hygiene(self):
        text = SMOKE.read_text(encoding="utf-8")
        assert "--user 0" in text
        assert "init .sql result rows" in text
        assert "marker-value" in text

    def test_smoke_asserts_init_server_has_no_tcp_listener(self):
        text = SMOKE.read_text(encoding="utf-8")
        assert "init server has no TCP listener" in text
        assert "listen_addresses=[]" in text
        assert "1538" in text

    def test_smoke_uses_own_container_prefix_and_trap(self):
        """Cleanup is scoped to the script's own containers via a trap."""
        text = SMOKE.read_text(encoding="utf-8")
        assert 'PREFIX="cr-postgis-smoke-$$"' in text
        assert "trap cleanup EXIT" in text
        assert "prune" not in text


# ---------------------------------------------------------------------------
# README
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "phrase",
    [
        "flags only",
        "uid=70,gid=70,mode=0700",
        "/docker-entrypoint-initdb.d",
        "postgis_topology",
        "postgis_tiger_geocoder",
        "dump and restore",
        "uid 999",
        "/var/run/postgresql",
        "com.docker.dhi",
        "proj.db",
        "'EPSG:2992'",
        "postgis_srs_codes",
        "Docker Engine 25",
        ".entrypoint-wrapper-init-complete",
        "refusing to start",
        "docker_process_sql",
        "set -eu -o pipefail",
    ],
)
def test_readme_documents_pac_caveats(phrase: str):
    """The README carries the caveats pac needs before switching images."""
    assert phrase in README.read_text(encoding="utf-8")


def test_collect_header_does_not_claim_enforced_match():
    """Builder and runtime package versions differ (+dhi); nothing enforces it."""
    text = COLLECT.read_text(encoding="utf-8")
    assert "must match the runtime" not in text
    assert "not enforced to match the runtime base" in text


EM_DASH_FILES = sorted(p for p in IMAGE_DIR.rglob("*") if p.is_file()) + [
    Path(__file__)
]


@pytest.mark.parametrize(
    "path", EM_DASH_FILES, ids=lambda p: str(p.relative_to(IMAGE_DIR.parent.parent))
)
def test_no_em_dash(path: Path):
    """Repo rule: no U+2014 in this image's files or this test file.

    Reads bytes and decodes UTF-8 explicitly, so the result does not depend
    on the locale (the repo's grep-based hook does).
    """
    assert EM_DASH not in path.read_bytes().decode("utf-8")


def test_em_dash_scan_covers_every_image_file():
    """The scan picks up every file in the image directory, not a fixed list."""
    names = {p.name for p in EM_DASH_FILES}
    for path in (DOCKERFILE, WRAPPER, HEALTHCHECK, COLLECT, SMOKE, README):
        assert path.name in names
    assert Path(__file__).name in names
