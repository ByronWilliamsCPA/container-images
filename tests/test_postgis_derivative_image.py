"""Static tests for images/postgis-17-debian13 (the PostGIS derivative image).

Covers: every FROM pinned by sha256 digest (and the checker rejects an
unpinned one), no :latest, no pipe-to-shell downloads, no remote ADD,
COPY --from only from local stages, the base digest label matching the FROM
pin, a non-root final USER, the entrypoint wrapper's shell discipline, the
smoke script being executable, and the README documenting the pac caveats.
These read files only; behaviour is proven by smoke.sh against a built image.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

IMAGE_DIR = Path(__file__).parent.parent / "images" / "postgis-17-debian13"
DOCKERFILE = IMAGE_DIR / "Dockerfile"
WRAPPER = IMAGE_DIR / "entrypoint-wrapper.sh"
COLLECT = IMAGE_DIR / "collect-postgis.sh"
SMOKE = IMAGE_DIR / "smoke.sh"
README = IMAGE_DIR / "README.md"

DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
PIPE_TO_SHELL_RE = re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(ba|da|z)?sh\b")


def instructions(text: str) -> list[tuple[str, str]]:
    """Return (KEYWORD, arguments) pairs with continuations joined."""
    result: list[tuple[str, str]] = []
    buffer = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not buffer and (not line or line.startswith("#")):
            continue
        if line.startswith("#"):
            continue
        if line.endswith("\\"):
            buffer += line[:-1] + " "
            continue
        buffer += line
        keyword, _, args = buffer.partition(" ")
        result.append((keyword.upper(), args.strip()))
        buffer = ""
    return result


def unpinned_from_refs(text: str) -> list[str]:
    """Return FROM image references that are neither a stage nor digest-pinned."""
    stages: set[str] = set()
    bad: list[str] = []
    for keyword, args in instructions(text):
        if keyword != "FROM":
            continue
        parts = [p for p in args.split() if not p.startswith("--")]
        ref = parts[0]
        if ref not in stages and not DIGEST_RE.search(ref):
            bad.append(ref)
        if len(parts) >= 3 and parts[1].upper() == "AS":
            stages.add(parts[2])
    return bad


def from_refs(text: str) -> list[str]:
    """Return every FROM reference (first non-flag argument)."""
    refs = []
    for keyword, args in instructions(text):
        if keyword == "FROM":
            refs.append([p for p in args.split() if not p.startswith("--")][0])
    return refs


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


@pytest.mark.parametrize("path", [WRAPPER, COLLECT, SMOKE], ids=lambda p: p.name)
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

    def test_execs_upstream_entrypoint(self):
        """Signals reach postgres because the wrapper replaces itself."""
        text = WRAPPER.read_text(encoding="utf-8")
        assert re.search(r'^\s*exec "\$UPSTREAM" "\$@"', text, re.MULTILINE)
        assert "UPSTREAM=/usr/local/bin/docker-entrypoint.sh" in text

    def test_no_eval_or_xtrace(self):
        """No eval, and no xtrace that would print environment values."""
        text = WRAPPER.read_text(encoding="utf-8")
        assert not re.search(r"\beval\b", text)
        assert not re.search(r"set\s+-[a-z]*x", text)

    def test_wrapper_is_the_entrypoint(self, dockerfile: str):
        assert 'ENTRYPOINT ["/usr/local/bin/entrypoint-wrapper.sh"]' in dockerfile


class TestSmoke:
    def test_smoke_exists_and_is_executable(self):
        assert SMOKE.is_file()
        assert os.access(SMOKE, os.X_OK)

    def test_smoke_starts_with_set_eu(self):
        assert first_code_line(SMOKE.read_text(encoding="utf-8")).startswith("set -eu")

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
    ],
)
def test_readme_documents_pac_caveats(phrase: str):
    """The README carries the caveats pac needs before switching images."""
    assert phrase in README.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "path", [DOCKERFILE, WRAPPER, COLLECT, SMOKE, README], ids=lambda p: p.name
)
def test_no_em_dash(path: Path):
    """Repo rule: no em-dash characters in any file."""
    assert "—" not in path.read_text(encoding="utf-8")
