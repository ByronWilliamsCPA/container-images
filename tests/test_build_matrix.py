"""Tests for scripts/build_matrix.py.

Covers: GITHUB_OUTPUT path validation (the security-relevant guard that the
.snyk path-traversal suppression relies on) and matrix include construction.
"""

from __future__ import annotations

import json
import sys
import textwrap
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import build_matrix  # noqa: E402
import validate_catalog_schema  # noqa: E402
from build_matrix import (  # noqa: E402
    build_include,
    is_custom_derivative,
    resolve_output_path,
)

# ---------------------------------------------------------------------------
# resolve_output_path: the four branches the .snyk suppression depends on
# ---------------------------------------------------------------------------


class TestResolveOutputPath:
    def test_empty_string_falls_back_to_stdout(self):
        """An unset GITHUB_OUTPUT (empty string) yields None -> stdout."""
        assert resolve_output_path("") is None

    def test_relative_path_rejected(self):
        """A non-absolute path is rejected rather than written to."""
        assert resolve_output_path("relative/output.txt") is None

    def test_absolute_path_with_missing_parent_rejected(self, tmp_path: Path):
        """An absolute path whose parent directory does not exist is rejected."""
        missing = tmp_path / "does-not-exist" / "output.txt"
        assert resolve_output_path(str(missing)) is None

    def test_valid_absolute_path_accepted(self, tmp_path: Path):
        """An absolute path with an existing parent is returned unchanged."""
        valid = tmp_path / "github_output.txt"
        result = resolve_output_path(str(valid))
        assert result == valid

    def test_parent_must_be_a_directory_not_a_file(self, tmp_path: Path):
        """A path whose parent is a regular file (not a dir) is rejected."""
        parent_file = tmp_path / "not-a-dir"
        parent_file.write_text("x", encoding="utf-8")
        candidate = parent_file / "output.txt"
        assert resolve_output_path(str(candidate)) is None

    def test_set_but_invalid_warns_on_stderr(self, capsys):
        """A set-but-invalid value warns so a CI misconfiguration is visible."""
        resolve_output_path("relative/output.txt")
        assert "GITHUB_OUTPUT" in capsys.readouterr().err

    def test_unset_value_is_silent(self, capsys):
        """An unset value is the expected local-run case and must not warn."""
        resolve_output_path("")
        assert capsys.readouterr().err == ""


# ---------------------------------------------------------------------------
# build_include: matrix row construction and its documented defaults
# ---------------------------------------------------------------------------


def _full_image() -> dict:
    return {
        "id": "dhi-test",
        "criticality": "high",
        "upstream": {"registry": "dhi.io", "name": "test", "tag": "1-debian13"},
        "ghcr": {"name": "dhi-test", "tag": "1-debian13"},
        "platform_compatibility": {
            "default": "linux/arm64",
            "supported": ["linux/arm64"],
        },
    }


def _vendor_image() -> dict:
    return {
        "id": "vendor-supabase-gotrue",
        "source_tier": "vendor",
        "criticality": "medium",
        "upstream": {
            "registry": "docker.io",
            "name": "supabase/gotrue",
            "tag": "v2.197.0",
            "digest": "sha256:" + "c" * 64,
        },
        "ghcr": {"name": "vendor-supabase-gotrue", "tag": "v2.197.0"},
        "platform_compatibility": {
            "default": "linux/amd64",
            "supported": ["linux/amd64"],
        },
    }


class TestBuildInclude:
    def test_maps_all_fields(self):
        row = build_include(_full_image())
        assert row == {
            "id": "dhi-test",
            "upstream_registry": "dhi.io",
            "upstream_name": "test",
            "upstream_tag": "1-debian13",
            "ghcr_name": "dhi-test",
            "ghcr_tag": "1-debian13",
            "platform": "linux/arm64",
            "criticality": "high",
        }

    def test_platform_and_criticality_defaults(self):
        """A row missing platform_compatibility/criticality uses documented defaults."""
        img = _full_image()
        del img["platform_compatibility"]
        del img["criticality"]
        row = build_include(img)
        assert row["platform"] == "linux/amd64"
        assert row["criticality"] == "low"

    def test_digest_not_emitted_by_default(self):
        """Primary and distroless rows are unchanged: no upstream_digest key."""
        img = _full_image()
        img["upstream"]["digest"] = "sha256:" + "d" * 64
        assert "upstream_digest" not in build_include(img)

    def test_vendor_row_carries_upstream_digest(self):
        row = build_include(_vendor_image(), with_digest=True)
        assert row["upstream_digest"] == "sha256:" + "c" * 64
        assert row["upstream_registry"] == "docker.io"
        assert row["upstream_name"] == "supabase/gotrue"
        assert row["ghcr_name"] == "vendor-supabase-gotrue"

    def test_vendor_row_without_digest_exits_with_message(self, capsys):
        img = _vendor_image()
        del img["upstream"]["digest"]
        with pytest.raises(SystemExit) as exc_info:
            build_include(img, with_digest=True)
        assert exc_info.value.code == 1
        stderr = capsys.readouterr().err
        assert "vendor-supabase-gotrue" in stderr
        assert "digest" in stderr

    @pytest.mark.parametrize(
        "delete_path,expected_id",
        [
            (("upstream", "registry"), "dhi-test"),
            (("ghcr",), "dhi-test"),
            (("id",), "<unknown>"),
        ],
        ids=["missing_upstream_registry", "missing_ghcr", "missing_id"],
    )
    def test_missing_required_field_exits_with_message(
        self, delete_path, expected_id, capsys
    ):
        """A catalog entry with a missing required field exits 1 with a clear message.

        validate_catalog_schema.py guards this in CI, but standalone invocations
        of build_matrix.py should get a diagnostic rather than a bare KeyError.
        """
        img = _full_image()
        target = img
        for key in delete_path[:-1]:
            target = target[key]
        del target[delete_path[-1]]
        with pytest.raises(SystemExit) as exc_info:
            build_include(img)
        assert exc_info.value.code == 1
        stderr = capsys.readouterr().err
        assert expected_id in stderr
        assert "validate_catalog_schema.py" in stderr


# ---------------------------------------------------------------------------
# main(): file I/O, stdout fallback, and GITHUB_OUTPUT write
# ---------------------------------------------------------------------------


class TestMain:
    def test_missing_catalog_exits_1(self, tmp_path, monkeypatch):
        monkeypatch.setattr(build_matrix, "CATALOG_PATH", tmp_path / "nope.yaml")
        with pytest.raises(SystemExit) as exc_info:
            build_matrix.main()
        assert exc_info.value.code == 1

    def test_empty_catalog_writes_to_stdout(self, tmp_path, monkeypatch, capsys):
        p = tmp_path / "images.yaml"
        p.write_text("images: []\n")
        monkeypatch.setattr(build_matrix, "CATALOG_PATH", p)
        monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
        build_matrix.main()
        out = capsys.readouterr().out
        assert "dhi_matrix=" in out
        assert "distroless_matrix=" in out
        assert "dhi_count=0" in out
        assert "distroless_count=0" in out
        assert 'vendor_matrix={"include":[]}' in out
        assert "vendor_count=0" in out

    def test_writes_to_github_output_file(self, tmp_path, monkeypatch):
        p = tmp_path / "images.yaml"
        p.write_text("images: []\n")
        monkeypatch.setattr(build_matrix, "CATALOG_PATH", p)
        out_file = tmp_path / "gh_output"
        monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
        build_matrix.main()
        content = out_file.read_text()
        assert "dhi_matrix=" in content
        assert "distroless_matrix=" in content
        assert "vendor_matrix=" in content

    def test_splits_primary_and_distroless(self, tmp_path, monkeypatch, capsys):
        catalog_yaml = textwrap.dedent("""\
            images:
              - id: dhi-alpha
                source_tier: primary
                criticality: high
                upstream: {registry: dhi.io, name: alpha, tag: "1"}
                ghcr: {name: dhi-alpha, tag: "1"}
                platform_compatibility: {default: linux/amd64, supported: [linux/amd64]}
              - id: dl-base
                source_tier: distroless
                criticality: low
                upstream: {registry: gcr.io, name: distroless/base, tag: latest}
                ghcr: {name: dl-base, tag: latest}
                platform_compatibility: {default: linux/amd64, supported: [linux/amd64]}
        """)
        p = tmp_path / "images.yaml"
        p.write_text(catalog_yaml)
        monkeypatch.setattr(build_matrix, "CATALOG_PATH", p)
        monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
        build_matrix.main()
        out = capsys.readouterr().out
        parsed = {
            k: v
            for line in out.splitlines()
            if "=" in line
            for k, v in [line.split("=", 1)]
        }
        assert json.loads(parsed["dhi_matrix"])["include"][0]["id"] == "dhi-alpha"
        assert json.loads(parsed["distroless_matrix"])["include"][0]["id"] == "dl-base"
        assert parsed["dhi_count"] == "1"
        assert parsed["distroless_count"] == "1"

    def test_vendor_routed_to_vendor_matrix(self, tmp_path, monkeypatch, capsys):
        """Vendor entries land only in vendor_matrix, with the digest emitted."""
        catalog = {
            "images": [
                {
                    "id": "dhi-alpha",
                    "source_tier": "primary",
                    "criticality": "high",
                    "upstream": {"registry": "dhi.io", "name": "alpha", "tag": "1"},
                    "ghcr": {"name": "dhi-alpha", "tag": "1"},
                },
                _vendor_image(),
            ]
        }
        parsed = self._run_main(tmp_path, monkeypatch, capsys, catalog)
        vendor_rows = json.loads(parsed["vendor_matrix"])["include"]
        assert [r["id"] for r in vendor_rows] == ["vendor-supabase-gotrue"]
        assert vendor_rows[0]["upstream_digest"] == "sha256:" + "c" * 64
        dhi_rows = json.loads(parsed["dhi_matrix"])["include"]
        assert [r["id"] for r in dhi_rows] == ["dhi-alpha"]
        assert "upstream_digest" not in dhi_rows[0]
        assert json.loads(parsed["distroless_matrix"]) == {"include": []}
        assert parsed["vendor_count"] == "1"
        assert parsed["dhi_count"] == "1"
        assert parsed["distroless_count"] == "0"

    def test_vendor_matrix_is_single_line_json(self, tmp_path, monkeypatch, capsys):
        """GITHUB_OUTPUT is line-oriented; the matrix must not span lines."""
        parsed = self._run_main(
            tmp_path, monkeypatch, capsys, {"images": [_vendor_image()]}
        )
        assert "\n" not in parsed["vendor_matrix"]
        assert json.loads(parsed["vendor_matrix"])["include"]

    @pytest.mark.parametrize("tier", ["bogus", None, ["vendor"]])
    def test_unknown_tier_exits_instead_of_being_dropped(
        self, tier, tmp_path, monkeypatch, capsys
    ):
        img = _full_image()
        if tier is not None:
            img["source_tier"] = tier
        p = tmp_path / "images.yaml"
        p.write_text(yaml.safe_dump({"images": [img]}))
        monkeypatch.setattr(build_matrix, "CATALOG_PATH", p)
        monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
        with pytest.raises(SystemExit) as exc_info:
            build_matrix.main()
        assert exc_info.value.code == 1
        stderr = capsys.readouterr().err
        assert "source_tier" in stderr
        assert "dhi-test" in stderr

    def test_every_schema_tier_has_a_matrix(self):
        """Adding a tier to the validator without routing it here must fail CI."""
        assert (
            set(build_matrix.TIER_OUTPUTS)
            == validate_catalog_schema.ALLOWED_SOURCE_TIERS
        )

    @staticmethod
    def _run_main(tmp_path, monkeypatch, capsys, catalog: dict) -> dict[str, str]:
        p = tmp_path / "images.yaml"
        p.write_text(yaml.safe_dump(catalog))
        monkeypatch.setattr(build_matrix, "CATALOG_PATH", p)
        monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
        build_matrix.main()
        out = capsys.readouterr().out
        return {
            k: v
            for line in out.splitlines()
            if "=" in line
            for k, v in [line.split("=", 1)]
        }


# ---------------------------------------------------------------------------
# custom_derivative entries: never in the mirror matrix, own output for A3 T3
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).parent.parent
REAL_CATALOG = REPO_ROOT / "catalog" / "images.yaml"
MIRROR_KEYS = (
    "dhi_matrix",
    "distroless_matrix",
    "vendor_matrix",
    "dhi_count",
    "distroless_count",
    "vendor_count",
)


def _derivative_image(**overrides) -> dict:
    img = {
        "id": "postgis-test",
        "source_tier": "primary",
        "criticality": "high",
        "disposition": "custom_derivative",
        "image_modification": {"strategy": "custom_derivative"},
        "derivative": {
            "dockerfile": "images/postgis-test/Dockerfile",
            "context": "images/postgis-test",
            "base": {"id": "dhi-alpha", "digest": "sha256:" + "e" * 64},
            "publish_enabled": False,
        },
        "ghcr": {"name": "postgis", "tag": "17-debian13"},
        "platform_compatibility": {
            "default": "linux/amd64",
            "supported": ["linux/amd64"],
        },
    }
    img.update(overrides)
    return img


def _alpha_image() -> dict:
    return {
        "id": "dhi-alpha",
        "source_tier": "primary",
        "criticality": "high",
        "upstream": {"registry": "dhi.io", "name": "alpha", "tag": "1"},
        "ghcr": {"name": "dhi-alpha", "tag": "1"},
        "platform_compatibility": {
            "default": "linux/amd64",
            "supported": ["linux/amd64"],
        },
    }


def _run(tmp_path, monkeypatch, capsys, catalog: dict, **kwargs) -> dict[str, str]:
    p = tmp_path / "images.yaml"
    p.write_text(yaml.safe_dump(catalog))
    monkeypatch.setattr(build_matrix, "CATALOG_PATH", p)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    build_matrix.main(**kwargs)
    return {
        k: v
        for line in capsys.readouterr().out.splitlines()
        if "=" in line
        for k, v in [line.split("=", 1)]
    }


class TestDerivativeExcludedFromMirror:
    def test_derivative_is_in_no_mirror_matrix(self, tmp_path, monkeypatch, capsys):
        parsed = _run(
            tmp_path,
            monkeypatch,
            capsys,
            {"images": [_alpha_image(), _derivative_image()]},
        )
        for key in ("dhi_matrix", "distroless_matrix", "vendor_matrix"):
            ids = [r["id"] for r in json.loads(parsed[key])["include"]]
            assert "postgis-test" not in ids
        assert parsed["dhi_count"] == "1"

    def test_mirror_output_is_unchanged_by_a_derivative_entry(
        self, tmp_path, monkeypatch, capsys
    ):
        without = _run(tmp_path, monkeypatch, capsys, {"images": [_alpha_image()]})
        with_derivative = _run(
            tmp_path,
            monkeypatch,
            capsys,
            {"images": [_alpha_image(), _derivative_image()]},
        )
        assert {k: with_derivative[k] for k in MIRROR_KEYS} == {
            k: without[k] for k in MIRROR_KEYS
        }
        assert set(with_derivative) == set(without)

    def test_derivative_is_skipped_by_strategy_even_with_mirror_disposition(
        self, tmp_path, monkeypatch, capsys
    ):
        """Either marker keeps the entry out of the mirror (fail closed)."""
        img = _derivative_image(disposition="mirror_only")
        parsed = _run(tmp_path, monkeypatch, capsys, {"images": [img]})
        assert parsed["dhi_count"] == "0"

    def test_derivative_with_unknown_tier_does_not_abort_the_mirror(
        self, tmp_path, monkeypatch, capsys
    ):
        img = _derivative_image(source_tier="bogus")
        parsed = _run(tmp_path, monkeypatch, capsys, {"images": [img]})
        assert parsed["dhi_count"] == "0"

    def test_real_catalog_mirror_matrix_excludes_the_derivative(
        self, monkeypatch, capsys
    ):
        monkeypatch.setattr(build_matrix, "CATALOG_PATH", REAL_CATALOG)
        monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
        build_matrix.main()
        out = capsys.readouterr().out
        parsed = dict(line.split("=", 1) for line in out.splitlines())
        ids = [
            row["id"]
            for key in ("dhi_matrix", "distroless_matrix", "vendor_matrix")
            for row in json.loads(parsed[key])["include"]
        ]
        assert "postgis-17-debian13" not in ids
        catalog = yaml.safe_load(REAL_CATALOG.read_text(encoding="utf-8"))
        mirror_entries = [i for i in catalog["images"] if not is_custom_derivative(i)]
        assert len(ids) == len(mirror_entries)
        assert sorted(parsed) == sorted(MIRROR_KEYS)

    def test_real_catalog_mirror_output_equals_output_without_derivatives(
        self, tmp_path, monkeypatch, capsys
    ):
        """The mirror output is byte-identical with and without derivative entries.

        Stripping the derivative entries from the real catalog and re-running
        must reproduce the default output exactly, so adding a derivative can
        never change what the mirror workflow reads. (Verified once by hand
        against the pre-derivative base commit acb76d0, whose 42-entry output
        equals this.)
        """
        catalog = yaml.safe_load(REAL_CATALOG.read_text(encoding="utf-8"))
        mirror_only = {
            **catalog,
            "images": [i for i in catalog["images"] if not is_custom_derivative(i)],
        }
        assert len(mirror_only["images"]) < len(catalog["images"])
        monkeypatch.delenv("GITHUB_OUTPUT", raising=False)

        monkeypatch.setattr(build_matrix, "CATALOG_PATH", REAL_CATALOG)
        build_matrix.main()
        full_out = capsys.readouterr().out

        stripped = tmp_path / "mirror-only.yaml"
        stripped.write_text(yaml.safe_dump(mirror_only), encoding="utf-8")
        monkeypatch.setattr(build_matrix, "CATALOG_PATH", stripped)
        build_matrix.main()
        assert full_out == capsys.readouterr().out


class TestDerivativeOutput:
    def test_flag_emits_only_the_derivative_outputs(
        self, tmp_path, monkeypatch, capsys
    ):
        parsed = _run(
            tmp_path,
            monkeypatch,
            capsys,
            {"images": [_alpha_image(), _derivative_image()]},
            derivatives=True,
        )
        assert sorted(parsed) == ["derivative_count", "derivative_matrix"]
        assert parsed["derivative_count"] == "1"
        assert "\n" not in parsed["derivative_matrix"]

    def test_row_carries_build_inputs_and_publish_gate(
        self, tmp_path, monkeypatch, capsys
    ):
        parsed = _run(
            tmp_path,
            monkeypatch,
            capsys,
            {"images": [_alpha_image(), _derivative_image()]},
            derivatives=True,
        )
        rows = json.loads(parsed["derivative_matrix"])["include"]
        assert rows == [
            {
                "id": "postgis-test",
                "dockerfile": "images/postgis-test/Dockerfile",
                "context": "images/postgis-test",
                "base_ref": "ghcr.io/byronwilliamscpa/dhi-alpha:1",
                "base_digest": "sha256:" + "e" * 64,
                "ghcr_name": "postgis",
                "ghcr_tag": "17-debian13",
                "platform": "linux/amd64",
                "criticality": "high",
                "publish_enabled": False,
            }
        ]

    def test_no_derivatives_gives_an_empty_matrix(self, tmp_path, monkeypatch, capsys):
        parsed = _run(
            tmp_path,
            monkeypatch,
            capsys,
            {"images": [_alpha_image()]},
            derivatives=True,
        )
        assert json.loads(parsed["derivative_matrix"]) == {"include": []}
        assert parsed["derivative_count"] == "0"

    def test_real_catalog_derivative_output_is_exactly_the_new_entry(
        self, monkeypatch, capsys
    ):
        monkeypatch.setattr(build_matrix, "CATALOG_PATH", REAL_CATALOG)
        monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
        build_matrix.main(derivatives=True)
        out = capsys.readouterr().out
        parsed = dict(line.split("=", 1) for line in out.splitlines())
        rows = json.loads(parsed["derivative_matrix"])["include"]
        assert [r["id"] for r in rows] == ["postgis-17-debian13"]
        assert rows[0]["publish_enabled"] is False
        assert rows[0]["dockerfile"] == "images/postgis-17-debian13/Dockerfile"
        assert (
            rows[0]["base_ref"] == "ghcr.io/byronwilliamscpa/dhi-postgres:17-debian13"
        )
        assert parsed["derivative_count"] == "1"

    def test_base_id_missing_from_catalog_exits_with_message(
        self, tmp_path, monkeypatch, capsys
    ):
        with pytest.raises(SystemExit) as exc_info:
            _run(
                tmp_path,
                monkeypatch,
                capsys,
                {"images": [_derivative_image()]},
                derivatives=True,
            )
        assert exc_info.value.code == 1
        err = capsys.readouterr().err
        assert "postgis-test" in err
        assert "dhi-alpha" in err

    def test_missing_derivative_block_exits_with_message(
        self, tmp_path, monkeypatch, capsys
    ):
        img = _derivative_image()
        del img["derivative"]
        with pytest.raises(SystemExit) as exc_info:
            _run(
                tmp_path,
                monkeypatch,
                capsys,
                {"images": [img]},
                derivatives=True,
            )
        assert exc_info.value.code == 1
        assert "validate_catalog_schema.py" in capsys.readouterr().err

    def test_flag_is_read_from_argv_when_not_passed(
        self, tmp_path, monkeypatch, capsys
    ):
        p = tmp_path / "images.yaml"
        p.write_text(yaml.safe_dump({"images": [_alpha_image()]}))
        monkeypatch.setattr(build_matrix, "CATALOG_PATH", p)
        monkeypatch.setattr(sys, "argv", ["build_matrix.py", str(p), "--derivatives"])
        monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
        build_matrix.main()
        assert "derivative_matrix=" in capsys.readouterr().out

    def test_flag_before_the_catalog_path_does_not_shift_it(self):
        assert build_matrix.catalog_path_from_argv(
            ["build_matrix.py", "--derivatives", "x.yaml"]
        ) == Path("x.yaml")
        assert build_matrix.catalog_path_from_argv(["build_matrix.py"]) == Path(
            "catalog/images.yaml"
        )
