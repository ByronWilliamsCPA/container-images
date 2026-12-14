"""Tests for scripts/validate_catalog_schema.py.

Covers: happy path, missing required fields, invalid enum values,
duplicate IDs, duplicate GHCR refs, and bypass-attempt cases where
an attacker tries to sneak an unapproved value through validation.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import validate_catalog_schema  # noqa: E402
from validate_catalog_schema import validate  # noqa: E402


def load_fixture(name: str) -> dict:
    fixture_path = Path(__file__).parent / "fixtures" / name
    with fixture_path.open() as fh:
        return yaml.safe_load(fh)


def minimal_image(**overrides) -> dict:
    base = {
        "id": "dhi-test-image",
        "display_name": "Test Image",
        "source_tier": "primary",
        "criticality": "medium",
        "classification_status": "classified",
        "disposition": "mirror_only",
        "image_modification": {"strategy": "mirror_only"},
        "upstream": {"registry": "dhi.io", "name": "test", "tag": "1-debian13"},
        "ghcr": {"name": "dhi-test", "tag": "1-debian13"},
        "platform_compatibility": {
            "default": "linux/amd64",
            "supported": ["linux/amd64"],
        },
    }
    base.update(overrides)
    return base


def vendor_upstream(**overrides) -> dict:
    """A valid Docker Hub vendor upstream block (immutable tag plus digest)."""
    base = {
        "registry": "docker.io",
        "name": "supabase/gotrue",
        "tag": "v2.197.0",
        "digest": "sha256:" + "b" * 64,
    }
    base.update(overrides)
    return base


def vendor_image(**overrides) -> dict:
    """A valid vendor-tier catalog entry."""
    base = minimal_image(
        id="vendor-supabase-gotrue",
        source_tier="vendor",
        upstream=vendor_upstream(),
        ghcr={"name": "vendor-supabase-gotrue", "tag": "v2.197.0"},
    )
    base.update(overrides)
    return base


def minimal_catalog(*images) -> dict:
    return {"apiVersion": "v1", "images": list(images)}


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


class TestHappyPath:
    def test_valid_fixture_passes(self):
        catalog = load_fixture("valid_catalog.yaml")
        assert validate(catalog) == []

    def test_single_valid_image(self):
        catalog = minimal_catalog(minimal_image())
        assert validate(catalog) == []

    def test_two_valid_images_different_ids(self):
        img_a = minimal_image(id="dhi-a", ghcr={"name": "dhi-a", "tag": "1"})
        img_b = minimal_image(id="dhi-b", ghcr={"name": "dhi-b", "tag": "1"})
        assert validate(minimal_catalog(img_a, img_b)) == []


# ---------------------------------------------------------------------------
# Missing required top-level fields
# ---------------------------------------------------------------------------


class TestMissingTopLevel:
    def test_missing_api_version(self):
        catalog = {"images": [minimal_image()]}
        errors = validate(catalog)
        assert any("apiVersion" in e for e in errors)

    def test_missing_images_key(self):
        catalog = {"apiVersion": "v1"}
        errors = validate(catalog)
        assert any("images" in e for e in errors)

    def test_images_not_a_list(self):
        catalog = {"apiVersion": "v1", "images": "not-a-list"}
        errors = validate(catalog)
        assert any("list" in e for e in errors)


# ---------------------------------------------------------------------------
# Missing required image fields
# ---------------------------------------------------------------------------


class TestMissingImageFields:
    @pytest.mark.parametrize(
        "field",
        [
            "id",
            "display_name",
            "source_tier",
            "criticality",
            "classification_status",
            "disposition",
            "image_modification",
            "upstream",
            "ghcr",
            "platform_compatibility",
        ],
    )
    def test_missing_field(self, field: str):
        img = minimal_image()
        del img[field]
        errors = validate(minimal_catalog(img))
        assert any(field in e for e in errors), (
            f"Expected an error about missing field {field!r}, got: {errors}"
        )

    def test_missing_upstream_registry(self):
        img = minimal_image()
        del img["upstream"]["registry"]
        errors = validate(minimal_catalog(img))
        assert any("registry" in e for e in errors)

    def test_missing_upstream_tag(self):
        img = minimal_image()
        del img["upstream"]["tag"]
        errors = validate(minimal_catalog(img))
        assert any("tag" in e for e in errors)

    def test_missing_ghcr_name(self):
        img = minimal_image()
        del img["ghcr"]["name"]
        errors = validate(minimal_catalog(img))
        assert any("name" in e for e in errors)

    def test_missing_platform_supported(self):
        img = minimal_image()
        del img["platform_compatibility"]["supported"]
        errors = validate(minimal_catalog(img))
        assert any("supported" in e for e in errors)


# ---------------------------------------------------------------------------
# Invalid enum values
# ---------------------------------------------------------------------------


class TestInvalidEnums:
    def test_invalid_source_tier(self):
        img = minimal_image(source_tier="unknown-tier")
        errors = validate(minimal_catalog(img))
        assert any("source_tier" in e for e in errors)

    def test_invalid_criticality(self):
        img = minimal_image(criticality="super-critical")
        errors = validate(minimal_catalog(img))
        assert any("criticality" in e for e in errors)

    def test_invalid_classification_status(self):
        img = minimal_image(classification_status="approved")
        errors = validate(minimal_catalog(img))
        assert any("classification_status" in e for e in errors)

    def test_invalid_disposition(self):
        img = minimal_image(disposition="allow-anything")
        errors = validate(minimal_catalog(img))
        assert any("disposition" in e for e in errors)

    def test_invalid_strategy(self):
        img = minimal_image()
        img["image_modification"]["strategy"] = "bypass-all-checks"
        errors = validate(minimal_catalog(img))
        assert any("strategy" in e for e in errors)

    def test_platform_supported_empty_list(self):
        img = minimal_image()
        img["platform_compatibility"]["supported"] = []
        errors = validate(minimal_catalog(img))
        assert any("supported" in e for e in errors)


# ---------------------------------------------------------------------------
# Uniqueness constraints (bypass-attempt cases)
# ---------------------------------------------------------------------------


class TestUniquenessConstraints:
    def test_duplicate_ids_detected(self):
        img_a = minimal_image(id="dhi-same-id")
        img_b = minimal_image(id="dhi-same-id", ghcr={"name": "dhi-other", "tag": "1"})
        errors = validate(minimal_catalog(img_a, img_b))
        assert any("duplicate id" in e for e in errors)

    def test_duplicate_ghcr_refs_detected(self):
        img_a = minimal_image(id="dhi-a", ghcr={"name": "dhi-shared", "tag": "1"})
        img_b = minimal_image(id="dhi-b", ghcr={"name": "dhi-shared", "tag": "1"})
        errors = validate(minimal_catalog(img_a, img_b))
        assert any("duplicate GHCR ref" in e for e in errors)

    def test_bypass_attempt_invalid_strategy_value(self):
        """An attacker smuggling an unapproved strategy must be rejected."""
        img = minimal_image()
        img["image_modification"]["strategy"] = "no-verification-needed"
        errors = validate(minimal_catalog(img))
        assert errors, "Expected validation to fail on unapproved strategy"

    def test_bypass_attempt_image_modification_not_mapping(self):
        """image_modification set to a string instead of a mapping must fail."""
        img = minimal_image()
        img["image_modification"] = "mirror_only"
        errors = validate(minimal_catalog(img))
        assert any("mapping" in e for e in errors)

    def test_bypass_attempt_upstream_not_mapping(self):
        img = minimal_image()
        img["upstream"] = "dhi.io/test:1"
        errors = validate(minimal_catalog(img))
        assert any("mapping" in e for e in errors)


# ---------------------------------------------------------------------------
# Non-dict subfields not covered by bypass tests above
# ---------------------------------------------------------------------------


class TestValidateNonDictSubfields:
    def test_image_entry_not_a_mapping(self):
        """An image list element that is not a dict reports the index."""
        catalog = {"apiVersion": "v1", "images": ["not-a-dict"]}
        errors = validate(catalog)
        assert any("not a mapping" in e for e in errors)

    def test_ghcr_not_a_mapping(self):
        img = minimal_image()
        img["ghcr"] = "ghcr.io/foo/bar:1"
        errors = validate(minimal_catalog(img))
        assert any("ghcr must be a mapping" in e for e in errors)

    def test_platform_compatibility_not_a_mapping(self):
        img = minimal_image()
        img["platform_compatibility"] = "linux/amd64"
        errors = validate(minimal_catalog(img))
        assert any("platform_compatibility must be a mapping" in e for e in errors)


# ---------------------------------------------------------------------------
# Value validation: registry allowlist, name/tag shapes, digest pin
# (RT-2 / RT-6 / RT-7 bypass attempts)
# ---------------------------------------------------------------------------


class TestRegistryAllowlist:
    def test_unapproved_registry_rejected(self):
        """An attacker-controlled registry must not pass presence-only checks."""
        img = minimal_image()
        img["upstream"]["registry"] = "evil.example.com"
        errors = validate(minimal_catalog(img))
        assert any("registry" in e and "not allowed" in e for e in errors)

    def test_lookalike_registry_rejected(self):
        img = minimal_image()
        img["upstream"]["registry"] = "dhi.io.evil.com"
        errors = validate(minimal_catalog(img))
        assert any("not allowed" in e for e in errors)

    def test_allowed_registries_pass(self):
        """Each tier is accepted with the one registry it owns."""
        for tier, upstream in (
            ("primary", {"registry": "dhi.io", "name": "postgres", "tag": "1-d13"}),
            (
                "distroless",
                {"registry": "gcr.io", "name": "distroless/static", "tag": "1-d13"},
            ),
            ("vendor", vendor_upstream()),
        ):
            ghcr = {"name": f"{tier[:3]}-test", "tag": "1"}
            if tier == "vendor":
                ghcr["name"] = "vendor-test"
            img = minimal_image(source_tier=tier, upstream=upstream, ghcr=ghcr)
            assert validate(minimal_catalog(img)) == [], f"{tier} should be allowed"

    @pytest.mark.parametrize(
        ("tier", "registry", "name"),
        [
            ("primary", "docker.io", "supabase/gotrue"),
            ("primary", "gcr.io", "distroless/static"),
            ("primary", "ghcr.io", "actions/actions-runner"),
            ("distroless", "ghcr.io", "actions/actions-runner"),
            ("distroless", "dhi.io", "postgres"),
            ("distroless", "docker.io", "supabase/gotrue"),
            ("vendor", "dhi.io", "postgres"),
            ("vendor", "gcr.io", "distroless/static"),
        ],
    )
    def test_tier_cannot_use_another_tiers_registry(self, tier, registry, name):
        """The allowlist is per tier, not one global set."""
        upstream = vendor_upstream(registry=registry, name=name)
        if tier != "vendor":
            upstream.pop("digest")
            upstream["tag"] = "1-debian13"
        img = minimal_image(source_tier=tier, upstream=upstream)
        errors = validate(minimal_catalog(img))
        assert any(
            "not allowed for source_tier" in e and repr(tier) in e for e in errors
        ), errors

    def test_vendor_with_dhi_registry_rejected(self):
        img = minimal_image(
            source_tier="vendor", upstream=vendor_upstream(registry="dhi.io")
        )
        errors = validate(minimal_catalog(img))
        assert any("registry" in e and "not allowed" in e for e in errors)

    def test_primary_with_docker_hub_rejected(self):
        img = minimal_image(
            upstream={
                "registry": "docker.io",
                "name": "supabase/gotrue",
                "tag": "v2.197.0",
            }
        )
        errors = validate(minimal_catalog(img))
        assert any("registry" in e and "not allowed" in e for e in errors)

    def test_unknown_tier_reports_only_the_enum_error(self):
        """A bad source_tier must not also raise a misleading registry error."""
        img = minimal_image(source_tier="bogus")
        errors = validate(minimal_catalog(img))
        assert len(errors) == 1
        assert "source_tier" in errors[0]

    def test_non_string_tier_does_not_crash(self):
        img = minimal_image(source_tier=["vendor"])
        errors = validate(minimal_catalog(img))
        assert any("source_tier" in e for e in errors)


class TestUpstreamNameShape:
    def test_path_traversal_name_rejected(self):
        img = minimal_image()
        img["upstream"]["name"] = "../../etc/passwd"
        errors = validate(minimal_catalog(img))
        assert any("upstream.name" in e for e in errors)

    def test_uppercase_name_rejected(self):
        img = minimal_image()
        img["upstream"]["name"] = "Library/Postgres"
        errors = validate(minimal_catalog(img))
        assert any("upstream.name" in e for e in errors)

    def test_non_string_name_rejected_without_crash(self):
        img = minimal_image()
        img["upstream"]["name"] = ["not", "a", "string"]
        errors = validate(minimal_catalog(img))
        assert any("upstream.name" in e for e in errors)

    def test_nested_path_name_allowed(self):
        img = minimal_image(source_tier="distroless")
        img["upstream"]["registry"] = "gcr.io"
        img["upstream"]["name"] = "distroless/python3-debian12"
        # tag stays non-mutable so the digest rule does not also fire
        assert validate(minimal_catalog(img)) == []

    def test_docker_hub_namespace_repo_name_allowed(self):
        """Docker Hub names are <namespace>/<repo> (single slash)."""
        img = vendor_image()
        assert img["upstream"]["name"] == "supabase/gotrue"
        assert validate(minimal_catalog(img)) == []

    @pytest.mark.parametrize(
        "name",
        ["gotrue", "supabase/gotrue/extra", "Supabase/gotrue", "../supabase"],
        ids=["bare", "three_segments", "uppercase", "traversal"],
    )
    def test_docker_hub_name_shape_enforced(self, name):
        img = vendor_image()
        img["upstream"]["name"] = name
        errors = validate(minimal_catalog(img))
        assert any("upstream.name" in e for e in errors)


class TestGhcrNameShape:
    def test_ghcr_name_traversal_rejected(self):
        img = minimal_image()
        img["ghcr"]["name"] = "../../org-secret"
        errors = validate(minimal_catalog(img))
        assert any("ghcr.name" in e for e in errors)

    def test_ghcr_name_extra_segment_rejected(self):
        """A second path segment could push outside the org namespace."""
        img = minimal_image()
        img["ghcr"]["name"] = "dhi-test/evil"
        errors = validate(minimal_catalog(img))
        assert any("ghcr.name" in e for e in errors)

    def test_ghcr_name_uppercase_rejected(self):
        img = minimal_image()
        img["ghcr"]["name"] = "DHI-Test"
        errors = validate(minimal_catalog(img))
        assert any("ghcr.name" in e for e in errors)


class TestTagShape:
    def test_tag_with_space_rejected(self):
        img = minimal_image()
        img["upstream"]["tag"] = "1-debian13 && rm -rf /"
        errors = validate(minimal_catalog(img))
        assert any("upstream.tag" in e for e in errors)

    def test_ghcr_tag_with_slash_rejected(self):
        img = minimal_image()
        img["ghcr"]["tag"] = "1/../latest"
        errors = validate(minimal_catalog(img))
        assert any("ghcr.tag" in e for e in errors)


class TestMutableTagDigestPin:
    def test_latest_without_digest_rejected(self):
        """RT-6: a mutable tag must be backed by a pinned digest."""
        img = minimal_image(
            source_tier="distroless",
            upstream={
                "registry": "gcr.io",
                "name": "distroless/static",
                "tag": "latest",
            },
        )
        errors = validate(minimal_catalog(img))
        assert any("mutable" in e and "digest" in e for e in errors)

    def test_latest_with_valid_digest_passes(self):
        digest = "sha256:" + "a" * 64
        img = minimal_image(
            source_tier="distroless",
            upstream={
                "registry": "gcr.io",
                "name": "distroless/static",
                "tag": "latest",
                "digest": digest,
            },
        )
        assert validate(minimal_catalog(img)) == []

    def test_malformed_digest_rejected(self):
        img = minimal_image(
            upstream={
                "registry": "dhi.io",
                "name": "postgres",
                "tag": "16-debian13",
                "digest": "sha256:not-hex",
            }
        )
        errors = validate(minimal_catalog(img))
        assert any("digest" in e for e in errors)

    def test_immutable_tag_needs_no_digest(self):
        img = minimal_image(
            upstream={"registry": "dhi.io", "name": "postgres", "tag": "16-debian13"}
        )
        assert validate(minimal_catalog(img)) == []


# ---------------------------------------------------------------------------
# Vendor tier: third-party application images mirrored from Docker Hub
# (ADR-032). The digest is mandatory and floating tags are refused.
# ---------------------------------------------------------------------------


class TestVendorTier:
    def test_vendor_entry_accepted(self):
        assert validate(minimal_catalog(vendor_image())) == []

    def test_vendor_without_digest_rejected(self):
        img = vendor_image()
        del img["upstream"]["digest"]
        errors = validate(minimal_catalog(img))
        assert any("upstream.digest is required" in e for e in errors)

    def test_vendor_with_immutable_tag_still_needs_digest(self):
        """Unlike primary, a pinned-looking version tag does not excuse the digest."""
        img = vendor_image()
        img["upstream"]["tag"] = "v2.197.0"
        del img["upstream"]["digest"]
        assert validate(minimal_catalog(img))

    def test_primary_with_immutable_tag_needs_no_digest(self):
        """The digest requirement is vendor-specific; primary behaviour is unchanged."""
        assert validate(minimal_catalog(minimal_image())) == []

    def test_vendor_with_latest_rejected_without_digest(self):
        img = vendor_image()
        img["upstream"]["tag"] = "latest"
        del img["upstream"]["digest"]
        errors = validate(minimal_catalog(img))
        assert any("mutable" in e and "'latest'" in e for e in errors)
        assert any("upstream.digest is required" in e for e in errors)

    def test_vendor_with_latest_rejected_even_with_digest(self):
        """A digest does not legitimise a floating tag for vendor images."""
        img = vendor_image()
        img["upstream"]["tag"] = "latest"
        errors = validate(minimal_catalog(img))
        assert any("mutable" in e and "not allowed" in e for e in errors)

    @pytest.mark.parametrize("tag", ["stable", "edge", "main", "nightly", "LATEST"])
    def test_vendor_mutable_tags_rejected(self, tag):
        img = vendor_image()
        img["upstream"]["tag"] = tag
        errors = validate(minimal_catalog(img))
        assert any("mutable" in e for e in errors)

    def test_vendor_with_malformed_digest_rejected(self):
        img = vendor_image()
        img["upstream"]["digest"] = "sha256:not-hex"
        errors = validate(minimal_catalog(img))
        assert any("upstream.digest" in e and "sha256" in e for e in errors)

    def test_vendor_with_non_string_digest_rejected_without_crash(self):
        img = vendor_image()
        img["upstream"]["digest"] = 12345
        errors = validate(minimal_catalog(img))
        assert any("upstream.digest" in e for e in errors)

    def test_vendor_ghcr_name_stays_single_segment(self):
        img = vendor_image()
        img["ghcr"]["name"] = "supabase/gotrue"
        errors = validate(minimal_catalog(img))
        assert any("ghcr.name" in e for e in errors)

    @pytest.mark.parametrize("name", ["dhi-postgres", "distroless-static", "postgres"])
    def test_vendor_entry_without_vendor_prefix_rejected(self, name):
        img = vendor_image()
        img["ghcr"]["name"] = name
        errors = validate(minimal_catalog(img))
        assert any(
            "ghcr.name" in e and "must start with 'vendor-'" in e for e in errors
        )

    @pytest.mark.parametrize("tier", ["primary", "distroless"])
    def test_other_tier_cannot_use_vendor_prefix(self, tier):
        upstream = (
            {"registry": "dhi.io", "name": "postgres", "tag": "16-debian13"}
            if tier == "primary"
            else {"registry": "gcr.io", "name": "distroless/static", "tag": "1"}
        )
        img = minimal_image(
            source_tier=tier,
            upstream=upstream,
            ghcr={"name": "vendor-x", "tag": "1"},
        )
        errors = validate(minimal_catalog(img))
        assert any("reserved 'vendor-' prefix" in e for e in errors)

    def test_prefix_rule_skips_non_string_values_without_crash(self):
        img = vendor_image(source_tier=["vendor"])
        img["ghcr"]["name"] = 7
        assert validate(minimal_catalog(img))

    def test_shipped_catalog_vendor_entries_are_digest_pinned(self):
        """Every vendor entry in the real catalog passes the vendor rules."""
        catalog_path = Path(__file__).parent.parent / "catalog" / "images.yaml"
        with catalog_path.open() as fh:
            catalog = yaml.safe_load(fh)
        vendors = [i for i in catalog["images"] if i["source_tier"] == "vendor"]
        assert vendors, "expected vendor-tier entries in the catalog"
        assert validate(catalog) == []
        for img in vendors:
            assert img["id"].startswith("vendor-")
            assert img["ghcr"]["name"].startswith("vendor-")
            registry = img["upstream"]["registry"]
            assert registry in {"docker.io", "ghcr.io"}
            if registry == "ghcr.io":
                assert img["upstream"]["name"].startswith(
                    validate_catalog_schema.VENDOR_REGISTRY_PREFIX_ALLOWLIST[registry]
                )


class TestVendorGhcrAllowlist:
    """ghcr.io is a vendor upstream only under an explicit path-prefix allow-list."""

    @staticmethod
    def ghcr_vendor(name: str, **upstream_overrides) -> dict:
        return vendor_image(
            id="vendor-actions-runner",
            upstream=vendor_upstream(
                registry="ghcr.io", name=name, tag="2.338.2", **upstream_overrides
            ),
            ghcr={"name": "vendor-actions-runner", "tag": "2.338.2"},
        )

    def test_allowlist_is_exactly_actions_prefix(self):
        """Widening the allow-list must be a deliberate, test-visible change."""
        assert validate_catalog_schema.VENDOR_REGISTRY_PREFIX_ALLOWLIST == {
            "ghcr.io": ("actions/",)
        }

    def test_actions_runner_accepted(self):
        img = self.ghcr_vendor("actions/actions-runner")
        assert validate(minimal_catalog(img)) == []

    @pytest.mark.parametrize(
        "name",
        [
            "byronwilliamscpa/vendor-supabase-postgres",
            "evil/actions-runner",
            "actions-evil/runner",
            "actionsx/actions-runner",
            "actions",
            "library/nginx",
            "nginx",
        ],
    )
    def test_other_ghcr_paths_rejected(self, name):
        img = self.ghcr_vendor(name)
        errors = validate(minimal_catalog(img))
        assert any("not under an allowed prefix" in e for e in errors), errors

    @pytest.mark.parametrize(
        "name", ["actions/../evil/x", "actions/", "Actions/actions-runner"]
    )
    def test_malformed_names_under_allowed_prefix_rejected(self, name):
        img = self.ghcr_vendor(name)
        assert validate(minimal_catalog(img))

    def test_ghcr_vendor_still_needs_digest(self):
        img = self.ghcr_vendor("actions/actions-runner")
        del img["upstream"]["digest"]
        errors = validate(minimal_catalog(img))
        assert any("upstream.digest is required" in e for e in errors), errors

    def test_ghcr_vendor_with_mutable_tag_rejected(self):
        img = self.ghcr_vendor("actions/actions-runner")
        img["upstream"]["tag"] = "latest"
        errors = validate(minimal_catalog(img))
        assert any("mutable" in e for e in errors), errors

    def test_ghcr_lookalike_registry_rejected(self):
        img = self.ghcr_vendor("actions/actions-runner")
        img["upstream"]["registry"] = "ghcr.io.evil.com"
        errors = validate(minimal_catalog(img))
        assert any("not allowed" in e for e in errors), errors

    def test_non_string_registry_does_not_crash(self):
        img = self.ghcr_vendor("actions/actions-runner")
        img["upstream"]["registry"] = ["ghcr.io"]
        assert validate(minimal_catalog(img))

    def test_docker_hub_behaviour_unchanged(self):
        """docker.io still accepts any <namespace>/<repo>, not only the prefix."""
        img = vendor_image()
        assert img["upstream"]["registry"] == "docker.io"
        assert not img["upstream"]["name"].startswith("actions/")
        assert validate(minimal_catalog(img)) == []

    def test_docker_hub_other_namespace_accepted(self):
        img = vendor_image(upstream=vendor_upstream(name="library/nginx"))
        assert validate(minimal_catalog(img)) == []


# ---------------------------------------------------------------------------
# main(): file I/O and exit-code contract
# ---------------------------------------------------------------------------


class TestMain:
    def test_missing_catalog_exits_2(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            validate_catalog_schema, "CATALOG_PATH", tmp_path / "nope.yaml"
        )
        with pytest.raises(SystemExit) as exc_info:
            validate_catalog_schema.main()
        assert exc_info.value.code == 2

    def test_invalid_yaml_exits_2(self, tmp_path, monkeypatch):
        p = tmp_path / "bad.yaml"
        p.write_text("key: [\n")  # unclosed flow sequence → ScannerError
        monkeypatch.setattr(validate_catalog_schema, "CATALOG_PATH", p)
        with pytest.raises(SystemExit) as exc_info:
            validate_catalog_schema.main()
        assert exc_info.value.code == 2

    def test_non_mapping_yaml_exits_2(self, tmp_path, monkeypatch):
        p = tmp_path / "list.yaml"
        p.write_text("- a\n- b\n")
        monkeypatch.setattr(validate_catalog_schema, "CATALOG_PATH", p)
        with pytest.raises(SystemExit) as exc_info:
            validate_catalog_schema.main()
        assert exc_info.value.code == 2

    def test_valid_catalog_prints_pass(self, tmp_path, monkeypatch, capsys):
        p = tmp_path / "valid.yaml"
        p.write_text("apiVersion: v1\nimages: []\n")
        monkeypatch.setattr(validate_catalog_schema, "CATALOG_PATH", p)
        validate_catalog_schema.main()  # must not raise
        assert "PASS" in capsys.readouterr().out

    def test_invalid_catalog_exits_1_with_fail(self, tmp_path, monkeypatch, capsys):
        p = tmp_path / "invalid.yaml"
        p.write_text("images: []\n")  # missing apiVersion
        monkeypatch.setattr(validate_catalog_schema, "CATALOG_PATH", p)
        with pytest.raises(SystemExit) as exc_info:
            validate_catalog_schema.main()
        assert exc_info.value.code == 1
        assert "FAIL" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# custom_derivative entries (A3): Dockerfile, FROM pins, base digest, base entry
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).parent.parent
BASE_DIGEST = "sha256:" + "e" * 64
DERIVATIVE_DOCKERFILE = "images/derived/Dockerfile"


def derivative_dockerfile(
    base_digest: str | None = BASE_DIGEST,
    base_repo: str = "ghcr.io/byronwilliamscpa/dhi-test:1-debian13",
) -> str:
    """A three-stage Dockerfile shaped like the PostGIS one (alias chain)."""
    pin = f"@{base_digest}" if base_digest else ""
    return (
        f"FROM {base_repo}{pin} AS runtime-base\n"
        f"FROM debian:trixie-slim@sha256:{'f' * 64} AS builder\n"
        "FROM runtime-base\n"
    )


def derivative_image(**overrides) -> dict:
    """A valid custom_derivative entry whose base is the minimal_image mirror."""
    base = minimal_image(
        id="derived-test",
        disposition="custom_derivative",
        image_modification={"strategy": "custom_derivative"},
        ghcr={"name": "derived-test", "tag": "1-debian13"},
        derivative={
            "dockerfile": DERIVATIVE_DOCKERFILE,
            "context": "images/derived",
            "base": {"id": "dhi-test-image", "digest": BASE_DIGEST},
            "publish_enabled": False,
        },
    )
    del base["upstream"]
    base.update(overrides)
    return base


def mirror_base_image() -> dict:
    """The mirror entry the derivative's base resolves to."""
    return minimal_image(ghcr={"name": "dhi-test", "tag": "1-debian13"})


def derivative_repo(tmp_path: Path, dockerfile: str | None = None) -> Path:
    """A throwaway repo root holding the derivative's Dockerfile."""
    path = tmp_path / DERIVATIVE_DOCKERFILE
    path.parent.mkdir(parents=True)
    path.write_text(dockerfile if dockerfile is not None else derivative_dockerfile())
    return tmp_path


def validate_derivative(root: Path, img: dict, *others: dict) -> list[str]:
    catalog = minimal_catalog(mirror_base_image(), img, *others)
    return validate(catalog, repo_root=root)


class TestCustomDerivative:
    def test_valid_derivative_entry_passes(self, tmp_path):
        root = derivative_repo(tmp_path)
        assert validate_derivative(root, derivative_image()) == []

    def test_upstream_block_is_not_required(self, tmp_path):
        """A derivative is built, not mirrored: there is no upstream to copy."""
        root = derivative_repo(tmp_path)
        img = derivative_image()
        assert "upstream" not in img
        assert not any("upstream" in e for e in validate_derivative(root, img))

    def test_other_strategies_still_require_upstream(self):
        img = minimal_image()
        del img["upstream"]
        errors = validate(minimal_catalog(img))
        assert any("missing required field: 'upstream'" in e for e in errors)

    def test_derivative_block_is_required(self, tmp_path):
        root = derivative_repo(tmp_path)
        img = derivative_image()
        del img["derivative"]
        errors = validate_derivative(root, img)
        assert any("derivative" in e and "required" in e for e in errors)

    def test_derivative_block_must_be_a_mapping(self, tmp_path):
        root = derivative_repo(tmp_path)
        errors = validate_derivative(root, derivative_image(derivative=["x"]))
        assert any("derivative must be a mapping" in e for e in errors)

    @pytest.mark.parametrize(
        "field", ["dockerfile", "context", "base", "publish_enabled"]
    )
    def test_missing_derivative_field_is_reported(self, tmp_path, field):
        root = derivative_repo(tmp_path)
        img = derivative_image()
        del img["derivative"][field]
        errors = validate_derivative(root, img)
        assert any(f"derivative missing required field: {field!r}" in e for e in errors)

    def test_strategy_and_disposition_must_agree(self, tmp_path):
        root = derivative_repo(tmp_path)
        img = derivative_image(disposition="mirror_only")
        errors = validate_derivative(root, img)
        assert any("disposition" in e and "custom_derivative" in e for e in errors)

    def test_disposition_alone_also_triggers_derivative_rules(self, tmp_path):
        root = derivative_repo(tmp_path)
        img = derivative_image(image_modification={"strategy": "mirror_only"})
        errors = validate_derivative(root, img)
        assert any("strategy" in e and "custom_derivative" in e for e in errors)

    def test_publish_enabled_must_be_boolean(self, tmp_path):
        root = derivative_repo(tmp_path)
        img = derivative_image()
        img["derivative"]["publish_enabled"] = "false"
        errors = validate_derivative(root, img)
        assert any("publish_enabled" in e and "boolean" in e for e in errors)

    # -- rule: the id has the shape the build workflow accepts -------------

    @pytest.mark.parametrize(
        "bad_id",
        [
            "Derived",
            "-derived",
            "derived test",
            "derived/x",
            "derived\nsbom_file=x",
            "derived\n",
            "a" * 65,
            "",
        ],
    )
    def test_derivative_id_shape_is_enforced(self, tmp_path, bad_id):
        root = derivative_repo(tmp_path)
        img = derivative_image(id=bad_id)
        errors = validate_derivative(root, img)
        assert any("derivative id" in e and "must match" in e for e in errors)

    @pytest.mark.parametrize("good_id", ["a", "derived-test", "pg.17_x", "a" * 64])
    def test_derivative_id_accepts_the_workflow_shape(self, tmp_path, good_id):
        root = derivative_repo(tmp_path)
        errors = validate_derivative(root, derivative_image(id=good_id))
        assert not any("derivative id" in e for e in errors)

    def test_derivative_id_must_be_a_string(self, tmp_path):
        root = derivative_repo(tmp_path)
        errors = validate_derivative(root, derivative_image(id=17))
        assert any("derivative id" in e and "must match" in e for e in errors)

    # -- rule: only the platform the amd64 runner can build ----------------

    @pytest.mark.parametrize("platform", ["linux/arm64", "linux/arm/v7", "amd64", ""])
    def test_derivative_platform_must_be_amd64(self, tmp_path, platform):
        root = derivative_repo(tmp_path)
        img = derivative_image()
        img["platform_compatibility"] = {
            "default": platform,
            "supported": ["linux/amd64"],
        }
        errors = validate_derivative(root, img)
        assert any(
            "platform_compatibility.default" in e and "amd64" in e for e in errors
        )

    def test_amd64_derivative_platform_passes(self, tmp_path):
        root = derivative_repo(tmp_path)
        assert validate_derivative(root, derivative_image()) == []

    # -- rule: the Dockerfile exists in the repo ---------------------------

    def test_missing_dockerfile_is_reported(self, tmp_path):
        errors = validate_derivative(tmp_path, derivative_image())
        assert any("Dockerfile" in e and "does not exist" in e for e in errors)

    @pytest.mark.parametrize(
        "bad_path",
        ["/etc/passwd", "../outside/Dockerfile", "images/../../x/Dockerfile"],
    )
    def test_dockerfile_path_cannot_escape_the_repo(self, tmp_path, bad_path):
        root = derivative_repo(tmp_path)
        img = derivative_image()
        img["derivative"]["dockerfile"] = bad_path
        errors = validate_derivative(root, img)
        assert any("dockerfile" in e and "repo" in e for e in errors)

    def test_dockerfile_must_sit_inside_the_build_context(self, tmp_path):
        root = derivative_repo(tmp_path)
        img = derivative_image()
        img["derivative"]["context"] = "images/other"
        errors = validate_derivative(root, img)
        assert any("inside derivative.context" in e for e in errors)

    def test_missing_context_directory_is_reported(self, tmp_path):
        root = derivative_repo(tmp_path)
        img = derivative_image()
        img["derivative"]["context"] = "images/nowhere"
        errors = validate_derivative(root, img)
        assert any("derivative.context" in e and "does not exist" in e for e in errors)

    # -- rule: every FROM is digest pinned ---------------------------------

    def test_unpinned_from_is_reported(self, tmp_path):
        text = derivative_dockerfile() + "FROM debian:trixie-slim AS extra\n"
        root = derivative_repo(tmp_path, text)
        errors = validate_derivative(root, derivative_image())
        assert any(
            "not pinned by digest" in e and "debian:trixie-slim" in e for e in errors
        )

    def test_unpinned_runtime_base_is_reported(self, tmp_path):
        root = derivative_repo(tmp_path, derivative_dockerfile(base_digest=None))
        errors = validate_derivative(root, derivative_image())
        assert any("not pinned by digest" in e for e in errors)

    # -- rule: declared base digest matches the Dockerfile runtime FROM ----

    def test_base_digest_mismatch_is_reported(self, tmp_path):
        other = "sha256:" + "9" * 64
        root = derivative_repo(tmp_path, derivative_dockerfile(base_digest=other))
        errors = validate_derivative(root, derivative_image())
        assert any(
            "base digest" in e and other in e and BASE_DIGEST in e for e in errors
        )

    def test_base_repository_mismatch_is_reported(self, tmp_path):
        text = derivative_dockerfile(
            base_repo="ghcr.io/byronwilliamscpa/dhi-other:1-debian13"
        )
        root = derivative_repo(tmp_path, text)
        errors = validate_derivative(root, derivative_image())
        assert any("base image" in e and "dhi-test:1-debian13" in e for e in errors)

    def test_declared_base_digest_must_be_well_formed(self, tmp_path):
        root = derivative_repo(tmp_path)
        img = derivative_image()
        img["derivative"]["base"]["digest"] = "sha256:abc"
        errors = validate_derivative(root, img)
        assert any(
            "derivative.base.digest" in e and "sha256:<64 hex>" in e for e in errors
        )

    def test_dockerfile_without_from_is_reported(self, tmp_path):
        root = derivative_repo(tmp_path, "RUN true\n")
        errors = validate_derivative(root, derivative_image())
        assert any("no FROM" in e for e in errors)

    # -- rule: base resolves to an existing mirror entry -------------------

    def test_base_not_in_catalog_is_reported(self, tmp_path):
        root = derivative_repo(tmp_path)
        img = derivative_image()
        img["derivative"]["base"]["id"] = "dhi-missing"
        errors = validate_derivative(root, img)
        assert any("dhi-missing" in e and "not in the catalog" in e for e in errors)

    def test_base_must_be_a_mirror_entry_not_another_derivative(self, tmp_path):
        root = derivative_repo(tmp_path)
        second = derivative_image(
            id="derived-second", ghcr={"name": "derived-second", "tag": "1"}
        )
        second["derivative"]["base"]["id"] = "derived-test"
        errors = validate_derivative(root, derivative_image(), second)
        assert any("derived-second" in e and "mirror" in e for e in errors)

    # -- the rules are scoped to derivative entries ------------------------

    def test_mirror_entries_are_not_subject_to_dockerfile_rules(self):
        assert validate(minimal_catalog(minimal_image())) == []

    def test_main_validates_against_the_script_repo_root(self, monkeypatch, capsys):
        """The CLI resolves derivative paths against this repo, not the cwd."""
        monkeypatch.chdir("/")
        monkeypatch.setattr(
            validate_catalog_schema,
            "CATALOG_PATH",
            REPO_ROOT / "catalog" / "images.yaml",
        )
        validate_catalog_schema.main()
        assert "PASS" in capsys.readouterr().out


class TestShippedDerivativeEntry:
    """The real catalog's derivative entry, checked against the real files."""

    @staticmethod
    def _catalog() -> dict:
        with (REPO_ROOT / "catalog" / "images.yaml").open() as fh:
            return yaml.safe_load(fh)

    def test_real_catalog_validates(self):
        assert validate(self._catalog()) == []

    def test_exactly_one_derivative_entry_is_not_yet_published(self):
        derivatives = [
            i
            for i in self._catalog()["images"]
            if i["image_modification"]["strategy"] == "custom_derivative"
        ]
        assert [i["id"] for i in derivatives] == ["postgis-17-debian13"]
        entry = derivatives[0]
        assert entry["derivative"]["publish_enabled"] is False
        assert entry["derivative"]["dockerfile"] == (
            "images/postgis-17-debian13/Dockerfile"
        )
        assert entry["derivative"]["base"]["id"] == "dhi-postgres-17"
