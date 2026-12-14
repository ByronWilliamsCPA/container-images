"""Tests for scripts/dockerfile_pins.py (the shared Dockerfile FROM helper)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
from dockerfile_pins import (  # noqa: E402
    external_base_ref,
    from_refs,
    instructions,
    split_digest,
    unpinned_from_refs,
)

DIGEST = "sha256:" + "a" * 64
BASE = f"ghcr.io/example/base:1@{DIGEST}"


class TestInstructions:
    def test_joins_continuations_and_skips_comments(self):
        text = "# comment\nRUN a \\\n  && b\n\nUSER 70\n"
        assert instructions(text) == [("RUN", "a  && b"), ("USER", "70")]


class TestUnpinnedFromRefs:
    def test_pinned_external_and_stage_alias_pass(self):
        text = f"FROM {BASE} AS one\nFROM one\n"
        assert unpinned_from_refs(text) == []

    def test_tag_only_ref_is_reported(self):
        assert unpinned_from_refs("FROM debian:trixie-slim\n") == ["debian:trixie-slim"]

    def test_platform_flag_is_ignored(self):
        text = f"FROM --platform=linux/amd64 {BASE}\n"
        assert unpinned_from_refs(text) == []
        assert from_refs(text) == [BASE]


class TestExternalBaseRef:
    def test_follows_stage_alias_chain_to_external_image(self):
        text = (
            f"FROM {BASE} AS runtime-base\n"
            f"FROM debian:x@{DIGEST} AS builder\n"
            "FROM runtime-base\n"
        )
        assert external_base_ref(text) == BASE

    def test_final_stage_with_external_ref_is_returned_directly(self):
        assert external_base_ref(f"FROM {BASE}\n") == BASE

    def test_no_from_returns_none(self):
        assert external_base_ref("RUN true\n") is None

    def test_alias_cycle_returns_none(self):
        assert external_base_ref("FROM a AS b\nFROM b AS a\nFROM a\n") is None


class TestSplitDigest:
    def test_splits_reference_and_digest(self):
        assert split_digest(BASE) == ("ghcr.io/example/base:1", DIGEST)

    @pytest.mark.parametrize("ref", ["debian:trixie", "x@sha256:short", ""])
    def test_unpinned_has_no_digest(self, ref):
        assert split_digest(ref) == (ref, None)
