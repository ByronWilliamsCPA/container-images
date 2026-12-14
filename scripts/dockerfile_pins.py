"""Dockerfile FROM-pin helpers shared by the catalog validator and the tests.

Pure functions over Dockerfile text, no file I/O and no third-party imports.
``validate_catalog_schema.py`` uses them to enforce the custom_derivative
rules (every FROM digest pinned, the runtime base matching the catalog), and
``tests/test_postgis_derivative_image.py`` uses the same code to check the
shipped Dockerfile, so the two can never disagree about what "pinned" means.
"""

from __future__ import annotations

import re

_DIGEST_SUFFIX_RE = re.compile(r"@(sha256:[0-9a-f]{64})$")
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")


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


def _from_stages(text: str) -> list[tuple[str, str | None]]:
    """Return (reference, stage alias or None) for every FROM, in order."""
    stages: list[tuple[str, str | None]] = []
    for keyword, args in instructions(text):
        if keyword != "FROM":
            continue
        parts = [p for p in args.split() if not p.startswith("--")]
        if not parts:
            continue
        alias = parts[2] if len(parts) >= 3 and parts[1].upper() == "AS" else None
        stages.append((parts[0], alias))
    return stages


def from_refs(text: str) -> list[str]:
    """Return every FROM reference (first non-flag argument)."""
    return [ref for ref, _ in _from_stages(text)]


def unpinned_from_refs(text: str) -> list[str]:
    """Return FROM image references that are neither a stage nor digest-pinned."""
    aliases: set[str] = set()
    bad: list[str] = []
    for ref, alias in _from_stages(text):
        if ref not in aliases and not DIGEST_RE.search(ref):
            bad.append(ref)
        if alias is not None:
            aliases.add(alias)
    return bad


def external_base_ref(text: str) -> str | None:
    """Return the external image the final stage is built on, or None.

    The final stage often says ``FROM runtime-base`` rather than naming an
    image, so follow stage aliases back to the first reference that is not a
    local stage. Returns None for a Dockerfile with no FROM and for an alias
    cycle (which Docker itself would reject).
    """
    stages = _from_stages(text)
    if not stages:
        return None
    alias_to_ref = {alias: ref for ref, alias in stages if alias is not None}
    ref = stages[-1][0]
    seen: set[str] = set()
    while ref in alias_to_ref:
        if ref in seen:
            return None
        seen.add(ref)
        ref = alias_to_ref[ref]
    return ref


def split_digest(ref: str) -> tuple[str, str | None]:
    """Split ``name:tag@sha256:...`` into (name:tag, digest or None)."""
    match = _DIGEST_SUFFIX_RE.search(ref)
    if match is None:
        return ref, None
    return ref[: match.start()], match.group(1)
