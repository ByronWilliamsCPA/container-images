#!/usr/bin/env python3
"""Build GitHub Actions matrix JSON from catalog/images.yaml.

Outputs a matrix and a count per source tier as GITHUB_OUTPUT lines:
  dhi_matrix={"include":[...]}         dhi_count=N         (source_tier: primary)
  distroless_matrix={"include":[...]}  distroless_count=N  (source_tier: distroless)
  vendor_matrix={"include":[...]}      vendor_count=N      (source_tier: vendor)

Each include item is a dict the mirror workflow steps reference via
${{ matrix.upstream_registry }}, ${{ matrix.upstream_name }}, etc. Vendor rows
additionally carry ${{ matrix.upstream_digest }}: vendor images are copied by
that pinned digest, never by resolving the tag.

An entry whose source_tier is not one of the three above is a hard error, so a
new tier can never be silently dropped from every mirror job.

custom_derivative entries (built from a Dockerfile in this repo, A3) are never
mirrored: they are skipped by every output above, so the default output is
unchanged by them. With --derivatives the script emits only
  derivative_matrix={"include":[...]}  derivative_count=N  (custom_derivative)
whose rows carry the build inputs plus publish_enabled. The consumer MUST
refuse to publish any row whose publish_enabled is false.

Usage (called from within a GitHub Actions step):
  python3 scripts/build_matrix.py catalog/images.yaml
  python3 scripts/build_matrix.py catalog/images.yaml --derivatives
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print("ERROR: PyYAML is required.", file=sys.stderr)
    sys.exit(1)

DERIVATIVES_FLAG = "--derivatives"
DERIVATIVE_STRATEGY = "custom_derivative"
GHCR_NAMESPACE = "ghcr.io/byronwilliamscpa"


def catalog_path_from_argv(argv: list[str]) -> Path:
    """The first non-flag argument, so a flag cannot shift the catalog path."""
    positional = [arg for arg in argv[1:] if not arg.startswith("--")]
    return Path(positional[0]) if positional else Path("catalog/images.yaml")


CATALOG_PATH = catalog_path_from_argv(sys.argv)

# source_tier -> output prefix. Every tier the schema allows must appear here.
TIER_OUTPUTS = {
    "primary": "dhi",
    "distroless": "distroless",
    "vendor": "vendor",
}

# Tiers whose matrix rows carry upstream_digest. Vendor images are third-party
# software, so the mirror copies the exact digest reviewed in the catalog.
DIGEST_PINNED_TIERS = frozenset({"vendor"})


def build_include(img: dict, *, with_digest: bool = False) -> dict:
    img_id = img.get("id", "<unknown>")
    try:
        upstream = img["upstream"]
        ghcr = img["ghcr"]
        plat = img.get("platform_compatibility", {})
        row = {
            "id": img["id"],
            "upstream_registry": upstream["registry"],
            "upstream_name": upstream["name"],
            "upstream_tag": upstream["tag"],
            "ghcr_name": ghcr["name"],
            "ghcr_tag": ghcr["tag"],
            "platform": plat.get("default", "linux/amd64"),
            "criticality": img.get("criticality", "low"),
        }
        if with_digest:
            row["upstream_digest"] = upstream["digest"]
        return row
    except KeyError as exc:
        print(
            f"ERROR: [{img_id}] catalog entry is missing required field {exc}; "
            "run validate_catalog_schema.py to diagnose",
            file=sys.stderr,
        )
        sys.exit(1)


def is_custom_derivative(img: dict) -> bool:
    """True when the strategy or the disposition marks a built derivative.

    Either marker is enough to keep the entry out of the mirror (fail closed);
    validate_catalog_schema.py requires the two to agree.
    """
    mod = img.get("image_modification")
    strategy = mod.get("strategy") if isinstance(mod, dict) else None
    return DERIVATIVE_STRATEGY in (strategy, img.get("disposition"))


def build_derivative_include(img: dict, catalog_by_id: dict[str, dict]) -> dict:
    """One derivative_matrix row: build inputs, base reference, publish gate."""
    img_id = img.get("id", "<unknown>")
    try:
        derivative = img["derivative"]
        base = derivative["base"]
        base_ghcr = catalog_by_id[base["id"]]["ghcr"]
        plat = img.get("platform_compatibility", {})
        return {
            "id": img["id"],
            "dockerfile": derivative["dockerfile"],
            "context": derivative["context"],
            "base_ref": f"{GHCR_NAMESPACE}/{base_ghcr['name']}:{base_ghcr['tag']}",
            "base_digest": base["digest"],
            "ghcr_name": img["ghcr"]["name"],
            "ghcr_tag": img["ghcr"]["tag"],
            "platform": plat.get("default", "linux/amd64"),
            "criticality": img.get("criticality", "low"),
            "publish_enabled": derivative["publish_enabled"],
        }
    except KeyError as exc:
        print(
            f"ERROR: [{img_id}] derivative entry is missing field {exc} or its base "
            "is not in the catalog; run validate_catalog_schema.py to diagnose",
            file=sys.stderr,
        )
        sys.exit(1)


def split_derivatives(images: list[dict]) -> list[dict]:
    """Matrix rows for every custom_derivative entry, in catalog order."""
    by_id = {img["id"]: img for img in images if "id" in img}
    return [
        build_derivative_include(img, by_id)
        for img in images
        if is_custom_derivative(img)
    ]


def resolve_output_path(raw: str) -> Path | None:
    """Return a validated GITHUB_OUTPUT path, or None to fall back to stdout.

    GITHUB_OUTPUT is provided by the Actions runner, but we still validate it is
    an absolute path whose parent directory already exists before opening it for
    append. This prevents an unexpected or attacker-influenced value from
    redirecting the write to an arbitrary location (path traversal).
    """
    if not raw:
        return None
    candidate = Path(raw)
    if not candidate.is_absolute() or not candidate.parent.is_dir():
        # GITHUB_OUTPUT was set but is not a writable absolute path: warn so a
        # CI misconfiguration is visible rather than silently swallowed into the
        # stdout fallback (an empty/unset value is the expected local-run case).
        print(
            f"WARNING: GITHUB_OUTPUT={raw!r} is not a writable absolute path; "
            "falling back to stdout",
            file=sys.stderr,
        )
        return None
    return candidate


def split_by_tier(images: list[dict]) -> dict[str, list[dict]]:
    """Group catalog entries into matrix rows keyed by output prefix.

    Exits 1 on an entry with a missing or unknown source_tier rather than
    skipping it: a skipped entry is an image that silently never gets mirrored.
    """
    matrices: dict[str, list[dict]] = {prefix: [] for prefix in TIER_OUTPUTS.values()}
    for img in images:
        if is_custom_derivative(img):
            continue  # built here, never mirrored; see split_derivatives
        tier = img.get("source_tier")
        if not isinstance(tier, str) or tier not in TIER_OUTPUTS:
            print(
                f"ERROR: [{img.get('id', '<unknown>')}] source_tier {tier!r} is not "
                f"one of {sorted(TIER_OUTPUTS)}; run validate_catalog_schema.py "
                "to diagnose",
                file=sys.stderr,
            )
            sys.exit(1)
        matrices[TIER_OUTPUTS[tier]].append(
            build_include(img, with_digest=tier in DIGEST_PINNED_TIERS)
        )
    return matrices


def main(*, derivatives: bool | None = None) -> None:
    if derivatives is None:
        derivatives = DERIVATIVES_FLAG in sys.argv[1:]
    if not CATALOG_PATH.exists():
        print(f"ERROR: {CATALOG_PATH} not found", file=sys.stderr)
        sys.exit(1)

    with CATALOG_PATH.open() as fh:
        catalog = yaml.safe_load(fh)

    images = catalog.get("images", [])

    matrices = (
        {"derivative": split_derivatives(images)}
        if derivatives
        else split_by_tier(images)
    )
    lines = "".join(
        f"{prefix}_matrix={json.dumps({'include': rows}, separators=(',', ':'))}\n"
        for prefix, rows in matrices.items()
    ) + "".join(f"{prefix}_count={len(rows)}\n" for prefix, rows in matrices.items())

    output_path = resolve_output_path(os.environ.get("GITHUB_OUTPUT", ""))
    if output_path is not None:
        with output_path.open("a") as fh:
            fh.write(lines)
    else:
        sys.stdout.write(lines)


if __name__ == "__main__":
    main()
