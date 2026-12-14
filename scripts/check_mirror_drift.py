#!/usr/bin/env python3
"""Report drift between catalog/images.yaml, GHCR, and the upstream registries.

Three kinds of drift are reported:

  STALE      a mirrored tag whose platform digest no longer matches upstream,
             i.e. upstream has rebuilt and the mirror has not caught up
  MISSING    a catalog entry with no corresponding published GHCR tag
  ORPHAN     a published GHCR tag with no catalog entry, so the catalog-driven
             mirror matrix never refreshes it
  STALE PIN  a catalog `upstream.digest` value that no longer resolves

The staleness comparator is deliberately the same assertion the mirror job
makes after `crane copy`: the platform-resolved digest on each side. Build
timestamps are not usable here, because reproducibly-built images (Google
Distroless) report `created: 1970-01-01T00:00:00Z` forever and would compare
equal on both sides regardless of drift.

Requires `crane` on PATH, and registry credentials for any upstream that
needs them (`crane auth login dhi.io ...`).

Usage:
  python3 scripts/check_mirror_drift.py [catalog/images.yaml]

Exits 1 if any drift is found, 0 if the mirror is current.
"""

from __future__ import annotations

import re
import shutil
import subprocess  # nosec B404 - crane is the repo's registry client (see run_crane)
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print("ERROR: PyYAML is required.", file=sys.stderr)
    sys.exit(1)

CATALOG_PATH = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("catalog/images.yaml")
GHCR_OWNER = "byronwilliamscpa"
CRANE_TIMEOUT = 120

# Every crane argument this script builds is either a literal subcommand/flag
# or an image reference assembled from catalog fields. Catalog values arrive
# from a YAML file that any PR can edit, so they are validated against this
# pattern before reaching the process boundary rather than trusted outright.
SAFE_ARG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]*$")


class UnsafeArgumentError(ValueError):
    """A crane argument failed allowlist validation and was not executed."""


def is_artifact_tag(tag: str) -> bool:
    """True for Cosign signature/attestation tags, which are not images.

    Cosign publishes its artifacts as tags derived from the subject digest
    (`sha256-<hex>`, optionally with a `.sig`/`.att` suffix). They are never
    catalog entries, so reporting them as orphans would be pure noise.
    """
    return tag.startswith("sha256-")


def diff_tags(declared: set[str], published: set[str]) -> tuple[list[str], list[str]]:
    """Return (missing, orphans) for one GHCR repository.

    Both directions matter. Declared-but-absent means the pipeline never
    published something the catalog promises. Present-but-undeclared means an
    image consumers can pull that no pipeline run will ever refresh.
    """
    missing = sorted(declared - published)
    orphans = sorted(t for t in published - declared if not is_artifact_tag(t))
    return missing, orphans


def validate_args(args: list[str]) -> list[str]:
    """Return args unchanged, or raise if any value is not allowlist-clean.

    Flags are passed through; everything else must match SAFE_ARG. This keeps
    shell metacharacters, whitespace, and leading dashes out of the argument
    vector even though no shell is involved.
    """
    for arg in args:
        if arg.startswith("--"):
            continue
        if not SAFE_ARG.fullmatch(arg):
            raise UnsafeArgumentError(
                f"refusing to pass unsafe crane argument: {arg!r}"
            )
    return args


def resolve_crane() -> str:
    """Absolute path to the crane binary, so PATH order cannot redirect us."""
    path = shutil.which("crane")
    if path is None:
        print(
            "ERROR: crane not found on PATH. Install it from "
            "https://github.com/google/go-containerregistry/releases",
            file=sys.stderr,
        )
        sys.exit(2)
    return path


def run_crane(args: list[str]) -> str | None:
    """Run crane and return stdout, or None if the command failed.

    Safe by construction: the executable is resolved to an absolute path, no
    shell is used, and every argument is allowlist-validated first.
    """
    try:
        checked = validate_args(args)
    except UnsafeArgumentError as exc:
        print(f"  ! {exc}", file=sys.stderr)
        return None
    try:
        result = subprocess.run(  # nosec B603 - absolute path, no shell, args validated
            [resolve_crane(), *checked],
            capture_output=True,
            text=True,
            timeout=CRANE_TIMEOUT,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"  ! crane {' '.join(args)}: {exc}", file=sys.stderr)
        return None
    if result.returncode != 0:
        print(
            f"  ! crane {' '.join(args)}: {result.stderr.strip()[:200]}",
            file=sys.stderr,
        )
        return None
    return result.stdout.strip()


def _pin_ref(upstream: dict) -> str | None:
    """Digest-addressed reference for an entry's `upstream.digest`, if any."""
    digest = upstream.get("digest")
    if not digest:
        return None
    return f"{upstream['registry']}/{upstream['name']}@{digest}"


def _is_custom_derivative(img: dict) -> bool:
    """True for an entry built from a Dockerfile in this repo, not mirrored."""
    mod = img.get("image_modification")
    strategy = mod.get("strategy") if isinstance(mod, dict) else None
    return "custom_derivative" in (strategy, img.get("disposition"))


def parse_catalog(path: Path) -> list[dict]:
    """Flatten the catalog into the fields this check needs."""
    catalog = yaml.safe_load(path.read_text())
    entries = []
    for img in catalog.get("images", []):
        if _is_custom_derivative(img):
            continue  # built by the derivative workflow, not mirrored: no upstream
        platform = img.get("platform_compatibility", {}).get("default", "linux/amd64")
        entries.append(
            {
                "id": img["id"],
                "source": f"{img['upstream']['registry']}/{img['upstream']['name']}"
                f":{img['upstream']['tag']}",
                "target": f"ghcr.io/{GHCR_OWNER}/{img['ghcr']['name']}"
                f":{img['ghcr']['tag']}",
                "ghcr_name": img["ghcr"]["name"],
                "ghcr_tag": str(img["ghcr"]["tag"]),
                "platform": platform,
                "tier": img.get("source_tier"),
                "pin": img["upstream"].get("digest"),
                "pin_ref": _pin_ref(img["upstream"]),
            }
        )
    return entries


def check_pins_detailed(entries: list[dict]) -> tuple[list[tuple], list[str]]:
    """Report catalog `upstream.digest` pins that no longer resolve.

    For primary and distroless entries these pins are documentation:
    build_matrix.py does not emit the field, so the mirror copies by tag and
    never reads them. A pin nobody reads still rots, and a rotted pin next to a
    `#VERIFY` marker reads as a verified fact when it is the opposite. Vendor
    entries are different: the mirror resolves its platform manifest from the
    pinned index digest, so a pin that no longer matches the upstream tag means
    the tag was re-pushed and the mirror is serving the older, reviewed bytes.

    Accept either the index digest or the platform digest, since the catalog
    does not say which one was recorded.

    Returns (drifted, unchecked). A vendor entry whose tag cannot be resolved
    at all is returned in `unchecked` rather than passing silently: a vendor
    pin is load-bearing, so missing evidence must not read as a clean bill.
    Other tiers keep the older behaviour of skipping an unresolvable source.
    """
    drifted: list[tuple] = []
    unchecked: list[str] = []
    for entry in (e for e in entries if e["pin"]):
        index = run_crane(["digest", entry["source"]])
        platform = run_crane(
            ["digest", entry["source"], "--platform", entry["platform"]]
        )
        resolved = {d for d in (index, platform) if d}
        if not resolved and entry.get("tier") == "vendor":
            unchecked.append(entry["id"])
        elif resolved and entry["pin"] not in resolved:
            drifted.append((entry["id"], entry["pin"], sorted(resolved)))
    return drifted, unchecked


def check_pins(entries: list[dict]) -> list[tuple]:
    """Drifted pins only; see check_pins_detailed for the unchecked vendor ids."""
    return check_pins_detailed(entries)[0]


def check_staleness(entries: list[dict]) -> tuple[list[tuple], list[str]]:
    """Compare each entry's upstream platform digest against the mirror's.

    Vendor entries are mirrored as the platform manifest resolved from their
    pinned index digest, so the expected mirror digest is that child of the pin
    (an index immutably determines its children). Resolving the moving tag
    instead would report a re-pushed tag as mirror staleness; that is
    check_pins' job. If the pinned index cannot be resolved the entry is
    unchecked, never clean.
    """
    stale, unchecked = [], []
    for entry in entries:
        if entry.get("tier") == "vendor" and entry.get("pin_ref"):
            source = run_crane(
                ["digest", entry["pin_ref"], "--platform", entry["platform"]]
            )
        else:
            source = run_crane(
                ["digest", entry["source"], "--platform", entry["platform"]]
            )
        target = run_crane(["digest", entry["target"]])
        if source is None or target is None:
            unchecked.append(entry["id"])
            continue
        if source != target:
            stale.append((entry["id"], entry["target"], target, source))
    return stale, unchecked


def check_coverage(entries: list[dict]) -> tuple[list[str], list[str]]:
    """Diff catalog-declared tags against published tags, in both directions."""
    declared: dict[str, set[str]] = {}
    for entry in entries:
        declared.setdefault(entry["ghcr_name"], set()).add(entry["ghcr_tag"])

    missing_all, orphans_all = [], []
    for name, tags in sorted(declared.items()):
        listing = run_crane(["ls", f"ghcr.io/{GHCR_OWNER}/{name}"])
        if listing is None:
            continue
        published = {t for t in listing.splitlines() if t}
        missing, orphans = diff_tags(tags, published)
        missing_all += [f"{name}:{t}" for t in missing]
        orphans_all += [f"{name}:{t}" for t in orphans]
    return missing_all, orphans_all


def main() -> int:
    if not CATALOG_PATH.is_file():
        print(f"ERROR: catalog not found: {CATALOG_PATH}", file=sys.stderr)
        return 2

    entries = parse_catalog(CATALOG_PATH)
    print(f"Checking {len(entries)} catalog entries...\n")

    stale, unchecked = check_staleness(entries)
    missing, orphans = check_coverage(entries)
    drifted_pins, unchecked_pins = check_pins_detailed(entries)
    unchecked = sorted(set(unchecked) | set(unchecked_pins))

    if stale:
        print(f"STALE ({len(stale)}) -- upstream has rebuilt, mirror has not:")
        for img_id, target, mirror_digest, upstream_digest in stale:
            print(f"  {target}  [{img_id}]")
            print(f"      mirror   {mirror_digest}")
            print(f"      upstream {upstream_digest}")
    if missing:
        print(f"\nMISSING ({len(missing)}) -- in catalog, not published:")
        for ref in missing:
            print(f"  {ref}")
    if orphans:
        print(f"\nORPHAN ({len(orphans)}) -- published, no catalog entry:")
        for ref in orphans:
            print(f"  {ref}")
    if drifted_pins:
        print(
            f"\nSTALE PIN ({len(drifted_pins)}) -- upstream.digest no longer resolves:"
        )
        for img_id, pin, resolved in drifted_pins:
            print(f"  {img_id}")
            print(f"      pinned   {pin}")
            for digest in resolved:
                print(f"      actual   {digest}")
    if unchecked:
        print(f"\nUNCHECKED ({len(unchecked)}) -- registry query failed:")
        for img_id in unchecked:
            print(f"  {img_id}")

    if not (stale or missing or orphans or drifted_pins):
        if unchecked:
            print("\nNo drift in the entries that could be checked; see UNCHECKED.")
        else:
            print("No drift: every catalog entry matches upstream.")

    # Unchecked entries are not drift, but they are not proof of health either;
    # a credential or network failure must not read as a clean bill.
    return 1 if (stale or missing or orphans or drifted_pins or unchecked) else 0


if __name__ == "__main__":
    sys.exit(main())
