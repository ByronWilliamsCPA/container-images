#!/bin/sh
# Builder-stage helper for the PostGIS derivative image. Runs in the Debian
# trixie builder only; it is never copied into the runtime image.
#
# Stages under /out:
#   1. the PostGIS core extension (postgis-3.so, postgis.control, SQL scripts);
#      no raster, topology, tiger geocoder, address_standardizer or sfcgal,
#   2. every shared library postgis-3.so needs whose owning Debian package is
#      NOT already recorded in the runtime image's /var/lib/dpkg/status.d,
#   3. a status.d entry and copyright file for each shipped package, so image
#      scanners and SBOM tools see the added packages,
#   4. /usr/share/doc/postgis-derivative/packages.txt with the resolved
#      package versions (no apt snapshot pin, so this list is the record).
set -eu

PGLIB=/usr/lib/postgresql/17/lib
PGEXT=/usr/share/postgresql/17/extension
OUT=/out
RT=/runtime-status.d
WORK=$(mktemp -d)
DOC="$OUT/usr/share/doc/postgis-derivative"

mkdir -p "$OUT$PGLIB" "$OUT$PGEXT" "$OUT/var/lib/dpkg/status.d" "$DOC"
: > "$WORK/need-pkgs.txt"
: > "$WORK/copied-libs.txt"
: > "$WORK/runtime-provided.txt"

# 1. Extension payload. Debian ships postgis.control as a symlink into
#    /etc/alternatives, so dereference (-L) or the copy dangles at runtime.
cp -a "$PGLIB/postgis-3.so" "$OUT$PGLIB/"
cp -L "$PGEXT/postgis.control" "$OUT$PGEXT/postgis.control"
cp -L "$PGEXT"/postgis--*.sql "$OUT$PGEXT/"

# 2. Shared libraries resolved by ldd that the runtime does not provide.
ldd "$PGLIB/postgis-3.so" > "$WORK/ldd.txt"
if grep -q 'not found' "$WORK/ldd.txt"; then
  echo "collect-postgis: unresolved library in builder" >&2
  exit 1
fi
awk '/=> \//{print $3}' "$WORK/ldd.txt" | sort -u > "$WORK/deps.txt"
while read -r lib; do
  # merged-usr: /lib is a symlink, so normalise to /usr/lib for COPY.
  lib=$(printf '%s\n' "$lib" | sed 's#^/lib/#/usr/lib/#')
  real=$(readlink -f "$lib")
  pkg=$(dpkg-query -S "$real" 2>/dev/null | head -n1 | cut -d: -f1)
  if [ -z "$pkg" ]; then
    echo "collect-postgis: no owning package for $real" >&2
    exit 1
  fi
  if [ -e "$RT/$pkg" ]; then
    printf '%s\n' "$pkg" >> "$WORK/runtime-provided.txt"
    continue
  fi
  printf '%s\n' "$pkg" >> "$WORK/need-pkgs.txt"
  for p in "$lib" "$real"; do
    mkdir -p "$OUT$(dirname "$p")"
    cp -a "$p" "$OUT$p"
  done
  printf '%s\n' "$lib" >> "$WORK/copied-libs.txt"
done < "$WORK/deps.txt"

# 3. dpkg metadata and copyright for every shipped package.
printf '%s\n' postgresql-17-postgis-3 postgresql-17-postgis-3-scripts \
  >> "$WORK/need-pkgs.txt"
sort -u "$WORK/need-pkgs.txt" > "$WORK/shipped.txt"
while read -r pkg; do
  dpkg-query -s "$pkg" | sed '/^Status:/d;/^Conffiles:/,$d' \
    > "$OUT/var/lib/dpkg/status.d/$pkg"
  mkdir -p "$OUT/usr/share/doc/$pkg"
  cp -L "/usr/share/doc/$pkg/copyright" "$OUT/usr/share/doc/$pkg/copyright"
done < "$WORK/shipped.txt"

# 4. Resolved versions: shipped packages plus the builder's reference
#    packages (server ABI and glibc). Nothing enforces a package-level match
#    with the runtime base, whose builds carry +dhi suffixes; only the
#    upstream versions are expected to agree (PostgreSQL 17.x, glibc 2.41).
{
  echo "# Debian packages added to the runtime image (name version arch)"
  xargs dpkg-query -W -f '${Package} ${Version} ${Architecture}\n' \
    < "$WORK/shipped.txt"
  echo "# Builder reference versions (not enforced to match the runtime base at package level; upstream versions should agree)"
  dpkg-query -W -f '${Package} ${Version} ${Architecture}\n' \
    postgresql-17 libc6
} > "$DOC/packages.txt"

echo "collect-postgis: deps total $(wc -l < "$WORK/deps.txt")"
echo "collect-postgis: provided by runtime $(sort -u "$WORK/runtime-provided.txt" | wc -l)"
echo "collect-postgis: copied libs $(wc -l < "$WORK/copied-libs.txt")"
echo "collect-postgis: packages shipped $(wc -l < "$WORK/shipped.txt")"
echo "collect-postgis: resolved package list follows"
cat "$DOC/packages.txt"
rm -rf "$WORK"
