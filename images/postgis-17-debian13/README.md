# postgis-17-debian13

A hardened PostGIS image: PostgreSQL 17 with the PostGIS 3.5 core extension,
built as a derivative of the mirrored DHI runtime
`ghcr.io/byronwilliamscpa/dhi-postgres:17-debian13` (Debian 13, uid 70, no
apt, dpkg, curl or gosu). It replaces `postgis/postgis:17-3.5` for the `pac`
project, which is Debian 11 (end of support) with a much larger set of open
CVEs.

This is a custom derivative, not DHI-attested content: the Debian packages it
adds were built by Debian, not by DHI. Nothing here is published yet; the
catalog entry, build workflow, SBOM, signing and scheduled rebuild are later
tasks.

## What it ships

| Item | Source |
| --- | --- |
| PostgreSQL 17.x server and client tools (`psql`, `pg_isready`, `pg_dump`, `pg_restore`, `pg_ctl`) | the DHI base, unchanged |
| `pg_trgm` and the rest of the base's contrib | the DHI base, unchanged |
| `postgis-3.so`, `postgis.control`, `postgis--*.sql` (PostGIS 3.5 core) | Debian trixie `postgresql-17-postgis-3` |
| About 30 shared libraries in 29 Debian packages that `postgis-3.so` needs and the base lacks (GEOS, PROJ, json-c, protobuf-c, and PROJ's transitive curl, gnutls, tiff, sqlite, webp) | Debian trixie, copied from the builder stage |
| A `/var/lib/dpkg/status.d/<package>` entry and copyright file for every added package | written by `collect-postgis.sh`, so scanners and SBOM tools see the additions |
| `/usr/share/doc/postgis-derivative/packages.txt` | the resolved package versions for this build |
| `/usr/local/bin/entrypoint-wrapper.sh` | adds `/docker-entrypoint-initdb.d` support (see below) |
| `/var/lib/postgresql/data`, empty, owned by uid 70, mode 0700 | so a new named volume inherits ownership |

The supported extension set is `postgis` and `pg_trgm`.

## What it does not ship

- PostGIS raster (`postgis_raster`), GDAL and its format libraries
- `postgis_topology`, `postgis_tiger_geocoder`, `address_standardizer`,
  `postgis_sfcgal`
- the official image's `template_postgis` database and its
  `10_postgis.sh` init script
- a package manager, `gosu`, `curl` or `grep` (the base has bash and coreutils)

## Files

| File | Role |
| --- | --- |
| `Dockerfile` | three stages: the pinned DHI runtime, a pinned Debian trixie builder, and the final image |
| `collect-postgis.sh` | builder-only helper that stages the extension, the missing libraries, their dpkg metadata and `packages.txt` |
| `entrypoint-wrapper.sh` | the image entrypoint; wraps the unmodified DHI entrypoint |
| `smoke.sh` | behavioural smoke test against a built image |

## Build and test locally

```bash
# Anonymous pulls: the host credential helper is not needed for public images.
export DOCKER_CONFIG="$(mktemp -d)"
docker build -t pac-postgis-derivative:t1 images/postgis-17-debian13
images/postgis-17-debian13/smoke.sh pac-postgis-derivative:t1
```

The build log prints the resolved package list (search for
`collect-postgis:`). The final stage fails the build if `ldd` reports an
unresolved library for `postgis-3.so`.

`smoke.sh` takes an image reference, builds nothing, and prints only
`PASS`/`FAIL` lines and a summary. It runs the image under the pac hardening
profile with a synthetic init script set, then again on a named volume across
a restart, and removes only the `cr-postgis-smoke-<pid>*` containers and
volume it created.

## The entrypoint wrapper

The DHI entrypoint does not implement `/docker-entrypoint-initdb.d`. On the
first start with scripts present, the wrapper runs the unmodified DHI
entrypoint in the background with `-c listen_addresses=` (unix socket only),
waits for the final server, runs `*.sh` (executed if executable, otherwise
sourced) and `*.sql` (through `psql`) in name order, stops that server, then
`exec`s the DHI entrypoint. Every other start is a plain `exec`, so
`postgres` is PID 1 and receives signals directly. While the scripts run,
`PGHOST`, `PGUSER`, `PGDATABASE` and `PGPASSWORD` are set; `POSTGRES_USER`,
`POSTGRES_DB` and `POSTGRES_PASSWORD` pass through as given. `*.sql.gz` and
`*.sql.xz` are not supported.

## How pac consumes it

Changes the pac compose file needs (a later task in the pac repo):

1. `image:` points at the published digest of this image.
2. `command:` drops the leading `postgres` item. The DHI entrypoint ends with
   `exec postgres "$@"`, so `command` must be flags only:
   `["-c", "log_error_verbosity=terse", "-c", "log_min_error_statement=panic", "-c", "log_connections=on", "-c", "log_disconnections=on"]`.
3. A tmpfs data dir needs ownership options:
   `/var/lib/postgresql/data:uid=70,gid=70,mode=0700`. A bare
   `tmpfs: - /var/lib/postgresql/data` fails with `initdb: ... Permission denied`.
4. With `read_only: true`, also mount tmpfs on `/var/run/postgresql`
   (`uid=70,gid=70,mode=0775`) and `/tmp`.
5. The init script mount stays the same:
   `./initdb/20-pac.sh:/docker-entrypoint-initdb.d/20-pac.sh:ro`. The file
   must be readable by uid 70.
6. `PGDATA` is already `/var/lib/postgresql/data`, so the existing mount
   point is unchanged.

## Caveats

- The image runs as uid 70 and cannot start as root (the DHI entrypoint's
  root path needs `gosu`, which is absent). The five `cap_add` entries pac
  uses are harmless but no longer needed.
- Existing pac volumes (`pac-dev-data`, `pac-real-data`) were initialised by
  the official image as uid 999 on Debian 11 glibc 2.31. They are not usable
  in place: the owner differs, and the glibc 2.31 to 2.41 jump changes
  collation versions for text indexes. Migrate by dump and restore (the
  analyst runs this for `pac-real`).
- Archives taken from the official image contain `CREATE EXTENSION
  postgis_topology` and `postgis_tiger_geocoder` (installed by the official
  `10_postgis.sh`). Those extensions are not shipped here, so a restore of
  such an archive fails on those statements; pac's backup and restore-check
  code assumes them and needs review.
- The wrapper depends on DHI entrypoint internals: the `PG_VERSION` check,
  the final `exec postgres "$@"`, and `postmaster.pid`. Re-read the DHI
  entrypoint on every base digest bump; `smoke.sh` catches a behaviour change.
- If an init script fails, the container exits with the database already
  initialised, and the next start skips the scripts (same as the official
  image). Recreate the data dir after fixing the script.
- `docker restart` on a tmpfs data dir re-initialises the database (tmpfs is
  emptied), so init scripts run again, as with pac-test today.
- Trivy reports HIGH findings with no fix yet in libraries PROJ pulls in
  (libsqlite3, libcurl, libtiff) and in the PostGIS package itself; the one
  CRITICAL is inherited from the DHI base. Counts change daily.
- No apt snapshot pin: the builder installs current trixie packages, so a
  rebuild picks up Debian security fixes. `packages.txt` records what a given
  build shipped.

## Labels

Docker cannot delete labels inherited from a base image. The base's
`com.docker.dhi.*` labels are set to empty strings, because they describe the
unmodified DHI image. Accurate labels are added:
`org.opencontainers.image.{title,description,source,licenses,base.name,base.digest}`
and `homelab.hardening.class=database`.

What could not be removed: `/etc/os-release` still reads
`Docker Hardened Images (Debian)`, the base's own dpkg `status.d` entries
still carry DHI versions (`+dhi` suffixes), and any registry-side
attestations attached to the base digest stay with the base, not this image.
