# postgis-17-debian13

A hardened PostGIS image: PostgreSQL 17 with the PostGIS 3.5 core extension,
built as a derivative of the mirrored DHI runtime
`ghcr.io/byronwilliamscpa/dhi-postgres:17-debian13` (Debian 13, uid 70, no
apt, dpkg, curl or gosu). It replaces `postgis/postgis:17-3.5` for the `pac`
project, which is Debian 11 (end of support) with a much larger set of open
CVEs.

This is a custom derivative, not DHI-attested content: the Debian packages it
adds were built by Debian, not by DHI. Nothing here is published yet: the
catalog entry is build-only (`derivative.publish_enabled: false`), and CI
builds, smoke-tests and scans the image without publishing it (see "CI").
Publishing and signing are later tasks.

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
| `/usr/local/bin/healthcheck.sh` | the image `HEALTHCHECK` (see below) |
| `/var/lib/postgresql/data`, empty, owned by uid 70, mode 0700 | so a new named volume inherits ownership |

The supported extension set is `postgis` and `pg_trgm`.

## Not included

- The PROJ database `proj.db` (package `proj-data`) and the rest of
  `/usr/share/proj`. Only integer SRIDs present in `spatial_ref_sys` work,
  for example `ST_Transform(geom, 2992)`; they use that table's `proj4text`
  definitions. Named CRS strings fail, for example
  `ST_Transform(geom, 'EPSG:2992')` raises `could not parse proj string`, and
  `postgis_srs_codes()` and `postgis_srs_all()` return no rows, and
  `postgis_srs('EPSG', '4326')` returns one row whose columns are all NULL.
  A transform between datums can differ from an image that ships `proj.db`
  (such as `postgis/postgis:17-3.5`), because PROJ cannot pick an EPSG
  operation. pac uses integer SRIDs only.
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
| `healthcheck.sh` | the image health check |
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
a restart and a stop, then with a failing init script and with a stop during
init (each on its own named volume, each followed by a restart that must be
refused). It removes only the `cr-postgis-smoke-<pid>*` containers and
volumes it created.

## CI

`.github/workflows/build-derivative-images.yml` builds this image on a
GitHub-hosted runner, into that runner's local Docker daemon only, then:

- runs `smoke.sh` against the local tag,
- runs the same Trivy gate as the mirror workflow (CRITICAL and HIGH block,
  unfixed findings ignored, exceptions from `catalog/policies.yaml`), and
- uploads a CycloneDX SBOM as a workflow artifact kept for 14 days.

It runs on pull requests that change this directory, `catalog/images.yaml`
(where the base digest lives) or the catalog scripts, weekly so a rebuild
picks up Debian security fixes, and on manual dispatch.

The workflow does not push the image anywhere, sign it or log in to a
registry, so there is no published digest yet. Publishing and signing need an
explicit owner decision and a separate change; until then the catalog keeps
`derivative.publish_enabled: false`, and the workflow fails any row set to
`true`.

## The entrypoint wrapper

The DHI entrypoint does not implement `/docker-entrypoint-initdb.d`. On the
first start (no cluster in the data dir), the wrapper runs the unmodified DHI
entrypoint in the background with `-c listen_addresses=` (unix socket only),
waits for the final server, runs `*.sh` and `*.sql` (through `psql`) in name
order, stops that server, records that init completed, then `exec`s the DHI
entrypoint. While the scripts run, `PGHOST`, `PGUSER`, `PGDATABASE` and
`PGPASSWORD` are set; `POSTGRES_USER`, `POSTGRES_DB` and `POSTGRES_PASSWORD`
pass through as given. The result rows of a `*.sql` file are discarded, so
query output cannot reach the container log; errors still go to stderr and
fail init. A `*.sh` script's own output is not filtered. `*.sql.gz` and
`*.sql.xz` are not supported, and other files are logged as ignored. A first start without any init scripts takes the
same path.

### Init state and failed init

Init state is kept in two files in the data dir, owned by uid 70:

- `.entrypoint-wrapper-init-incomplete` is written once the init server is
  up, and stays behind if init fails or is interrupted.
- `.entrypoint-wrapper-init-complete` replaces it (an atomic rename) only
  after every init script succeeded and the init server stopped cleanly.

On every later start the wrapper decides from those files and `PG_VERSION`:

| Data dir | Result |
| --- | --- |
| no `PG_VERSION`, no marker files | first start: initdb, init scripts, marker |
| `PG_VERSION` and `.entrypoint-wrapper-init-complete` | plain `exec`; `postgres` is PID 1 and receives signals directly |
| `.entrypoint-wrapper-init-incomplete` present | refuses to start, exit 1 |
| `PG_VERSION` without either marker | refuses to start, exit 1 |

If an init script fails, or the container is stopped during init, the
wrapper stops the init server (`pg_ctl stop -m fast`), marks the data dir
incomplete and exits non-zero. A stop during init exits within a second or
two with status 130 (SIGINT, the image's stop signal) or 143 (SIGTERM),
instead of running into Docker's SIGKILL. The next start on that data dir
refuses with `ENTRYPOINT-WRAPPER: refusing to start: ...` and never becomes
healthy, so a half-initialised database cannot come up looking normal.

The wrapper never deletes data. To recover, fix the script, remove the data
volume (or empty the bind-mounted directory) and start again.

### Data dirs without the marker

A cluster with `PG_VERSION` but no marker was initialised by something else:
another image, a copy or restore made outside this wrapper, a build of this
image from before the marker existed, or an init that was killed before the
wrapper could write either file. The wrapper cannot tell whether its init
scripts ran, so it refuses.

This image has never been released, so no such volumes are expected outside
local testing; the default answer is to remove the volume. If you know the
cluster is complete (for example a volume from an earlier local build of this
image whose init finished), adopt it once by creating the marker as uid 70:

```bash
docker run --rm --network none --entrypoint touch \
  -v <volume>:/var/lib/postgresql/data <image> \
  /var/lib/postgresql/data/.entrypoint-wrapper-init-complete
```

Existing volumes made by the official image (uid 999) are not adopted
this way; they migrate by dump and restore (see Caveats).

### How init scripts run

- An executable `*.sh` runs as a child process. A stop during it ends it at
  once.
- A non-executable `*.sh` is sourced into the wrapper's own bash, like the
  official image, but under the wrapper's `set -eu -o pipefail` (plus
  `inherit_errexit`): an unset variable or a failing pipeline stage fails
  init. The official image's helper functions (`docker_process_sql` and the
  `psql` array) do not exist here; call `psql` directly, it picks up the
  `PG*` variables above. A sourced script shares the wrapper's variables and
  traps, and a stop waits for its current command to finish.
- `*.sql` runs through `psql -X -q -v ON_ERROR_STOP=1`, so the first error
  fails init and no SQL is echoed.

## Health check

The image `HEALTHCHECK` runs `/usr/local/bin/healthcheck.sh` every 10 s
(1 s during a 60 s start period, 5 retries). It runs `pg_isready` against
`127.0.0.1:5432` as the configured superuser and database (`POSTGRES_USER`
and `POSTGRES_DB`, or their `_FILE` variants, defaulting like the DHI
entrypoint), so it never names a role that does not exist and the server
logs no `FATAL` line per probe. With `log_connections=on` each probe still
logs a connection and a disconnection line. During first-start init the
server listens on the unix socket only, so the container is not healthy
until init has finished.

The `--start-interval` option needs Docker Engine 25 or later (and a builder
of the same age); older engines reject the Dockerfile. A consumer that
changes the port, or wants a different probe (pac defines its own in
compose), overrides the health check.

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

- The image runs as uid 70 and cannot start as root: the wrapper refuses with
  a non-zero exit when started as uid 0. The five `cap_add` entries pac
  uses are harmless but no longer needed.
- An existing consumer's data volumes, created by the official image as uid
  999 on Debian 11 glibc 2.31, are not usable in place: the owner differs,
  and the glibc 2.31 to 2.41 jump changes collation versions for text
  indexes. Migrate by dump and restore, or reindex (the operator runs this
  for the production instance).
- Archives taken from the official image contain `CREATE EXTENSION
  postgis_topology` and `postgis_tiger_geocoder` (installed by the official
  `10_postgis.sh`). Those extensions are not shipped here, so a restore of
  such an archive fails on those statements; pac's backup and restore-check
  code assumes them and needs review.
- The wrapper depends on DHI entrypoint internals: the `PG_VERSION` check,
  the final `exec postgres "$@"`, and `postmaster.pid`. Re-read the DHI
  entrypoint on every base digest bump; `smoke.sh` catches a behaviour change.
- If an init script fails, or the container is stopped during init, the
  container exits non-zero and every later start on that data dir refuses
  (unlike the official image, which skips the scripts and starts). Remove the
  data volume after fixing the script; see "Init state and failed init".
- `docker restart` on a tmpfs data dir re-initialises the database (tmpfs is
  emptied), so init scripts run again, as with an ephemeral test instance.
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
