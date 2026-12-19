# PostGIS 3.5 (core only) on the hardened DHI PostgreSQL 17 mirror image.
#
# Stage 1 (runtime-base): the mirrored DHI postgres 17 runtime, pinned by
#   digest. It is both the final base and the source of the dpkg status.d
#   list that decides which libraries the builder must ship.
# Stage 2 (builder): Debian trixie with apt, used only to install
#   postgresql-17-postgis-3 and stage the extension plus missing libraries.
# Stage 3 (final): runtime-base plus the staged files, the init-script
#   wrapper entrypoint, the health check script and a uid 70 data directory.
#
# No syntax directive on purpose: a `# syntax=` line pulls a frontend image
# by tag, which would be an unpinned image reference.

# #ASSUME: the mirror digest below is ghcr.io/byronwilliamscpa/dhi-postgres
#   17-debian13 as mirrored from dhi.io (PostgreSQL 17.12, Debian 13, uid 70).
# #VERIFY: `crane digest ghcr.io/byronwilliamscpa/dhi-postgres:17-debian13`
#   and compare with catalog/approved-lock.yaml before bumping; keep the
#   org.opencontainers.image.base.digest label below in step.
FROM ghcr.io/byronwilliamscpa/dhi-postgres:17-debian13@sha256:0c54c03e8ed66b1a8ece00bc9b05c4cd085bf97f56222bc00435a96b86a2e747 AS runtime-base

# #ASSUME: no hardened Debian trixie builder is mirrored under
#   ghcr.io/byronwilliamscpa/ (catalog/images.yaml has only language-specific
#   -dev builders: dhi-python 3.12 and dhi-node 22), so the builder is the
#   Docker Official debian:trixie-slim image pinned by digest. Nothing from
#   this stage runs at runtime except the files collect-postgis.sh stages.
# #VERIFY: re-check the catalog for a mirrored trixie builder on each digest
#   bump; `crane digest debian:trixie-slim` to refresh the pin.
FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747 AS builder
ENV DEBIAN_FRONTEND=noninteractive
COPY --from=runtime-base /var/lib/dpkg/status.d /runtime-status.d
# #ASSUME: Debian trixie's postgresql-17-postgis-3 stays on PostGIS 3.5.x and
#   is built against the same PostgreSQL major as the runtime (17).
# #VERIFY: the build log prints packages.txt; smoke.sh asserts
#   postgis_full_version() reports 3.5. No apt snapshot pin on purpose: a
#   stale snapshot would freeze security fixes; the package list is the record.
RUN set -eu; \
    mkdir -p /etc/postgresql-common; \
    printf 'create_main_cluster = false\n' > /etc/postgresql-common/createcluster.conf; \
    apt-get update; \
    apt-get install -y --no-install-recommends postgresql-17-postgis-3; \
    rm -rf /var/lib/apt/lists/*
COPY collect-postgis.sh /usr/local/bin/collect-postgis.sh
RUN sh /usr/local/bin/collect-postgis.sh && mkdir -p /pgdata-skel

FROM runtime-base
COPY --from=builder /out/ /
# Empty data dir owned by uid 70 so a fresh named volume mounted here
# inherits ownership the non-root postgres user can initdb into.
COPY --from=builder --chown=70:70 --chmod=0700 /pgdata-skel/ /var/lib/postgresql/data/
COPY --chmod=0755 entrypoint-wrapper.sh /usr/local/bin/entrypoint-wrapper.sh
COPY --chmod=0755 healthcheck.sh /usr/local/bin/healthcheck.sh

USER 70:70
# Fail the build if the copied libraries do not resolve against the runtime
# glibc and base libraries (a symbol version mismatch also prints not found).
# The runtime has no grep, so match with a shell case pattern; a failing ldd
# fails the && chain.
RUN out="$(ldd /usr/lib/postgresql/17/lib/postgis-3.so)" && \
    case "$out" in \
      *"not found"*) echo 'postgis-3.so has unresolved libraries' >&2; exit 1 ;; \
    esac

# pac and the official image layout mount data at /var/lib/postgresql/data.
ENV PGDATA=/var/lib/postgresql/data

# The base carries com.docker.dhi.* labels describing the unmodified DHI
# image. Docker cannot delete inherited labels, so they are blanked here:
# this image adds Debian packages DHI did not build.
LABEL com.docker.dhi.chain-id="" \
      com.docker.dhi.compliance="" \
      com.docker.dhi.created="" \
      com.docker.dhi.date.end-of-life="" \
      com.docker.dhi.date.release="" \
      com.docker.dhi.definition="" \
      com.docker.dhi.distro="" \
      com.docker.dhi.entitlement="" \
      com.docker.dhi.flavor="" \
      com.docker.dhi.name="" \
      com.docker.dhi.package-manager="" \
      com.docker.dhi.shell="" \
      com.docker.dhi.title="" \
      com.docker.dhi.url="" \
      com.docker.dhi.variant="" \
      com.docker.dhi.version=""
LABEL org.opencontainers.image.title="postgis-17-debian13" \
      org.opencontainers.image.description="PostgreSQL 17 with PostGIS 3.5 core (no raster, topology or tiger) on the hardened DHI postgres 17-debian13 mirror; derivative, not DHI-attested content" \
      org.opencontainers.image.source="https://github.com/ByronWilliamsCPA/container-images" \
      org.opencontainers.image.licenses="PostgreSQL AND GPL-2.0-or-later" \
      org.opencontainers.image.base.name="ghcr.io/byronwilliamscpa/dhi-postgres:17-debian13" \
      org.opencontainers.image.base.digest="sha256:bfc03d78fae7f3821714407687d3f3a9ef5437f1f165324c3a2304dc6d610eb4" \
      homelab.hardening.class="database"

# healthcheck.sh names the configured superuser and database, so the probe
# never logs a FATAL for a role that does not exist. --start-interval needs
# Docker Engine 25 or later (documented in the README).
HEALTHCHECK --interval=10s --timeout=5s --start-period=60s --start-interval=1s --retries=5 \
    CMD ["/usr/local/bin/healthcheck.sh"]

ENTRYPOINT ["/usr/local/bin/entrypoint-wrapper.sh"]
