# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Removed

- Retired five mirrored images that the Trivy promotion gate blocks and that no
  live consumer uses: `dhi-postgres-14` (PostgreSQL 14 is upstream EOL),
  `dhi-nginx-127` (`1.27-debian12`), `dhi-traefik-35` (`dhi-traefik-36` and
  `dhi-traefik-37` cover rollback), `distroless-python3` and `distroless-nodejs20`
  (Node.js 20 is EOL; the debian12 distroless line is stale). DHI no longer
  rebuilds the first three lines and the gate blocks fixable HIGH and CRITICAL
  findings with no sensible exception. Their catalog entries are gone, so the
  mirror no longer refreshes them. Tags already published to GHCR are not
  deleted and remain pullable, but they will not receive fixes; migrate to
  `dhi-postgres:16-debian13` or `17-debian13`, `dhi-nginx:1.26-debian13`,
  `dhi-traefik:3.6-debian13` or `3.7`, `distroless-static`, or the
  `dhi-python` and `dhi-node` images. No `policies.yaml` exception or
  `approved-lock.yaml` entry referred to any of them.
- CodeQL analysis (`.github/workflows/codeql.yml`) and the `dependency-review`
  workflow (`.github/workflows/dependency-review.yml`). Both depended on
  GitHub Advanced Security (Code Security), which GitHub now bills separately
  and which is not enabled on this repository, so neither workflow could
  produce results.
- Every `github/codeql-action/upload-sarif` step (in `mirror-hardened-images.yml`,
  `publish-approved-image.yml`, and `scorecard.yml`). SARIF ingestion into the
  Security tab requires Advanced Security and no longer functions. Trivy and
  Snyk SARIF output is now uploaded as a plain workflow artifact instead
  (`actions/upload-artifact`), so scan findings remain downloadable even though
  they no longer appear in the Security tab. The Scorecard workflow already
  uploaded its SARIF as an artifact, so no replacement step was needed there.
  Actual dependency and code scanning coverage for this repo is Trivy (image
  scans in the mirror and promotion workflows) and Snyk (container scan in
  `publish-approved-image.yml`, when `SNYK_TOKEN` is configured); OpenSSF
  Scorecard continues to publish to the public Scorecard API independent of
  the Security tab.

### Changed

- The mirror's Trivy scan now gates promotion instead of trailing it
  (RT-4). `mirror-hardened-images.yml` resolves the upstream digest, scans that
  digest, and runs `crane copy` only if the scan passes. Previously the copy ran
  first, so a failing scan reported failure while the public mutable tag had
  already advanced: the run read as a gate and behaved as a report. Scanning the
  upstream digest rather than a staging tag keeps the copy content-addressed, so
  no unvetted bytes reach GHCR and there is nothing to stage or clean up.
- The mirror gate blocks only on findings that have a fix available upstream
  (`scanner_policy.trivy.ignore_unfixed` in `catalog/policies.yaml`). This mirror
  is transport and cannot patch a package, so an unfixable finding is
  unactionable here, while a fixable one means upstream shipped a build that lags
  an available patch. Measured over the live catalog on 2026-08-25, this leaves
  22 of 33 images unblocked (NOT clean: they still carry unfixable CRITICAL and
  HIGH findings, which are reported but not gated) and 11 blocked, ending a
  streak in which every scheduled run since 2026-06-28 failed and a new CRITICAL
  would have been indistinguishable from the noise. Unfixed findings are still
  scanned and still uploaded as SARIF.
- Both promotion paths now read their thresholds, ignore-unfixed flag and CVE
  exceptions from `catalog/policies.yaml` via `scripts/load_scanner_policy.py`.
  `publish-approved-image.yml` also honours `ignore_unfixed`, so the unattended
  mirror and the human-approved promotion cannot apply different gates to the
  same catalog entry.
- Re-pinned three vendor images to newer upstream tags with far fewer fixable
  findings: `vendor-supabase-gotrue` v2.197.0 to v2.199.0, `vendor-supabase-supavisor`
  2.9.13 to 2.10.2 and `vendor-envoy` v1.39.4 to v1.39.6 (index digests re-resolved
  2026-12-03, linux/amd64 present in each). Their lapsed `policies.yaml` exceptions
  (81 entries, keyed by image id and CVE) were removed per the re-pin rule, since
  none was reviewed against the new bytes.
- Added time-boxed Trivy exceptions (expiry 2027-01-02) for the fixable HIGH findings
  that a Trivy 0.70.0 rescan (vuln DB 2026-12-06) still shows on `vendor-imgproxy`
  v4.0.18 (4 CVEs, tracking issue not yet created) and `vendor-supabase-supavisor`
  2.10.2 (2 more CVEs). Vendor images with fixable CRITICAL findings are not covered
  and stay blocked pending an owner decision (superseded for the five re-pinned supabase
  images by the owner-decision bullet below).
- Re-pinned six more vendor images to the newest upstream tag of the same family
  (index digests re-resolved 2026-12-05, linux/amd64 present in each):
  `vendor-supabase-studio` 2026.10.12-sha-3699278 to 2026.11.30-sha-2135b29,
  `vendor-supabase-edge-runtime` v1.77.4 to v1.81.0, `vendor-supabase-postgres-meta`
  v0.100.0 to v1.1.0, `vendor-supabase-postgres` 17.6.1.136 to 17.12.0.006,
  `vendor-supabase-realtime` v2.143.3 to v2.186.0 and `vendor-supabase-storage-api`
  v1.81.0 to v1.104.3. Their 216 lapsed `policies.yaml` exceptions (211 CVE, 5 secret)
  were removed per the re-pin rule. `vendor-supabase-edge-runtime` v1.81.0 has no
  CRITICAL or secret finding left; its 3 fixable HIGH findings carry time-boxed
  exceptions (expiry 2027-01-02, issue 55). The other five re-pinned images still fail the
  Trivy 0.70.0 gate (fixable CRITICAL or secret findings); see the next bullet.
- Added time-boxed exceptions (all expiring 2027-01-02) so that all 11 vendor images pass
  the Trivy 0.70.0 gate (vuln DB 2026-12-06, linux/amd64), by owner decision 2026-12-05
  because upstream has not shipped fixed images yet. `vendor-supabase-postgres-meta`
  v1.1.0 (53 CVEs, 5 CRITICAL, issue 57), `vendor-supabase-storage-api` v1.104.3
  (38 CVEs, 1 CRITICAL, issue 60), `vendor-supabase-postgres` 17.12.0.006 (3 CVEs, issue 58),
  `vendor-supabase-realtime` v2.186.0 (3 CVEs, issue 59) and `vendor-supabase-studio`
  2026.11.30-sha-2135b29 (29 CVEs, issue 61). Five secret findings were inspected first
  and excepted one rule and one path each: the libcamera signing key in the postgres Nix
  store (public in NixOS/nixpkgs), the three gen_rpc 4.0.3 test keys in realtime (public
  in emqx/gen_rpc) and a placeholder string in a minified Studio bundle. The six CRITICAL
  exceptions are explicitly marked as owner-accepted; re-check them on or before 2027-01-02.

### Fixed

- Give each mirror matrix leg its own SARIF category
  (`trivy-${{ matrix.id }}`). Every leg previously uploaded to the same default
  category, so the 33 legs overwrote each other's alerts and only the
  last-finishing job's findings survived in the Security tab.
- Surface the blocking CVEs in the mirror job log and step summary. The gate now
  runs in table format, so a failed run names the packages and fixed versions
  instead of leaving the reason visible only in the Security tab.
- Emit a `::warning::` annotation for each exception dropped as expired or
  malformed. Expiry was already fail-safe (a lapsed exception reverts to
  blocking) but invisible, so a run would go red on a CVE someone believed was
  still covered.

### Added

- `.github/workflows/build-derivative-images.yml`: builds each `custom_derivative`
  row from `build_matrix.py --derivatives` into the runner's local Docker daemon,
  runs the image's `smoke.sh`, applies the same Trivy gate as the mirror
  (severities, `ignore_unfixed` and CVE exceptions from `catalog/policies.yaml`),
  and uploads a CycloneDX SBOM (Syft, same pinned image as the mirror) as a 14-day
  artifact. Runs on path-filtered pull requests, weekly and on manual dispatch.
  Build, smoke and scan only: it never pushes, signs, attests or logs in to a
  registry, has only `contents: read`, builds every row whatever its
  `publish_enabled`, and fails a row whose `publish_enabled` is `true`. Publishing
  and signing derivatives are not implemented. `tests/test_build_derivative_workflow.py`
  pins these properties.
- `postgis-17-debian13`, the first `custom_derivative` catalog entry: PostGIS 3.5
  core on the mirrored `dhi-postgres:17-debian13`, built from
  `images/postgis-17-debian13/`. It is build-only (`derivative.publish_enabled:
  false`): nothing publishes or promotes it yet, and the mirror matrix output is
  unchanged. The schema validator now enforces the derivative contract (Dockerfile
  exists, every `FROM` digest pinned, runtime base digest matches the declared
  base, base is a mirror entry), `scripts/dockerfile_pins.py` holds the shared
  `FROM` parsing, `build_matrix.py --derivatives` emits `derivative_matrix`, and
  `check_mirror_drift.py` ignores derivative entries.
- `dhi-grafana-124` (`dhi.io/grafana:12.4-debian13`, Grafana 12.4.16) and
  `dhi-prometheus-316` (`dhi.io/prometheus:3.16-debian13`, Prometheus 3.16.0).
  The Grafana 11.6 and 12.3 lines and the Prometheus 3.8 line are frozen at DHI
  and blocked by the Trivy gate; these are the clean replacements. Both scanned
  with no CRITICAL or HIGH finding that has a fix (Trivy 0.70.0), so no
  exception is needed. No consumer is changed by this entry. `dhi-nginx-130` is
  deliberately not added yet: it would fail the gate on the shared openssl
  findings until DHI rebuilds the image.
- `vendor-actions-runner` (GitHub Actions runner 2.338.2, linux/amd64, index digest
  `sha256:6d0b2d80...1300`) and the first non-Docker-Hub vendor source. The vendor
  tier now accepts `ghcr.io` only for repository paths under an explicit allow-list
  (`VENDOR_REGISTRY_PREFIX_ALLOWLIST` in `scripts/validate_catalog_schema.py`, today
  only `actions/`); every other `ghcr.io` path still fails validation. The mirror
  digest is produced by the mirror workflow after merge, not hand-written.
- `docs/rt1-signing-exit.md`: the RT-1 exit plan. Per-entry migration readiness
  for all 33 catalog entries, the three blockers holding the DHI half of the
  catalog on the legacy path, the sequence for retiring
  `mirror-hardened-images.yml`, and a **2026-11-24 review date** so downstream
  consumers can plan around unsigned images rather than discover them.
- A3 approved-lock provenance validator (`scripts/verify_approved_lock.py`),
  wired into the required Validate Catalog Schema gate. It verifies every
  promotion entry in `catalog/approved-lock.yaml`: schema conformance, the
  `source_digest == target_digest` provenance invariant, digest format, and a
  catalog cross-reference of each promoted `id` and `ghcr_ref`.

### Security

- Configure fail-closed upstream-identity verification on the distroless mirror
  path. `supply-chain-mirror.yml` now sets `require_upstream_signature: true`
  with the distroless signer pinned (`keyless@distroless.iam.gserviceaccount.com`
  via `https://accounts.google.com`, confirmed 2026-08-25 against
  `static-debian12`, `python3-debian12` and `nodejs20-debian12`; both the index
  and per-platform digests are signed, which matters because `mirror-verify`
  verifies a platform digest). This is configuration, not yet a published
  outcome: RT-1 closes for this path only after a successful run on `main`.
  Nothing in the GHCR namespace is signed today, `distroless-static:latest`
  included. The DHI half of the catalog stays in the interim window: `dhi.io`
  needs entitlement credentials to read a signature, so the DHI signer identity
  is still unknown.
- Refuse a `supply-chain-mirror` run that would publish without signing.
  `promote-core` gates cosign signing, SBOM attestation, build provenance and
  the lock update on `github.ref == 'refs/heads/main'`, and this caller is
  `workflow_dispatch`-only, so a dispatch from a branch published to GHCR and
  skipped all four while still reporting success. Run 28477177390 (2026-06-30)
  did exactly that: green, dispatched from a feature branch, `distroless-static`
  published unsigned, `approved-lock.yaml` left empty, and the state believed
  good for two months. A `preflight` job now fails such a dispatch unless
  `allow_unsigned_dry_run` is set, and a `verify-published` job asserts against
  the **registry** that a signature and CycloneDX attestation exist for the
  promoted digest, so a green run can no longer stand in for a signed artifact.
- Stop minting cosign signatures and SBOM attestations in the live mirror until
  upstream-identity verification exists (RT-1 interim, ADR-012). A
  `MIRROR_SIGNING_ENABLED` kill-switch (default `false`) gates all four Sign/Attest
  steps in `mirror-hardened-images.yml`, while `crane copy`, digest-equality assert,
  Trivy scan, and SBOM generation still run. Signing previously minted this org's
  keyless identity over unverified upstream bytes (trust laundering); disabling it
  removes false trust, not a working dependency. Re-enable once the shared
  `mirror-verify` workflow gates this job.
- Add upstream registry allowlist (`dhi.io`, `gcr.io`) so any unlisted or
  null registry is rejected at catalog validation time (RT-2).
- Validate `upstream.name`, `upstream.tag`, `ghcr.name`, and `ghcr.tag` against
  compiled regex patterns; drop the `is not None` guards that previously allowed
  YAML null values to bypass shape checks (RT-7).
- Switch `_matches()` to `re.fullmatch` so a trailing-newline in a field value
  cannot bypass tag, name, or digest pattern gates.
- Require an explicit `sha256:` digest pin for any entry whose `upstream.tag` is a
  mutable label (`latest`, `stable`, `edge`, etc.) so the mirror copies exactly
  the bytes vetted at review time and cannot drift (RT-6).
- Reject present-but-null required fields in the approved-lock validator so a
  nulled `source_digest`, `target_digest`, `ghcr_ref`, `kind`, or `promoted`
  cannot bypass the provenance checks; match digests with `re.fullmatch` so a
  trailing-newline digest cannot pass the format gate; and constrain the YAML
  loader's path to a regular `.yaml`/`.yml` file before opening it (SonarCloud
  S8707).
- Move CI secrets out of `run:` script interpolation into step-level `env:` blocks
  in the mirror workflow, so secret values are no longer expanded directly into
  shell command lines.
- Validate the `GITHUB_OUTPUT` path in `build_matrix.py` (absolute path with an
  existing parent directory) before appending to it, falling back to stdout
  otherwise, to prevent writes being redirected to an unexpected location.
- Scope the Scorecard workflow's top-level permissions to `contents: read` instead
  of `read-all`.
- Verify the crane tarball against a pinned `CRANE_SHA256` in both mirror jobs
  before extraction, eliminating trust in the fetched `checksums.txt` path.
- Add `--fail` to `curl` in crane install steps so HTTP errors surface rather than
  producing a silently corrupted download.
- Use `--password-stdin` for all three `crane auth login` calls in the mirror
  pipeline, keeping credentials out of process argument lists.
- Pin `anchore/syft` by digest (`sha256:${SYFT_SHA256}`) in both mirror jobs
  instead of a tag-only reference.
- Pin `pyyaml==6.0.3` in the mirror `prepare` job.

### Fixed

- `build_matrix.py`: `build_include()` now catches `KeyError` and prints a
  diagnostic naming the image id and missing field before exiting 1, replacing
  a bare traceback on structurally incomplete catalog entries.
- `publish-approved-image.yml`: emit a `::notice::` annotation and step summary
  row when `SNYK_TOKEN` is absent so the scan skip is visible rather than silent.

### Changed

- Docs: update `CLAUDE.md` to reflect A2 as complete and A3 as partially complete,
  and expand the key-files table to cover all scripts and workflows added in A2/A3.

## [0.2.0] - 2026-06-27

### Changed

- Replace docker pull/push with crane digest-copy in the mirror workflow to
  close the TOCTOU window between image pull and push (commit 00521aa).

## [0.1.0] - 2026-06-27

### Added

- Image catalog at `catalog/images.yaml` with JSON Schema validation.
- Matrix builder script for dynamically generating the CI mirror matrix.
- Schema validator script (`scripts/validate_catalog_schema.py`).
- Initial mirror workflow for DHI and Distroless hardened container images.
- Cosign keyless signing (Sigstore, GitHub Actions OIDC) for all mirrored images.
- Syft SBOM attestation (CycloneDX format) for all mirrored images.
