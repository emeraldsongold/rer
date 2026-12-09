# RER-F-113: Code Review of Packaging, Deployment, and Legacy Compatibility

## Summary

This proposal documents a read-only architecture and code review of RER's packaging scripts (`packaging/package.sh`, `packaging/smoke-test.sh`, `packaging/legacy-compat-test.sh`, `packaging/deb/*`, `packaging/rpm/rer.spec`, `packaging/systemd/rer.service`), container and orchestration definitions (`Dockerfile`, `deploy/docker/*`, `deploy/compose/*`, `deploy/helm/*`), and legacy-compatibility test suite (`crates/rer/tests/legacy_compat_tests.rs`), evaluated for **portability**, **idempotency**, **upgrade safety**, **reproducible builds**, and **non-root packaging checks**.

The review identified **four High findings** (broken `linux/arm64` cross-build in `Dockerfile` and `deploy/docker/Dockerfile` producing `amd64` binaries in `arm64` images; `.deb` `prerm` stopping the service on upgrade without restarting it, combined with `postinst` resetting `/etc/rer/rer.yaml` permissions to `0644` and `.rpm` resetting `/var/lib/rer` ownership to `root:root`; non-reproducible timestamps/metadata/archive attributes in `packaging/package.sh`; and `RWO` PVC `RollingUpdate` deadlock in the Helm chart), **five Medium findings** (root-only host-mutating `packaging/smoke-test.sh` without cleanup traps; `packaging/package.sh` `--arch arm64` ordering bug and GNU-only `grep`/`sha256sum` assumptions; `deploy/compose/smoke-test.sh` silently passing when `rer` is absent or health polling times out; `ServiceMonitor` referencing an undeclared `metrics` port in Helm; and brittle `crates/rer/tests/legacy_compat_tests.rs` / `packaging/legacy-compat-test.sh` checks including a `GLIBC_2.29` regex gap), and **two Low findings** (`--exit-code 0` masking Trivy findings in `deploy/docker/generate-sbom-and-scan.sh`, and unpinned `apt-get` / missing `/var/lib/rer` ownership in the distroless image).

## Findings

### 1. Packaging Scripts, Debian/RPM Maintainer Scripts, and Systemd Unit

- **Finding F-01 (High): Upgrade-safety regressions in `.deb` maintainer scripts and `.rpm` state directory ownership**
  - **Evidence**:
    - `packaging/deb/prerm:4-9`: On `remove|upgrade|deconfigure`, `prerm` executes `systemctl stop rer >/dev/null 2>&1 || true`. However, `packaging/deb/postinst:4-34` (`configure`) never restarts `rer.service` after an upgrade, leaving a previously running relay stopped across `dpkg -i` / `apt-get upgrade`.
    - `packaging/deb/postinst:20-22`: `if [ -f /etc/rer/rer.yaml ]; then chmod 0644 /etc/rer/rer.yaml; fi` runs unconditionally on every `configure` (including upgrades), silently widening permissions back to world-readable `0644` if an operator restricted `/etc/rer/rer.yaml` to `0640` or `0600` (e.g., to protect `auth_token`).
    - `packaging/deb/postinst:6-16`: `groupadd ... || true`, `useradd ... || true`, and `chown rer:rer /var/lib/rer 2>/dev/null || true` swallow errors silently, risking a `root:root` `/var/lib/rer` directory when `rer.service` runs as `User=rer` (`packaging/systemd/rer.service:9-10`).
    - `packaging/rpm/rer.spec:72`: `%dir %attr(0750, root, root) /var/lib/rer` sets ownership to `root:root` instead of `rer:rer`, and `%post` (`lines 37-45`) only runs on fresh install (`[ $1 -eq 1 ]`) and never `chown`s `/var/lib/rer`. On RPM upgrade (`rpm -Uvh`), RPM resets `/var/lib/rer` to `root:root` `0750`.
  - **Recommended fix**:
    - In `packaging/deb/prerm`, stop `rer` only on `remove|deconfigure` (or record active state and restart in `postinst` on upgrade).
    - In `packaging/deb/postinst`, only apply initial `chmod 0644 /etc/rer/rer.yaml` on fresh install (`[ -z "$2" ]`), never on upgrade. Fail loudly if `rer` user/group creation fails.
    - In `packaging/rpm/rer.spec:72`, use `%dir %attr(0750, rer, rer) /var/lib/rer` (since `%pre` at `lines 32-35` creates the `rer` user/group before payload extraction).

- **Finding F-02 (High): Non-reproducible build artifacts and stale `OUT_DIR` contamination in `packaging/package.sh`**
  - **Evidence**:
    - `packaging/package.sh:130`: `tar -czf "${OUT_DIR}/${tarball_name}" -C "${tarball_stage}" "rer-${VERSION}-linux-${arch}"` omits `--sort=name`, `--mtime`, `--owner=0 --group=0 --numeric-owner`, and `gzip -n`, embedding wall-clock timestamps, filesystem ordering, and builder UID/GID in `.tar.gz` archives.
    - `packaging/package.sh:161`: `dpkg-deb --build --root-owner-group` normalizes ownership, but `cp` (`lines 145-158`) without `SOURCE_DATE_EPOCH` or `find ... -exec touch -d` leaves wall-clock `mtime` values in `control.tar` and `data.tar`.
    - `packaging/package.sh:186-190`: `rpmbuild` redirects all output to `/dev/null` (`>/dev/null 2>&1`), masking build errors, and does not clamp mtimes with `SOURCE_DATE_EPOCH` (`%_buildtime` / `%clamp_mtime_to_source_date_epoch`). Additionally, `packaging/rpm/rer.spec:9` sets `Release: 1%{?dist}`, injecting host `%{dist}` into the RPM header while `packaging/package.sh:194` copies it to `rer-${VERSION}-1.${rpm_arch}.rpm` without `%{dist}`.
    - `packaging/package.sh:78,84`: `cargo build --release --locked --bin rer` does not set `CARGO_INCREMENTAL=0` or `RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/build"`, allowing absolute host workspace paths to be embedded in binaries.
    - `packaging/package.sh:224-225, 235, 244, 250-287`: `BUILD_DATE=$(date -u ...)` is written to `metadata.json`; `OUT_DIR` is not cleaned before packaging, so stale artifacts from prior runs are included in `SHA256SUMS` (`line 225`) and `metadata.json` (`line 250`). Worse, `rm -f SHA256SUMS` (`line 224`) runs *before* `metadata.json` is regenerated (`line 237`), so a pre-existing `metadata.json` is hashed into `SHA256SUMS` and `|| true` (`line 225`) masks `sha256sum` errors.
  - **Recommended fix**:
    - Support `SOURCE_DATE_EPOCH` (defaulting to `git log -1 --format=%ct` when `.git` is present) across `tar`, `dpkg-deb`, `rpmbuild`, and `metadata.json`.
    - Stage artifacts in a clean per-run directory or clean `OUT_DIR` before writing, and compute `SHA256SUMS` after all artifacts (or explicitly exclude `SHA256SUMS` and `metadata.json`) without `|| true`.

- **Finding F-03 (Medium): `packaging/package.sh` `--arch arm64` ordering bug and GNU-only portability assumptions**
  - **Evidence**:
    - `packaging/package.sh:98, 107-111`: `package_for_arch` calls `build_binary_if_needed "${arch}" "${bin_input}"` at `line 98` *before* normalizing `arm64` to `aarch64` at `lines 107-111`. `build_binary_if_needed` (`lines 75-90`) only accepts `x86_64` and `aarch64`, so invoking `./packaging/package.sh --arch arm64 --build` fails at `line 88` (`Unsupported architecture for automated compilation: arm64`).
    - `packaging/package.sh:9`: `grep -E '^version\s*='` uses `\s`, a GNU `grep` extension that fails to match whitespace on BSD/macOS `grep -E`.
    - `packaging/package.sh:141, 155` vs `PLATFORM_SUPPORT.md:26-27`: `package.sh` installs the `.deb` unit to `/lib/systemd/system/rer.service`, whereas `PLATFORM_SUPPORT.md` documents `/usr/lib/systemd/system/rer.service`.
    - `packaging/package.sh:225, 257`: requires `sha256sum` without a `shasum -a 256` fallback (unlike `stat` at `line 256`).
  - **Recommended fix**: Normalize `arm64 -> aarch64` at argument parsing (`lines 34-37`) or before `build_binary_if_needed`, replace `\s` with `[[:space:]]`, and add a `shasum -a 256` helper.

- **Finding F-04 (Medium): `packaging/smoke-test.sh` requires root, mutates host state, and lacks failure cleanup**
  - **Evidence**:
    - `packaging/smoke-test.sh:48, 50, 104, 113, 135, 137, 161, 169`: runs `dpkg -i`, `rpm -ivh`, `dpkg -r`, `dpkg -P`, and `rm -rf /etc/rer /var/lib/rer` directly against the host root filesystem.
    - Unlike `deploy/compose/smoke-test.sh:26` and `deploy/helm/smoke-test.sh:74`, `packaging/smoke-test.sh` registers **no `trap` cleanup handler**. If Phase 1 or Phase 2 fails, `/usr/bin/rer`, `/etc/rer`, `/var/lib/rer`, and the `rer` system user remain on the host.
    - No non-root verification mode exists (e.g., `dpkg-deb -c` / `dpkg-deb -x` or `rpm2cpio` + `cpio` payload/permission/conffile checks in a temporary directory).
  - **Recommended fix**: Add a `trap` cleanup handler for host-mode runs, and add a `--non-root` (or automatic non-root fallback when `id -u != 0`) mode that validates archive structure, permissions, `conffiles`, and ELF/scriptlet syntax without root privileges.

### 2. Dockerfiles and Container Tooling (`Dockerfile`, `deploy/docker/*`)

- **Finding F-05 (High): Duplicated Dockerfiles with broken `linux/arm64` cross-compilation**
  - **Evidence**:
    - `Dockerfile` (78 lines) and `deploy/docker/Dockerfile` (77 lines) are duplicate copies differing only by the comment at `Dockerfile:5` (`# Canonical Dockerfile is located at deploy/docker/Dockerfile`).
    - Both `Dockerfile:23-44, 62` and `deploy/docker/Dockerfile:22-43, 61` use `FROM --platform=$BUILDPLATFORM rust:${RUST_VERSION}-slim-bookworm AS builder`, declare `ARG TARGETARCH` and `ARG TARGETOS`, and then run `cargo build --release --locked --package rer` (`Dockerfile:44`, `deploy/docker/Dockerfile:43`) without inspecting `TARGETARCH`, installing a cross-compiler, or passing `--target`. When built on `amd64` with `--platform linux/amd64,linux/arm64`, the `linux/arm64` runtime image (`gcr.io/distroless/cc-debian12:nonroot`) receives an `x86_64` binary at `/usr/local/bin/rer`, failing at runtime with `exec format error`.
  - **Recommended fix**: Either remove `Dockerfile` (keeping `deploy/docker/Dockerfile` canonical) or have `Dockerfile` be a minimal pointer/symlink, and map `TARGETARCH` (`amd64` -> `x86_64-unknown-linux-gnu`, `arm64` -> `aarch64-unknown-linux-gnu`) with `rustup target add` and `gcc-aarch64-linux-gnu` / `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER` in the builder stage.

- **Finding F-06 (Low): Unpinned `apt-get` packages and implicit `/var/lib/rer` ownership in distroless runtime**
  - **Evidence**:
    - `Dockerfile:32-37` (`deploy/docker/Dockerfile:31-36`) installs `gcc`, `libc6-dev`, `pkg-config`, `ca-certificates` without pinned versions or `--platform` lock.
    - `Dockerfile:68-69` (`deploy/docker/Dockerfile:67-68`) sets `WORKDIR /var/lib/rer` and `VOLUME ["/etc/rer", "/var/lib/rer"]` after `USER 65532:65532`, without copying pre-created directories owned by `65532:65532` from the builder stage.
  - **Recommended fix**: Pre-create `/etc/rer` and `/var/lib/rer` with `chown 65532:65532` in the builder stage and `COPY --from=builder --chown=65532:65532` them into `runtime`.

- **Finding F-07 (Low): `deploy/docker/generate-sbom-and-scan.sh` masks Trivy vulnerabilities**
  - **Evidence**:
    - `deploy/docker/generate-sbom-and-scan.sh:31` passes `--exit-code 0` to `trivy image --severity HIGH,CRITICAL`, so CI gates invoking this script always exit `0` regardless of critical CVEs. Lines `23` and `38` also suggest unverified `curl | sh` installs from `main`.
  - **Recommended fix**: Default `--exit-code` via an overridable env var (e.g., `TRIVY_EXIT_CODE="${TRIVY_EXIT_CODE:-1}"`) and document pinned release checksums for `syft` and `trivy`.

### 3. Docker Compose and Helm (`deploy/compose/*`, `deploy/helm/*`)

- **Finding F-08 (High): Helm `Deployment` `RollingUpdate` deadlocks on `ReadWriteOnce` PVC upgrades**
  - **Evidence**:
    - `deploy/helm/rer/templates/deployment.yaml:1-12` defines `kind: Deployment` without a `spec.strategy` block, defaulting to `RollingUpdate` (`maxSurge: 25%`, `maxUnavailable: 25%`).
    - `deploy/helm/rer/templates/pvc.yaml:10` defaults `accessModes` to `ReadWriteOnce`. When `persistence.enabled: true` (`values.yaml:111`), `helm upgrade` creates a new Pod while the old Pod still holds the RWO volume, deadlocking `RollingUpdate` and causing `helm upgrade --wait` to time out.
  - **Recommended fix**: Set `strategy.type: Recreate` in `deploy/helm/rer/templates/deployment.yaml` whenever `.Values.persistence.enabled` is `true` (or unconditionally when `replicaCount == 1`).

- **Finding F-09 (Medium): `deploy/compose/smoke-test.sh` silently passes on health timeout or missing `rer` binary, and Helm `ServiceMonitor` targets undeclared port**
  - **Evidence**:
    - `deploy/compose/smoke-test.sh:29-36` and `51-59`: The `for i in {1..20}` health-polling loops never fail if `STATUS` never reaches `"healthy"` after 20 seconds; execution continues and reports `smoke test passed`.
    - `deploy/compose/smoke-test.sh:39-41` and `62-64`: `if command -v rer >/dev/null 2>&1; then rer test generate ...; fi` silently skips traffic generation if `rer` is not on `PATH` and exits `0`.
    - `deploy/helm/rer/templates/servicemonitor.yaml:16`: `endpoints: - port: metrics` references a port named `metrics`, but `deploy/helm/rer/templates/service.yaml:16-24` and `deployment.yaml:44-48` only render `.Values.service.ports` and do not add a `metrics` port when `metrics.enabled: true` (`values.yaml:122-125`).
  - **Recommended fix**: Fail `deploy/compose/smoke-test.sh` if health checks time out or if `rer` is missing (or run `rer test generate` inside a container); conditionally append the `metrics` port in `service.yaml` and `deployment.yaml` when `.Values.metrics.enabled` is `true`.

### 4. Legacy Compatibility Script and Tests (`packaging/legacy-compat-test.sh`, `crates/rer/tests/legacy_compat_tests.rs`)

- **Finding F-10 (Medium): `GLIBC_2.29` regex gap, error masking, and non-POSIX `sort -uV` in `packaging/legacy-compat-test.sh`**
  - **Evidence**:
    - `packaging/legacy-compat-test.sh:199`: Debian 10 (glibc 2.28) compatibility check uses `grep -qE "GLIBC_2\.(3[0-9]|[4-9][0-9])"`, which skips `GLIBC_2.29` and falsely classifies a binary requiring `GLIBC_2.29` as `[POTENTIALLY COMPATIBLE]` with Debian 10.
    - `packaging/legacy-compat-test.sh:131, 140, 149`: `dpkg -i ... && /usr/bin/rer version || echo 'EXPECTED DYNAMIC GLIBC FAILURE OBSERVED'` masks *all* errors (including missing files, corrupt `.deb`/`.rpm`, or `dpkg` failure) and reports exit code `0`.
    - `packaging/legacy-compat-test.sh:177, 181, 185, 190`: `sort -uV` is GNU-specific (fails on BSD/macOS), and `${GLIBC_VERSIONS[-1]}` requires Bash 4.3+ (fails on macOS default Bash 3.2).
  - **Recommended fix**: Fix the Debian 10 regex to `GLIBC_2\.(29|[3-9][0-9])`, separate package installation (`dpkg -i` / `rpm -ivh`, which must succeed) from binary execution (`/usr/bin/rer version`), and replace `sort -uV` / negative array indexing with portable `sort -t. -k1,1n -k2,2n` and `${GLIBC_VERSIONS[${#GLIBC_VERSIONS[@]}-1]}`.

- **Finding F-11 (Medium): Brittle toolchain-coupled assertions and container side effects in `crates/rer/tests/legacy_compat_tests.rs`**
  - **Evidence**:
    - `crates/rer/tests/legacy_compat_tests.rs:241-250` (`test_binary_glibc_dependency_analysis`): asserts that any dynamically linked binary must contain `GLIBC_2.32` or `GLIBC_2.34` in `String::from_utf8_lossy(&binary_bytes)`. Building `cargo test` on an older host (glibc 2.31) or a newer/different libc baseline where symbols only reference `GLIBC_2.28` or `GLIBC_2.38` causes this unit test to fail.
    - `crates/rer/tests/legacy_compat_tests.rs:60-116` (`test_legacy_compat_test_script_runs_cleanly`): invokes `packaging/legacy-compat-test.sh` during `cargo test`, which can trigger `docker pull` / `docker run` if Docker/Podman is active and `dist/` contains packages.
  - **Recommended fix**: Add a `--no-containers` / `--static-only` flag to `packaging/legacy-compat-test.sh` and pass it from `test_legacy_compat_test_script_runs_cleanly`, and validate ELF version symbols structurally (or gate the `GLIBC_2.32+` assertion behind an opt-in CI env var).

## Proposal

1. **Smallest first step (Upgrade Safety & Cross-Arch Correctness)**:
   - Fix `packaging/deb/prerm` (`remove|deconfigure` only) and `packaging/deb/postinst` (only `chmod 0644 /etc/rer/rer.yaml` when `$2` is empty; fail on `useradd`/`groupadd` errors).
   - Fix `packaging/rpm/rer.spec:72` to `%dir %attr(0750, rer, rer) /var/lib/rer`.
   - Fix `deploy/docker/Dockerfile` (and remove or sync `Dockerfile`) to cross-compile for `TARGETARCH=arm64` using `aarch64-unknown-linux-gnu`.
   - Add `strategy.type: Recreate` in `deploy/helm/rer/templates/deployment.yaml` when `persistence.enabled` is `true`.

2. **Reproducible Builds (`packaging/package.sh`)**:
   - Export `SOURCE_DATE_EPOCH` (from env or `git log -1 --format=%ct`), `CARGO_INCREMENTAL=0`, and `RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/build"`.
   - Normalize tarball creation with `tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner -cf - ... | gzip -n > ...`.
   - Normalize staged file `mtime`s before `dpkg-deb --build --root-owner-group` and pass `--define "_source_date_epoch_from_changelog 0"` / `--define "source_date_epoch ${SOURCE_DATE_EPOCH}"` to `rpmbuild`.
   - Clean or isolate `OUT_DIR` per build and generate `SHA256SUMS` and `metadata.json` deterministically.

3. **Non-Root Packaging Checks (`packaging/smoke-test.sh`)**:
   - Add `trap` cleanup for rootful host tests.
   - Add a `--non-root` verification mode (auto-selected when `$(id -u) -ne 0`) that uses `dpkg-deb -x` / `dpkg-deb -I` and `rpm2cpio | cpio -idmv` in a `mktemp -d` sandbox to verify file layout, permissions, `conffiles`, systemd unit syntax (`systemd-analyze verify` if available), and `sh -n` syntax on maintainer scripts without modifying `/usr`, `/etc`, or `/var/lib`.

4. **Test & Script Hygiene**:
   - Fix `GLIBC_2.29` regex and installation vs. execution error handling in `packaging/legacy-compat-test.sh`.
   - Pass `--static-only` from `crates/rer/tests/legacy_compat_tests.rs:82` and remove the hardcoded `GLIBC_2.32`/`GLIBC_2.34` assumption.
   - Make `deploy/compose/smoke-test.sh` fail on health timeout and missing `rer` binary, and fix `ServiceMonitor` `metrics` port exposure in Helm.

## Not claimed

- This proposal does **not** claim runtime execution of `packaging/package.sh`, `packaging/smoke-test.sh`, `docker buildx`, `helm lint`, or `cargo test` in this sandbox; all findings are grounded in static code inspection of commit `c21e4f6681790cc2620ca4438c84c829275c520e`.
- This proposal does **not** claim that `rpmbuild` on Ubuntu 24.04 produces RHEL 7-compatible RPM payloads; as `PLATFORM_SUPPORT.md:104-121` already documents, RHEL 7 is unsupported.

## Open questions

1. **Canonical Dockerfile**: Should the root `Dockerfile` be deleted in favor of `deploy/docker/Dockerfile`, or kept as a CI-checked copy?
2. **Service restart on `.deb` / `.rpm` upgrade**: Should package upgrades restart `rer.service` if it was already active (`systemctl is-active --quiet rer`), or leave restart to the operator while keeping the running process untouched during file replacement?
3. **Helm `metrics` port**: Should `deploy/helm/rer/templates/service.yaml` and `deployment.yaml` automatically expose port `9100` (`metrics`) whenever `metrics.enabled` is `true`, or require operators to declare it in `service.ports`?
