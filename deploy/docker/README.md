# RER Docker Container Image and Deployment

This directory contains the multi-architecture Dockerfile, SBOM, and security scanning tooling for RER (RER Engineering Relay), fulfilling SPEC §16.B and §17.

## Specifications and Guarantees

- **Multi-Architecture**: Supports Linux `amd64` (`x86_64`) and `arm64` (`aarch64`).
- **Minimal Distroless Base**: Based on `gcr.io/distroless/cc-debian12:nonroot`.
- **No Shell or Package Manager**: The runtime image contains no shell (`/bin/sh`, `/bin/bash`) and no package manager (`apt`, `dpkg`), strictly limiting attacker lateral movement.
- **Unprivileged Non-Root**: Executes by default as UID `65532` (`nonroot`), GID `65532`.
- **Zero Added Capabilities**: Designed to run with all Linux capabilities dropped (`--cap-drop=ALL`) and `no-new-privileges: true`.
- **Health Check**: Exercises real application health via the `rer health` exec command querying the internal relay socket.
- **Graceful Shutdown**: Traps `SIGTERM` and `SIGINT` to flush queues and shut down cleanly.

## v0.1.1 Release Artifacts

- **Multi-Arch Container Image**: `ghcr.io/emeraldsongold/rer:0.1.1` (`linux/amd64`, `linux/arm64`)
- **Container Audit Artifacts**: `deploy/docker/rer.spdx.json` (SPDX 2.3 SBOM) and `deploy/docker/vulnerability-scan.json` (Trivy scan)
- **Host Package & Archive Artifacts** (for bare-metal/VM hosts alongside container deployments):
  - `rer_0.1.1_amd64.deb`, `rer_0.1.1_arm64.deb`
  - `rer-0.1.1-1.x86_64.rpm`, `rer-0.1.1-1.aarch64.rpm`
  - `rer-0.1.1-linux-x86_64.tar.gz`, `rer-0.1.1-linux-aarch64.tar.gz`
  - `SHA256SUMS` and `metadata.json`

## Checksum and Image Digest Verification

Verify container image digests when pinning immutable deployments:

```bash
docker pull ghcr.io/emeraldsongold/rer:0.1.1
docker image inspect --format='{{index .RepoDigests 0}}' ghcr.io/emeraldsongold/rer:0.1.1
```

If using release packages or tarballs from the v0.1.1 release alongside container deployments, verify their SHA-256 checksums before use:

```bash
sha256sum -c --ignore-missing SHA256SUMS
```

## Building Multi-Arch Images

Build with Docker Buildx:

```bash
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  -t ghcr.io/emeraldsongold/rer:0.1.1 \
  -f deploy/docker/Dockerfile \
  .
```

## Running the Container (Non-Root Options)

```bash
docker run -d \
  --name rer \
  --read-only \
  --cap-drop=ALL \
  --security-opt no-new-privileges:true \
  -u 65532:65532 \
  -v /path/to/rer.yaml:/etc/rer/rer.yaml:ro \
  -v rer-state:/var/lib/rer \
  -p 5000:5000/udp \
  ghcr.io/emeraldsongold/rer:0.1.1
```

Non-root runtime options and host mount requirements:
- **`-u 65532:65532`**: Matches the `nonroot` user in `gcr.io/distroless/cc-debian12:nonroot`. You may override `-u <uid>:<gid>` to align with host bind-mount ownership; avoid running as `0:0`.
- **`--read-only` & `--tmpfs`**: Root filesystem is mounted read-only. Add `--tmpfs /tmp:rw,noexec,nosuid,size=16m` if writable scratch space is required (e.g., temporary socket paths).
- **`--cap-drop=ALL` & `--security-opt no-new-privileges:true`**: Drops all Linux capabilities and prevents privilege escalation. Bind unprivileged ports (`>= 1024`, such as `5000/udp`) inside the container and remap host ports with `-p` if needed.
- **Mount permissions**: Host `/path/to/rer.yaml` must be readable by UID `65532` (e.g., `0644`), and `/var/lib/rer` must be a named volume (`rer-state`) or a host directory writable by UID `65532`.

## Upgrading to v0.1.1

1. Pull the target image and validate your existing configuration before restarting:
   ```bash
   docker pull ghcr.io/emeraldsongold/rer:0.1.1
   docker run --rm \
     -v /path/to/rer.yaml:/etc/rer/rer.yaml:ro \
     ghcr.io/emeraldsongold/rer:0.1.1 validate /etc/rer/rer.yaml
   ```
2. Stop and remove the running container (RER handles `SIGTERM` gracefully to flush in-flight queues), then start the new version reusing the persistent `rer-state` volume and read-only config mount:
   ```bash
   docker stop rer && docker rm rer
   # Re-run `docker run -d ... ghcr.io/emeraldsongold/rer:0.1.1`
   ```
   For Docker Compose deployments (`deploy/compose/`), run:
   ```bash
   docker compose -f deploy/compose/docker-compose.single.yml pull
   docker compose -f deploy/compose/docker-compose.single.yml up -d
   ```

## Security Verification (SBOM and Vulnerability Scan)

Free and open-source tooling is used for security auditing:

- **SBOM**: Full SPDX 2.3 JSON specification generated via Syft at `deploy/docker/rer.spdx.json`.
- **Vulnerability Scan**: Free container vulnerability scanning with Aqua Security Trivy at `deploy/docker/vulnerability-scan.json`.

Run the scan script:

```bash
./deploy/docker/generate-sbom-and-scan.sh ghcr.io/emeraldsongold/rer:0.1.1
```
