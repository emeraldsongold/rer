#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

MODE="check"
if [ "${1:-}" = "--apply" ]; then
    MODE="apply"
elif [ "${1:-}" = "--check" ] || [ -z "${1:-}" ]; then
    MODE="check"
else
    echo "Usage: $0 [--check|--apply]" >&2
    exit 2
fi

python3 - "$REPO_ROOT" "$MODE" <<'PY'
import json
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
mode = sys.argv[2]

cargo_toml = (root / "Cargo.toml").read_text(encoding="utf-8")
m = re.search(r'^version\s*=\s*"([^"]+)"', cargo_toml, re.MULTILINE)
if not m:
    print("error: could not find [workspace.package] version in Cargo.toml", file=sys.stderr)
    sys.exit(1)
version = m.group(1)

drifted: list[str] = []


def sync_regex(rel: str, pattern: str, replacement: str, *, flags: int = re.MULTILINE) -> None:
    path = root / rel
    text = path.read_text(encoding="utf-8")
    new_text, count = re.subn(pattern, replacement, text, flags=flags)
    if count == 0:
        print(f"error: pattern {pattern!r} matched nothing in {rel}", file=sys.stderr)
        sys.exit(1)
    if new_text != text:
        if mode == "apply":
            path.write_text(new_text, encoding="utf-8")
        else:
            drifted.append(rel)


# Dockerfiles
for rel in ("Dockerfile", "deploy/docker/Dockerfile"):
    sync_regex(rel, r"^ARG VERSION=.*$", f"ARG VERSION={version}")

# Docker scripts and README
sync_regex(
    "deploy/docker/generate-sbom-and-scan.sh",
    r'IMAGE_TAG="\$\{1:-ghcr\.io/emeraldsongold/rer:[^}]+\}"',
    f'IMAGE_TAG="${{1:-ghcr.io/emeraldsongold/rer:{version}}}"',
)
sync_regex(
    "deploy/docker/README.md",
    r"ghcr\.io/emeraldsongold/rer:[0-9]+\.[0-9]+\.[0-9]+",
    f"ghcr.io/emeraldsongold/rer:{version}",
)

# Helm chart and values
sync_regex("deploy/helm/rer/Chart.yaml", r"^version:\s*.*$", f"version: {version}")
sync_regex("deploy/helm/rer/Chart.yaml", r'^appVersion:\s*".*"$', f'appVersion: "{version}"')
sync_regex(
    "deploy/helm/rer/values.yaml",
    r"\(0\.[0-9]+\.[0-9]+\)",
    f"({version})",
)
for rel in ("deploy/helm/rer/values-simple.yaml", "deploy/helm/rer/values-multi-instance.yaml"):
    sync_regex(rel, r'^  tag:\s*".*"$', f'  tag: "{version}"')

# Docker Compose
for rel in (
    "deploy/compose/docker-compose.single.yml",
    "deploy/compose/docker-compose.relay-chain.yml",
):
    sync_regex(
        rel,
        r"ghcr\.io/emeraldsongold/rer:[0-9]+\.[0-9]+\.[0-9]+",
        f"ghcr.io/emeraldsongold/rer:{version}",
    )

# Packaging fallback
sync_regex("packaging/package.sh", r'^    VERSION="[0-9]+\.[0-9]+\.[0-9]+"$', f'    VERSION="{version}"')

# Docs examples
sync_regex(
    "INSTALL",
    r"(rer[_-])([0-9]+\.[0-9]+\.[0-9]+)",
    lambda m: f"{m.group(1)}{version}",
)
sync_regex(
    "INSTALL",
    r"ghcr\.io/emeraldsongold/rer:[0-9]+\.[0-9]+\.[0-9]+",
    f"ghcr.io/emeraldsongold/rer:{version}",
)
sync_regex(
    "docs/USAGE.md",
    r"`rer [0-9]+\.[0-9]+\.[0-9]+`",
    f"`rer {version}`",
)

# SPDX SBOM
spdx_rel = "deploy/docker/rer.spdx.json"
spdx_path = root / spdx_rel
spdx_text = spdx_path.read_text(encoding="utf-8")
spdx = json.loads(spdx_text)
spdx["name"] = f"rer-{version}"
spdx["documentNamespace"] = f"https://github.com/emeraldsongold/rer/spdx/{version}"
for pkg in spdx.get("packages", []):
    if pkg.get("name") == "rer":
        pkg["versionInfo"] = version
new_spdx = json.dumps(spdx, indent=2) + "\n"
if json.loads(new_spdx) != json.loads(spdx_text):
    if mode == "apply":
        spdx_path.write_text(new_spdx, encoding="utf-8")
    else:
        drifted.append(spdx_rel)

# Vulnerability scan snapshot metadata
scan_rel = "deploy/docker/vulnerability-scan.json"
scan_path = root / scan_rel
scan_text = scan_path.read_text(encoding="utf-8")
new_scan = re.sub(
    r"ghcr\.io/emeraldsongold/rer:[0-9]+\.[0-9]+\.[0-9]+",
    f"ghcr.io/emeraldsongold/rer:{version}",
    scan_text,
)
if new_scan != scan_text:
    if mode == "apply":
        scan_path.write_text(new_scan, encoding="utf-8")
    else:
        drifted.append(scan_rel)

if mode == "check":
    if drifted:
        print(f"Version drift detected (Cargo.toml is {version}):", file=sys.stderr)
        for d in sorted(set(drifted)):
            print(f"  - {d}", file=sys.stderr)
        sys.exit(1)
    print(f"All versioned files are in sync with Cargo.toml ({version}).")
else:
    print(f"Synced versioned files to {version}.")
PY
