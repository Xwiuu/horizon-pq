#!/usr/bin/env bash
# Package the v0.3.0 release assets from a clean checkout of the final commit.
#   scripts/package-release.sh OUT_DIR
# Builds both executables with --locked --release (separate target dirs), copies
# them with their release names, zips the skill, and writes BUILD-INFO.txt and
# SHA256SUMS. Nothing is signed; builds are not claimed to be reproducible.
set -euo pipefail
export TZ=UTC LC_ALL=C

CORE_VERSION=0.3.0 MCP_VERSION=0.2.0 SKILL_VERSION=0.1.0
[ $# -eq 1 ] || { echo "usage: $0 OUT_DIR" >&2; exit 2; }
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"

[ -z "$(git status --porcelain --untracked-files=all)" ] || { echo "refusing: working tree is not clean" >&2; exit 1; }
commit=$(git rev-parse HEAD)
mkdir -p "$1"
out=$(cd "$1" && pwd)
[ -z "$(ls -A "$out")" ] || { echo "refusing: $out is not empty" >&2; exit 1; }
work=$(mktemp -d "${TMPDIR:-/tmp}/hpq-package.XXXXXX")
trap 'rm -rf "$work"' EXIT

core_name=horizon-pq-v$CORE_VERSION-linux-x86_64
mcp_name=horizon-pq-mcp-v$MCP_VERSION-linux-x86_64
skill_name=horizon-pq-skill-v$SKILL_VERSION.zip

# Both versions in the sources must match the release names.
grep -qx "version = \"$CORE_VERSION\"" Cargo.toml || { echo "Cargo.toml is not $CORE_VERSION" >&2; exit 1; }
grep -qx "version = \"$MCP_VERSION\"" integrations/mcp/Cargo.toml || { echo "adapter is not $MCP_VERSION" >&2; exit 1; }

# Keep build-host paths out of the executables. A pre-set RUSTFLAGS would be
# silently replaced or merged, so refuse it instead of hiding a surprise.
if [ -n "${RUSTFLAGS:-}" ] || [ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
    echo "refusing: RUSTFLAGS or CARGO_ENCODED_RUSTFLAGS is already set" >&2
    exit 1
fi
cargo_home=${CARGO_HOME:-$HOME/.cargo}
sysroot=$(rustc --print sysroot)
export RUSTFLAGS="--remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rustc-sysroot --remap-path-prefix=$repo=/src --remap-path-prefix=$work=/build"

CARGO_TARGET_DIR="$work/core-target" cargo build --locked --release
(cd integrations/mcp && CARGO_TARGET_DIR="$work/mcp-target" cargo build --locked --release)
install -m 0755 "$work/core-target/release/horizon-pq" "$out/$core_name"
install -m 0755 "$work/mcp-target/release/horizon-pq-mcp" "$out/$mcp_name"
[ "$("$out/$core_name" --version)" = "horizon-pq $CORE_VERSION" ] || { echo "core --version mismatch" >&2; exit 1; }
[ "$("$out/$mcp_name" --version)" = "horizon-pq-mcp $MCP_VERSION" ] || { echo "adapter --version mismatch" >&2; exit 1; }

# Self-check: no build-host path may remain in either executable.
user=$(id -un)
for bin in "$out/$core_name" "$out/$mcp_name"; do
    for needle in "$HOME" "$repo" "$work" "$cargo_home" "$sysroot" "/home/$user"; do
        [ -n "$needle" ] && [ "$needle" != / ] || continue
        if grep -a -q -F -- "$needle" "$bin"; then
            echo "path self-check failed: $needle found in $(basename "$bin")" >&2
            exit 1
        fi
    done
done

# Skill: only SKILL.md and references/*, sorted, fixed timestamps, no extra attributes.
mkdir "$work/zip"
stamp=$(git show -s --format=%cd --date=format:%Y%m%d%H%M.%S HEAD)
git ls-files -z skills/horizon-pq | sort -z | while IFS= read -r -d '' f; do
    case $f in
        skills/horizon-pq/SKILL.md | skills/horizon-pq/references/*) ;;
        *) echo "unexpected skill file: $f" >&2; exit 1 ;;
    esac
    mkdir -p "$work/zip/$(dirname "${f#skills/}")"
    cp "$f" "$work/zip/${f#skills/}"
done
find "$work/zip" -type d -exec chmod 0755 {} +
find "$work/zip" -type f -exec chmod 0644 {} +
find "$work/zip" -exec touch -t "$stamp" {} +
(cd "$work/zip" && find horizon-pq -type f | sort | zip -X -q "$out/$skill_name" -@)

cp LICENSE "$out/LICENSE"
cp docs/releases/v0.3.0.md "$out/RELEASE_NOTES.md"

glibc_max() {
    objdump -T "$1" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1
}
{
    echo "commit=$commit"
    echo "tree=$(git rev-parse 'HEAD^{tree}')"
    echo "rustc=$(rustc --version)"
    echo "cargo=$(cargo --version)"
    echo "provider=$(openssl version 2>/dev/null || echo 'openssl not found')"
    echo "build=cargo build --locked --release (core at the repository root, adapter in integrations/mcp, separate target directories)"
    echo "glibc-required-core=$(glibc_max "$out/$core_name") (maximum symbol version referenced)"
    echo "glibc-required-mcp=$(glibc_max "$out/$mcp_name") (maximum symbol version referenced)"
    echo "path-remap=cargo-home,source,build dirs remapped; self-check passed"
    echo "build-date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "host=$(uname -srm); $(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}")"
    echo "platform=linux x86_64 (not signed, not a reproducible build)"
} > "$out/BUILD-INFO.txt"

chmod 0644 "$out/$skill_name" "$out/LICENSE" "$out/RELEASE_NOTES.md" "$out/BUILD-INFO.txt"
(cd "$out" && sha256sum "$core_name" "$mcp_name" "$skill_name" LICENSE RELEASE_NOTES.md BUILD-INFO.txt > SHA256SUMS)
chmod 0644 "$out/SHA256SUMS"
echo "packaged $commit into $out"
