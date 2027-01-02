#!/bin/sh
set -eu

REPO="h4-labs/blood-yara"
BIN="blood-yara"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${BLOOD_YARA_VERSION:-latest}"

[ "$(uname -s)" = "Linux" ] || { echo "$BIN: prebuilt binaries target Linux x86_64 and arm64. Build from source with Blood 0.0.30." >&2; exit 1; }
case "$(uname -m)" in
    x86_64|amd64) target="linux-x86_64" ;;
    aarch64|arm64) target="linux-arm64" ;;
    *) echo "$BIN: unsupported architecture '$(uname -m)'" >&2; exit 1 ;;
esac

tag="$VERSION"
[ "$tag" = "latest" ] && tag="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
[ -n "$tag" ] || { echo "$BIN: could not resolve release tag" >&2; exit 1; }

asset="${BIN}-${tag}-${target}.tar.gz"
base="https://github.com/$REPO/releases/download/${tag}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL "${base}/${asset}" -o "${tmp}/${asset}"
curl -fsSL "${base}/SHA256SUMS.txt" -o "${tmp}/SHA256SUMS.txt"
expected="$(grep " ${asset}\$" "${tmp}/SHA256SUMS.txt" | awk '{print $1}')"
actual="$(sha256sum "${tmp}/${asset}" | awk '{print $1}')"
[ -n "$expected" ] && [ "$expected" = "$actual" ] || { echo "$BIN: SHA-256 verification failed for ${asset}" >&2; exit 1; }

tar -xzf "${tmp}/${asset}" -C "$tmp"
mkdir -p "$INSTALL_DIR"
install -m 0755 "${tmp}/${BIN}" "${INSTALL_DIR}/${BIN}"
echo "Installed ${BIN} (${tag}) to ${INSTALL_DIR}/${BIN}"
