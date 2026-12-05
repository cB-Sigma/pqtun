#!/bin/sh
# Install pqtun from GitHub Releases.
#
#   curl -fsSL https://raw.githubusercontent.com/cB-Sigma/pqtun/main/install.sh | sh
#
# Settings, as environment variables:
#   PQTUN_VERSION      a release tag such as v0.1.0 (default: the latest release)
#   PQTUN_INSTALL_DIR  where to put the binary (default: /usr/local/bin)
#
# The archive is checked against the release's checksums.txt. If cosign is
# installed, checksums.txt itself is checked against the release workflow's
# signature first.
set -eu

repo="cB-Sigma/pqtun"
dir="${PQTUN_INSTALL_DIR:-/usr/local/bin}"
version="${PQTUN_VERSION:-}"

say() { printf 'pqtun install: %s\n' "$*" >&2; }
die() { say "$*"; exit 1; }

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in
  linux|darwin|freebsd) ;;
  *) die "no build for $os; download one from https://github.com/$repo/releases" ;;
esac

# Byte order, for MIPS: 1 on little-endian machines.
little_endian() { [ "$(printf 'I' | od -An -tx2 2>/dev/null | tr -d ' ')" = "0049" ]; }

machine=$(uname -m)
case "$machine" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  armv7*|armv8l) arch=armv7 ;;
  armv6*) arch=armv6 ;;
  i386|i486|i586|i686) arch=386 ;;
  riscv64) arch=riscv64 ;;
  mips64) if little_endian; then arch=mips64le_softfloat; else arch=mips64_softfloat; fi ;;
  mips) if little_endian; then arch=mipsle_softfloat; else arch=mips_softfloat; fi ;;
  *) die "no build for $machine; download one from https://github.com/$repo/releases" ;;
esac

name="pqtun_${os}_${arch}.tar.gz"
if [ -n "$version" ]; then
  base="https://github.com/$repo/releases/download/$version"
else
  base="https://github.com/$repo/releases/latest/download"
fi

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
else
  die "needs curl or wget"
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  die "needs sha256sum or shasum to check the download"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

say "downloading $name"
fetch "$base/$name" "$tmp/$name" || die "download failed: $base/$name"
fetch "$base/checksums.txt" "$tmp/checksums.txt" || die "download failed: $base/checksums.txt"

if command -v cosign >/dev/null 2>&1; then
  fetch "$base/checksums.txt.sigstore.json" "$tmp/checksums.txt.sigstore.json" || die "no signature for checksums.txt"
  cosign verify-blob "$tmp/checksums.txt" --bundle "$tmp/checksums.txt.sigstore.json" \
    --certificate-identity-regexp "^https://github.com/$repo/" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null 2>&1 \
    || die "checksums.txt is not signed by $repo's release workflow"
  say "checksums.txt signature verified"
else
  say "cosign not installed: checking the checksum only"
fi

want=$(awk -v n="$name" '$2 == n { print $1 }' "$tmp/checksums.txt")
[ -n "$want" ] || die "$name is not in checksums.txt"
[ "$(sha256 "$tmp/$name")" = "$want" ] || die "checksum mismatch for $name"

tar -xzf "$tmp/$name" -C "$tmp" pqtun
sudo=""
if [ ! -w "$dir" ] && [ "$(id -u)" != 0 ]; then
  command -v sudo >/dev/null 2>&1 || die "$dir is not writable; set PQTUN_INSTALL_DIR"
  sudo=sudo
fi
$sudo mkdir -p "$dir"
$sudo install -m 0755 "$tmp/pqtun" "$dir/pqtun"
say "installed $("$dir/pqtun" version) to $dir/pqtun"
say "next: pqtun keygen"
