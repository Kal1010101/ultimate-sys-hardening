#!/bin/bash
# Builds the .deb, .rpm, .apk and Arch package from this checkout into the given
# directory (default dist/). The version comes from lib/core.sh, so it cannot drift from the code.
#
# Signing is optional here so a pull request can build. Each key signs only
# when its variable names a key file:
#   PACKAGE_SIGNING_KEY  armored GPG private key (NFPM_PASSPHRASE if it has
#                        one): signs the .deb and .rpm, and writes a detached
#                        <package>.sig for the Arch package, which nfpm cannot sign.
#   APK_SIGNING_KEY      RSA private key in PEM: signs the .apk. Its public half
#                        is packaging/keys/ultimate-hardening-release.rsa.pub.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$REPO/dist}"

command -v nfpm >/dev/null 2>&1 || {
    echo "ERROR: nfpm not found. See https://nfpm.goreleaser.com/install/" >&2
    exit 1
}

VERSION=$(sed -n 's/^UH_VERSION="\([^"]*\)"/\1/p' "$REPO/lib/core.sh")
[[ -n "$VERSION" ]] || { echo "ERROR: UH_VERSION not found in lib/core.sh" >&2; exit 1; }
export VERSION
export PACKAGE_SIGNING_KEY="${PACKAGE_SIGNING_KEY:-}"
export APK_SIGNING_KEY="${APK_SIGNING_KEY:-}"

# pacman checks a detached signature named <package>.sig beside the package.
# A throwaway keyring keeps the key out of the runner's own GnuPG home.
sign_arch_package() {
    local package="$1" gnupg_home
    gnupg_home=$(mktemp -d)
    gpg --homedir "$gnupg_home" --batch --quiet --import "$PACKAGE_SIGNING_KEY"
    gpg --homedir "$gnupg_home" --batch --yes --pinentry-mode loopback \
        --passphrase-fd 3 --detach-sign --output "$package.sig" "$package" \
        3<<<"${NFPM_PASSPHRASE:-}"
    gpgconf --homedir "$gnupg_home" --kill gpg-agent 2>/dev/null || true
    rm -rf "$gnupg_home"
}

mkdir -p "$OUT_DIR"
cd "$REPO"
for format in deb rpm apk archlinux; do
    nfpm package --config packaging/nfpm.yaml --packager "$format" --target "$OUT_DIR/"
done

if [[ -n "$PACKAGE_SIGNING_KEY" ]]; then
    sign_arch_package "$OUT_DIR/ultimate-hardening-$VERSION-1-any.pkg.tar.zst"
fi
