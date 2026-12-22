# Installation

This repository is the free tier. Pro and Enterprise (both coming soon) are separate products —
see [PRICING.md](https://Kal1010101.github.io/ultimate-sys-hardening/#pricing).

## Quick install

```bash
git clone --branch v2.10.0 https://github.com/Kal1010101/ultimate-sys-hardening.git
cd ultimate-sys-hardening
sudo ./scripts/install.sh
```

That copies `lib/` and `src/` to `/opt/ultimate-hardening`, links
`ultimate-harden` into `/usr/local/bin`, and then **verifies the installed
command actually runs** before reporting success. If verification fails it
tells you so rather than leaving a broken command on your PATH.

## Packages

Releases after 2.4.6 attach `.deb`, `.rpm`, `.apk` and Arch packages to the
[Releases page](https://github.com/Kal1010101/ultimate-sys-hardening/releases). They
install to `/usr/share/ultimate-hardening` with `ultimate-harden` in `/usr/bin`.
Installing only places files: it applies no hardening, and removing the package
leaves your backups in place, so run `--revert` first if you want the changes
undone.

Every release lists the packages' checksums in `SHA256SUMS`; check it before
installing (the README shows how). Releases up to 2.9.3 have no signed
packages: install their `.apk` with `apk add --allow-untrusted`.

Later releases sign the `.apk`. Trust the release key once, from the release
you are installing, and apk checks the signature on every install:

```sh
V=<version>
wget -O /etc/apk/keys/ultimate-hardening-release.rsa.pub \
  "https://raw.githubusercontent.com/Kal1010101/ultimate-sys-hardening/v$V/packaging/keys/ultimate-hardening-release.rsa.pub"
apk add "./ultimate-hardening_${V}_noarch.apk"
```

The key's SHA-256 is
`ce49b6db69faf5b5cced4da92e9886fded2df5e432def460aa383215b3654bee`
(`sha256sum /etc/apk/keys/ultimate-hardening-release.rsa.pub`).

The `.deb`, `.rpm` and Arch packages are signed with the release GPG key,
`packaging/keys/ultimate-hardening-release.asc`. Its fingerprint is
`CB6A D912 2D86 FB53 2DFA  4F9F F65D 4863 A0CE E8B8`. Check it after
downloading (`gpg --show-keys ultimate-hardening-release.asc`), then:

```bash
# RHEL family: trust the key, then rpm and dnf check every install
sudo rpm --import ultimate-hardening-release.asc
rpm -K "ultimate-hardening-${V}-1.noarch.rpm"    # "digests signatures OK"

# Arch: download the .sig beside the package; pacman -U then checks it
sudo pacman-key --add ultimate-hardening-release.asc
sudo pacman-key --lsign-key CB6AD9122D86FB532DFA4F9FF65D4863A0CEE8B8
sudo pacman -U "ultimate-hardening-${V}-1-any.pkg.tar.zst"
```

apt does not check the signature inside a `.deb` (`_gpgorigin`); use the
`SHA256SUMS` check for it.

## Run it

```bash
sudo ultimate-harden                          # interactive menu
sudo ultimate-harden --dry-run --auto-mode    # preview everything, change nothing
sudo ultimate-harden --check-only             # score the system, change nothing
sudo ultimate-harden --revert                 # undo the most recent run
```

Start with `--dry-run`. It prints every change it would make and writes
nothing.

## Running without installing

The installer is optional — the script runs from a checkout as-is:

```bash
git clone --branch v2.10.0 https://github.com/Kal1010101/ultimate-sys-hardening.git
cd ultimate-sys-hardening
chmod +x src/free/ultimate_hardening.sh
sudo ./src/free/ultimate_hardening.sh --dry-run --auto-mode
```

## Manual installation

If you would rather not use the installer, the only real requirement is that
`lib/` sits where the script can find it. The script looks, in order, at:

```
<script>/../../lib          # i.e. /opt/ultimate-hardening/lib for the layout below
<script>/../lib
<script>/lib
/usr/local/share/ultimate-hardening/lib
/usr/share/ultimate-hardening/lib
```

So a working manual install is:

```bash
sudo mkdir -p /opt/ultimate-hardening
sudo cp -r lib src /opt/ultimate-hardening/
sudo chmod +x /opt/ultimate-hardening/src/free/ultimate_hardening.sh
sudo ln -s /opt/ultimate-hardening/src/free/ultimate_hardening.sh \
           /usr/local/bin/ultimate-harden

sudo ultimate-harden --version    # confirm it works before relying on it
```

**`lib/` is not optional.** Copying `src/` alone produces a command that exits
with "Could not locate lib/" on every invocation. Symlinking the script onto
your PATH is fine — it resolves the link before searching.

## Uninstall

```bash
sudo ./scripts/uninstall.sh
```

This removes the installed files. It does **not** revert hardening changes —
run `sudo ultimate-harden --revert` first if that is what you want, while the
command still exists.

## Configuration files

The free tier takes its options from command-line flags; it has no config
file. `--config` is a Pro/Enterprise flag, and the example config that used
to live here moved to the commercial repository with it.
