# Changelog

All notable changes to Ultimate Hardening (free tier) are documented here.
The format is loosely based on [Keep a Changelog](https://keepachangelog.com),
and the project follows [Semantic Versioning](https://semver.org).

## [Unreleased]

## [2.10.0] — 2026-12-22

### Changed
- The site's quick start shows the checksum-checked `.deb` install, as the
  README does, and has a "Download a package" button that opens the latest
  release. Its terminal is as wide as the page's content.
- Omarchy is detected as Arch by its own ID (`ID=omarchy`). It was already
  detected through `ID_LIKE=arch`, but a release without that line would
  have fallen back to Debian.

### Added
- The `.apk` is signed. Add `packaging/keys/ultimate-hardening-release.rsa.pub`
  to `/etc/apk/keys` once, and `apk add` checks every release package without
  `--allow-untrusted`.
- The `.deb`, `.rpm` and Arch packages are signed with a release GPG key
  (`packaging/keys/ultimate-hardening-release.asc`, fingerprint
  `CB6AD9122D86FB532DFA4F9FF65D4863A0CEE8B8`). The Arch package gets a
  detached `.sig`, since nfpm cannot sign it.
- The README has an Omarchy section: which modules behave differently there,
  and the settings that keep printing, Bluetooth and USB storage working.

### Fixed
- docs/installation.md implied the `.deb` and `.rpm` were signed. No release
  so far has had a signed package; it now says so.

## [2.9.3] — 2026-12-14

### Fixed
- The module 9 (SUID) menu tag stayed `[disable]` on a host where only
  safe-listed SUID binaries were left, so the module stripped nothing and
  selecting it again applied instead of reverting. This happened after an
  earlier version had stripped files such as `chage` with no record of their
  original modes. The tag now reads `[enable ]` when the module's inventory
  shows no file outside the safe list still has SUID.

## [2.9.2] — 2026-12-13

### Fixed
- Module 9 (SUID) stripped `unix_chkpwd` on Arch and Fedora 42+, where it
  lives in `/usr/bin`, so a lock screen could no longer accept the user's
  password. The safe list now has the `/usr/bin` paths of `unix_chkpwd` and
  `pam_timestamp_check`, and Arch's paths of `dbus-daemon-launch-helper` and
  `ssh-keysign`. Applying module 9 gives the SUID bit back to a safe-listed
  file that an earlier version stripped.
- Applying module 9 a second time recorded the already-stripped modes as the
  originals, so the menu tag read `[disable]` and a revert restored nothing.
  The new inventory now keeps the original mode from the earlier one, and
  `--revert-suid` also looks in older inventories for files the newest one
  recorded as stripped.

### Changed
- CI tests Fedora 42 as well as Fedora 40.

## [2.9.1] — 2026-12-12

### Added
- Module 12 asks before turning off printing (CUPS and its socket) or
  Bluetooth, when they are running. `UH_KEEP_PRINTING` and
  `UH_KEEP_BLUETOOTH` (`true`/`false`) answer without a prompt. In
  `--auto-mode` with neither set, both are turned off as before. A service
  kept on does not hold the menu tag at `[disable]`, and reverting module 12
  makes the next run ask again.

### Fixed
- Menu tags on Arch: modules 9, 11, 12 and 20 could run and still show
  `[disable]`, so selecting them again applied instead of reverting.
  - Module 20 (compiler): the check read the `cc` symlink's mode, not the
    compiler's.
  - Module 9 (SUID): without `UH_SUID_SCAN=1` the tag was always `[disable]`.
    It now comes from the module's own SUID inventory.
  - Module 11 (rkhunter): Arch's package schedules no scan, so "daily scan
    enabled" was not true. Where the package ships no schedule, the module now
    adds a daily systemd timer, and reverting module 11 removes it.
  - Module 12 (services): socket-activated services such as CUPS and Avahi
    restarted after being stopped. Their `.socket` and `.path` units are now
    stopped and disabled too, and reverting module 12 turns them back on.
- Module 13 (AppArmor / SELinux) shows `[  N/A  ]` on hosts with neither
  framework's tools, where it can do nothing.

## [2.9.0] — 2026-12-11

### Added
- Hardening guides for Vaultwarden, Immich and Mastodon in `docs/guides/`,
  with settings tested in a lab VM.

### Changed
- The `cis` profile is now called `strict`, and `--cis-only` is now
  `--check-only`. The old names still work and print the new one: `--profile
  cis`, `UH_PROFILE=cis`, a host recorded as cis by an earlier release, and
  `--cis-only` all run as before. The menu tag is `[strict ]`.
- The score line is now `Score: N%` (was `CIS Score: N%`). Scripts that grep
  the old line need updating; the README, the Packer example and the Ansible
  role use the new one. `--json` and `--sarif` are unchanged.
- Ansible role: `uh_mode: check` replaces `uh_mode: cis`, and the results
  fact is `uh_checks`. The old mode and the old `uh_cis` fact still work.
- Comments and the files the modules write cite DISA STIG IDs or a one-line
  reason instead of CIS recommendation numbers. Existing hosts keep their
  current files until the module runs again; nothing about the settings
  changes.

### Fixed
- Module 16 (GRUB password): the `--unrestricted` edit to
  `/etc/grub.d/10_linux` from 2.8.3 did nothing on Alpine, because busybox
  sed lacks the GNU range it used. It now uses awk and keeps the file
  executable.

## [2.8.3] — 2026-12-03

### Fixed
- Module 16 (GRUB password) no longer makes every boot wait for the
  password. GRUB asks for it before any entry not marked `--unrestricted`,
  and Debian/Ubuntu's `/etc/grub.d/10_linux` marks none, so an unattended
  reboot (a VPS after a kernel update) stayed at the prompt. The module now
  adds `--unrestricted` to that file's `CLASS`, backed up for revert. Editing
  entries and the GRUB shell still need the password. Reported by @btafoya.
- Module 3 (firewall) opens the port sshd listens on (`sshd -T`), not 22, on
  ufw, firewalld and nftables. With sshd on another port, enabling the
  default-deny firewall locked SSH out. Reported by @btafoya.

## [2.8.2] — 2026-12-03

### Security
- "640 or stricter" (and the other account-file mode checks) now means no
  permission bit beyond the wanted mode. It compared modes as plain numbers,
  so 604 (world-readable AND world-writable) passed because 604 < 640.
  Reported by @btafoya.
- The account-file compliance checks (`/etc/passwd`, `/etc/shadow`,
  `/etc/group`, `/etc/gshadow`) now require `root:root` ownership (or
  `root:shadow` for shadow and gshadow, as on Debian and Ubuntu). A 640
  `/etc/shadow` owned by an ordinary user used to pass; it now fails and
  the detail names the wrong owner. Reported by @btafoya.

### Fixed
- The SSH compliance checks score what sshd enforces (`sshd -T`: first
  value wins, `Include` drop-ins count) instead of the last matching line of
  `/etc/ssh/sshd_config`. Where sshd cannot report, the file is read and its
  first match is used. Reported by @btafoya.
- Paired negative tests for the CIS compliance checks (sysctl, MAC,
  services, partitions, `/tmp` mount options, firewall, module blacklist,
  password max age, lost audit events, missing `sshd_config`, file modes,
  file ownership). Each check is now fed both a passing input and a
  failing input, and both outcomes are asserted — the earlier suite only
  proved the checks ran without errors.

### Changed
- The profile screen shows each profile as a card that says who it is for
  and what it changes, in plain words rather than module numbers and umask
  values. When this host was hardened before, Enter keeps the profile used
  last time. 1, 2 and Q are unchanged, so scripts that answer the menu on
  stdin still work.
- The site's replay demo (docs/demo.html) is re-recorded with 2.8.0 and
  opens on the profile screen, as the tool does. It was recorded with the
  cis profile; choosing Modern explains that it differs only in modules 8,
  20 and 22. P goes back to the profile screen and Q quits from there.
  capture-demo.sh and build-demo.sh follow the new screen order.
- The site's "See it" section and the README's screenshot row start with
  the profile screen, generated from the code like the other screens
  (docs/build-terminals.sh, docs/build-readme-shots.sh). The README's
  compliance screenshot description gives the current score, 89% (25 of
  28).

## [2.8.1] — 2026-11-29

### Security
- Backup directories are now created with `umask 077` in a subshell so
  `BACKUP_DIR` and `BACKUP_GENESIS_DIR` are never briefly world-readable
  between `mkdir` and `chmod 700`, regardless of the host's ambient umask.
  (`lib/core.sh` — `create_backup_dir()` and `backup_file_for_rewrite()`)
- The installer now enforces root-only ownership after copying: `chown -R
  root:root` and `chmod -R go-w` run after the copy block, closing the
  window where a checkout cloned under a group-writable path could leave
  `lib/` writable after install. (`scripts/install.sh`)
- All three tier entry scripts now abort before sourcing `lib/` if any file
  in the library directory is writable by non-root, closing the window
  between locating `lib/` and the post-source `check_lib_trust()` call.
  The check now passes `stat -L` so symlinked `lib/` directories are
  judged by their target's permissions rather than the symlink's own
  `lrwxrwxrwx` mode (position 9 of which is always `w`, causing a false
  abort on every root invocation when `lib/` is a symlink). `--help`,
  `-h`, and `--version` skip the check: they print output and exit without
  performing privileged operations, so the check provides no security
  value for them and previously blocked those flags on symlinked
  installations. (`src/free/ultimate_hardening.sh`; pro and enterprise in
  the commercial repo)
- `run_module()` now warns when a module fails after a backup was started,
  pointing to `--revert-genesis` to avoid restoring a partial backup.
  (`lib/modules.sh`)
- Temp files in `remove_line()` and `set_config()` are now created with
  `umask 077`, preventing config scratch files from being briefly
  world-readable in `/tmp`. (`lib/core.sh`)
- The installer uses `cp -rP` instead of `cp -r`, preventing a malicious
  symlink in the source checkout from copying files from outside the repo
  into the install directory. (`scripts/install.sh`)
- The uninstaller's crontab cleanup now skips comment lines and matches the
  binary name rather than the substring `ultimate-hardening`, preventing
  accidental removal of unrelated crontab entries that mention the tool in
  a comment. (`scripts/uninstall.sh`)

## [2.8.0] — 2026-11-26

### Added
- Two hardening profiles, chosen on a new first screen: **cis** (CIS
  Benchmark defaults, as before) and **modern** (shared/multi-user servers,
  NIST SP 800-63B-4 password guidance). They differ in modules 8, 20 and 22
  only. Modern sets no forced password expiry and reports the age check as
  `waived`, leaves module 20 out of "apply all", and sets umask 007, falling
  back to 027 where users share a primary group. A primary group counts as
  shared when another account of any UID uses it (a `useradd -r -g alice`
  service account too), when it lists any member besides its own user (for
  example `www-data` added to read a home directory), or when another group
  has the same GID. It also falls back when accounts come from
  a directory service (an LDAP, NIS or winbind source in nsswitch.conf, `sss`
  with an SSSD domain configured, or +/- lines in passwd or group): those
  users' groups are not in the local files and are often shared, such as
  AD's Domain Users.
- `--profile modern|cis` and `UH_PROFILE` for runs without a menu. Without
  either, a run uses the profile last applied on the host, else cis, so
  existing automation is unchanged.
- `UH_SHARED_DIRS` (modern): turns listed directories into group workspaces
  (setgid 2770 and default ACLs). Module 22's revert and the full revert put
  each directory's mode and ACLs back. Both work from inside the directory
  and revert touches only the very directory that was recorded (same inode
  and owner), so a symlink swapped in by a user cannot redirect them.
- The menu tags a module applied with the other profile `[modern ]` or
  `[cis    ]`; `--json` gains a `profile` field; the score footer names the
  profile and counts waived checks.

- Module 6 leaves IP forwarding as it is on hosts that route traffic:
  container hosts and Kubernetes nodes (dockerd, containerd, podman, crio,
  kubelet, k3s, rke2, lxd, incusd installed), WireGuard or tun interfaces, or
  a sysctl file (or ufw's) that turns forwarding on. The log says why, an
  interactive run asks first (Enter keeps it), and the CIS check reports kept
  forwarding as waived with the reason. `UH_KEEP_FORWARDING=auto|yes|no`.
- Module 6 leaves out any key that a Kubernetes sysctl file also sets
  (RKE2's `60-rke2-cis.conf`, the hardening guides' `90-kubelet.conf`), so
  kubelet's protect-kernel-defaults check is never overridden, and warns when
  RKE2's CIS profile is configured without its sysctl file. RKE2's documented
  CIS values do not overlap with module 6 today.
- CIS checks for /tmp's mount options (nodev, nosuid, noexec; CIS 1.1.2.1.x)
  when /tmp is its own mount. They are reported, not fixed: no module changes
  mount options. On a container or Kubernetes host a missing noexec is waived
  with the reason, since container tools run programs from /tmp. Scores can
  drop on hosts whose /tmp lacks these options. The options are read from
  `/proc/self/mountinfo`, where the mount point is its own field, so a
  user's FUSE mount named like a hardened /tmp cannot make the checks pass.
- Audit load: module 7 sets the kernel audit buffer to 32768 events on
  container or Kubernetes hosts (8192, the CIS value, elsewhere; override
  with `UH_AUDIT_BACKLOG`), since container starts and volume mounts fire
  the mounts and setuid/setgid rules in bursts. A new CIS check, "No audit
  events lost", reads `auditctl -s` as root and names the fix when the
  kernel has dropped events. Every CIS audit rule stays.

### Changed
- The interactive run opens on the profile screen, then the OS menu (first
  pass only), then the hardening menu. Q in the hardening menu is replaced by
  P, back to the profile screen; Q there quits. Ctrl-C still quits anywhere.
- A CIS check's label and detail are kept to one line: newlines and carriage
  returns become spaces when the result is recorded, so exports that read
  results line by line (Enterprise's evidence pack from the state database)
  cannot be given a forged extra row.

## [2.7.0] — 2026-11-24

### Added
- Module 23, Base system: `/dev/shm` mounted nodev,nosuid,noexec (CIS
  1.1.2.2.x; the fstab line is checked with `findmnt --verify` first), time
  sync turned on where nothing syncs time (systemd-timesyncd, else chrony),
  and sudo `use_pty` and `logfile` (CIS 5.2.2, 5.2.3) in a drop-in that
  `visudo` must accept, only where sudoers reads `/etc/sudoers.d`. Its own
  revert and the full revert put fstab and the mount options back, return
  the time daemon to its earlier state and remove the drop-in. The menu's
  "apply all" entries move to 24 and 25.
- `--verify`: a health check after hardening (sshd running and listening,
  no newly failed systemd unit, firewall loaded where expected). Exit
  status 20 when it finds a problem.
- Module 2 writes an allowlist of ciphers, key exchange, MACs and host key
  algorithms (CIS 5.1.x), limited to what the installed OpenSSH supports, so
  post-quantum key exchange is used where OpenSSH has it. Hosts with
  crypto-policies (RHEL, Fedora) keep the system policy.
- Module 4: repeat bans grow longer (fail2ban 0.11 and later, up to a week),
  a recidive jail, and nginx, Apache and Postfix jails where those are
  installed with a log to read. `fail2ban-client -t` must accept the jails,
  or the module keeps the SSH jail alone.
- Module 6: 9 more sysctl parameters (36 in all), each with its CIS or STIG
  source in the file. IPv6 router adverts are left on where the host gets its
  IPv6 address from them.
- Module 7: the CIS 6.3.3 audit rule groups, for 32- and 64-bit syscalls,
  each syscall checked against the kernel's table so `auditctl` loads the
  whole file. Privileged-program rules cover root-owned setuid and setgid
  files with plain names only, so a file a user names to look like rule
  options cannot stop the rest loading. `UH_AUDIT_IMMUTABLE=true` locks the
  rules until reboot.
- Module 19: ATM, CAN and FireWire are blacklisted (STIG), Bluetooth too with
  `UH_BLACKLIST_BLUETOOTH=true`.

### Changed
- Module 8 sets the password maximum age to 365 days instead of 90, and the
  `--cis-only` check now passes at 365 days or fewer, as in current CIS
  Benchmarks. Short forced rotation leads to weaker, predictable passwords,
  and NIST SP 800-63B advises against periodic changes. The check's JSON
  and SARIF id changes from `password-max-age-is-90-days-or-fewer` to
  `password-max-age-is-365-days-or-fewer`; update any waiver or filter that
  names the old id. `login.defs` only applies to accounts created later, so
  existing accounts keep their expiry until changed with `chage`.
- CI now runs a PR risk check on every pull request
  (`scripts/pr-risk-check.sh`). It marks the parts a reviewer must read
  closely, such as changes to CI, packaging, install and update code, binary
  files, symlinks, new executables, encoded blobs, network calls and
  eval/exec, and it fails on hidden or bidirectional Unicode. The script is
  taken from `main`, so a PR cannot change the check that checks it.
- CI now audits the workflow files with zizmor. Its findings are fixed: no
  checkout leaves the git token on disk (`persist-credentials: false`), and
  the release build no longer uses the Go cache.
- `--cis-only`, `--json` and `--sarif` run without root. A check that needs
  root to see its answer (SSH settings where `sshd_config` is root-only, as
  on Fedora and RHEL; a firewall loaded without a running service; AppArmor's
  enforcing profiles) is reported as not checked instead of failed, and is
  left out of the score. JSON gives each check a `not_checked` status and a
  `not_checked` count; SARIF lists those checks as notes. A normal user's run
  log goes to `~/.local/state/ultimate-hardening/`. Every other mode,
  `--dry-run` included, still needs root.
- The site's interactive replay (`docs/demo.html`) was re-recorded on a
  Debian 12 VM with the 23-module menu, apply-all on 24 and 25. Every line
  of the platform screen can now be clicked: Debian plays the recording,
  the same as auto-detect, and the others say only the Debian run is
  recorded.

### Fixed
- On Debian and Ubuntu with ufw, module 6's `log_martians = 1` (CIS 3.3.4)
  was undone at every reboot: ufw loads its own sysctl file
  (`/etc/ufw/sysctl.conf`) when it starts, after the system's sysctl files,
  and that file sets `log_martians=0`. Modules 6 and 3 now set any value
  there that disagrees with module 6 to module 6's value, and revert puts
  the file back.
- Module 16 (GRUB password) skipped every Fedora, RHEL and openSUSE host
  with "no GRUB on this system". It looked only for `grub-mkpasswd-pbkdf2`,
  and those distributions name the tool `grub2-mkpasswd-pbkdf2`. Both names
  are now found.
- Full revert to the original state refused with "No backup matches
  'genesis'" when module 3 on firewalld was the only change (Rocky 9), and
  the drop zone stayed. Module 3 now also backs up `firewalld.conf` and the
  zone files in `/etc/firewalld/zones`. When the revert keeps the live zone
  to avoid locking SSH out, the restored `firewalld.conf` is set back to that
  zone too, so a reload or reboot does not switch zones later.
- A restore point picked in the interactive `--revert` chooser now stays in
  `UH_REVERT_TARGET`, so the Pro and Enterprise revert step can tell a
  point-in-time revert from a revert to the original state. A cancel in the
  chooser sets `UH_REVERT_CANCELLED=true`, so that step does nothing either.
- A full revert to a chosen earlier backup restored no file that the
  original (genesis) backup also held, which is almost every file, and
  reported "Reverted 0 files". It now restores every file in the chosen
  backup.
- A run that finds a file unchanged since an earlier backup takes no new copy,
  so a revert to that run left the file as it was. The run now records which
  backup holds the copy (`unchanged_files.txt`), and the revert restores the
  file from there. When that earlier backup is pruned, the file is first
  copied into the run that points at it.

## [2.6.4] — 2026-11-17

### Added
- The update check (menu `U`, `--check-update`) now also reads this
  project's published GitHub security advisories and warns when the running
  version is affected, with the advisory, its severity, the fixed version and
  a link. It still runs only when you ask for it; it now makes two requests
  to the public GitHub API instead of one.

### Fixed
- The run log is now opened after the library resets `PATH`. A caller whose
  `PATH` lacked `dirname` or `readlink` (a stripped cron or test environment)
  got "Refusing to run: the run log ... was replaced" with an empty path
  instead of a log.

## [2.6.3] — 2026-11-17

### Security
- The run log can no longer be redirected through a symlink, on versions up
  to 2.6.2. Where someone other than root can write to `/var/log` (Ubuntu's
  syslog group), a link planted at the log's predictable name, or swapped in
  during a run, made root append its output to a file of their choosing.
  Update to 2.6.3. The log is now created exclusively, or under a fresh random
  name next to it with a warning, and every write goes to the file the run
  opened, whatever happens to its name.
  Advisory: [GHSA-x3vq-fxmf-vjh3](https://github.com/Kal1010101/ultimate-sys-hardening/security/advisories/GHSA-x3vq-fxmf-vjh3).

## [2.6.2] — 2026-11-17

### Security
- Reverting module 20 (compiler restriction), on versions 2.3.0 to 2.6.1,
  could leave the real compiler binaries world-writable (mode 777), letting
  any local user replace gcc before root's next build. Update to 2.6.2. The
  module recorded symlinks such as `/usr/bin/cc` with the link's own mode. It
  now records the real binary, and the revert never restores group or other
  write, including from inventories written by earlier versions. A host that
  already reverted needs `chmod go-w` on its compilers and a package check;
  the advisory has the commands.
  Advisory: [GHSA-wff7-cm5c-jw75](https://github.com/Kal1010101/ultimate-sys-hardening/security/advisories/GHSA-wff7-cm5c-jw75).

### Fixed
- On macOS the tool crashed at once ("unbound variable" in `lib/menu.sh`):
  macOS ships bash 3.2 as `/bin/bash` and the library needs bash 4. The script
  now restarts itself under a newer bash when one is installed (Homebrew's),
  and otherwise stops and says to run `brew install bash`.
- On macOS, runs that would apply hardening now stop before changing anything
  and say that macOS is read-only for now. Most modules write Linux
  configuration (sysctl.d, auditd, AppArmor, GRUB, modprobe) that does nothing
  useful there. The read-only checks and `--dry-run` work as before.
- A revert that finds nothing to revert now returns to the menu instead of
  ending the program. On a host the tool had not hardened, menu choices R
  (full revert), S (SUID/SGID), 9, 12 and 20 (module reverts), and the Pro and
  Enterprise revert menu, printed their error and exited to the shell.
- The full-revert error no longer tells free-tier users to run
  `--list-backups`, an option only Pro and Enterprise accept. It now lists the
  available restore points itself.

### Changed
- Dependabot now opens one grouped pull request a week for GitHub Actions
  updates, keeping the SHA pins in `.github/workflows/` current.
- The Ansible role tests (`tests/ansible/run.sh`) now run in CI on every
  push and pull request, and weekly to catch a new ansible-core release
  breaking the role.
- ShellCheck now also lints `tests/ansible/run.sh`, which the helper-script
  globs had missed.
- CodeQL now analyses the GitHub Actions workflows on every push, pull
  request and weekly. CodeQL cannot read Bash; ShellCheck still covers the
  scripts.
- CI now runs on a real macOS machine (`.github/workflows/macos.yml`): the
  read-only checks, the dry run, the bash 3.2 restart, and that applying is
  refused.
- `tests/run.sh` now saves each failed case's full output to
  `tests/results/`, and prints its exit code and last lines when the case
  died before any assertion, so a crash or timeout is no longer a bare FAIL.

### Documentation
- README, site and comparison page now say plainly that on macOS the tool
  runs the read-only checks and dry run only, and needs bash 4 (`brew install
  bash`), instead of "detected and adapted".
- The project earned the OpenSSF Best Practices "passing" badge; the README
  and the site show it.
- The site has an interactive replay (`docs/demo.html`): click through the
  real menu and see what each choice printed in `--dry-run` on a fresh
  Debian 12 VM. `docs/capture-demo.sh` records it and `docs/build-demo.sh`
  builds the page.
- The README demo GIF was re-recorded on a Debian 12 VM with 2.6.1.
- The README's local ShellCheck command now includes `tests/ansible/*.sh`,
  matching CI.

## [2.6.1] — 2026-11-15

### Fixed
- `--dry-run` no longer says "System packages updated" for module 1 or counts
  it as a fix, so a preview that changes nothing now ends with
  "0 fixes applied".
- `--check-update` died silently with exit 141 when GitHub's release response
  was larger than a pipe buffer (64 KB): `echo` was killed by SIGPIPE once
  `grep -m1` had its match, and `set -o pipefail` ended the run. It now
  searches the saved response directly.
- Reading AIDE's database path and an `--aide-verify` fingerprint file no
  longer depends on `sed` finishing before `head` exits.
- Ansible role: `uh_install_method: git` failed on every run after the first
  (ansible-core 2.19's git module cannot update a shallow tag checkout). The
  role now makes a full clone, about 11 MB.

### Changed
- The test that keeps `cmd | grep -q` out of the code now also catches
  pipes into `head`, `grep -m` and `awk … exit` that do not handle their
  status, the same SIGPIPE-under-`pipefail` bug class.
- OpenSSF Scorecard runs on every push to main and weekly, publishing its
  results to the Security tab and the public Scorecard API.

### Security
- Ansible role: `uh_settings` accepts only `UH_*` keys. It becomes the
  environment of the tool, which runs as root, so a key such as `BASH_ENV`
  or `LD_PRELOAD` could run code as root.
- Ansible role: `uh_package_sha256` pins the package's hash in your own
  playbook, checked instead of the release's `SHA256SUMS`, so a release whose
  package and checksums were both replaced is caught. `uh_git_commit` does
  the same for a git install: the role stops if the release tag does not
  point at that commit.
- Ansible role: saved compliance reports are mode 0600 instead of 0644; they
  list each host's failed checks.

### Documentation
- `docs/comparison.md` compares the tool with Lynis, OpenSCAP and
  ComplianceAsCode, ansible-lockdown and dev-sec, says when to pick one of
  those instead, and how to use them together. The README links it.
- The README opens with a demo of a preview, an apply and a revert, recorded
  in a Debian 12 container.
- The README says how to upgrade from 2.5.0 or earlier, and mentions the KVM
  virtual machine round trips run before a release.

## [2.6.0] — 2026-11-14

### Added
- `--json` and `--sarif` print the compliance results as JSON or SARIF 2.1.0
  on stdout, with everything else on stderr, for scripts, CI and code
  scanning. JSON gives the score and, per check, an id, title, result,
  detail, owning module and suggested fix; SARIF lists each failed check as a
  result with the file it concerns.
- `UH_SKIP_SETTINGS` leaves single settings alone (sshd keywords, login.defs
  keys, sysctl keys; shell patterns work) instead of skipping their whole
  module. Skipped settings are named in the output and counted by
  `--dry-run`, and revert does not record them.
- An Ansible role in `ansible/`: installs the release package after checking
  it against `SHA256SUMS`, then previews, applies or scores the hardening and
  can save each host's results as JSON. It defaults to a dry run, `--check`
  runs the tool's dry run, and `tests/ansible/run.sh` tests it in containers.
- `--dry-run` for module 17 (Docker) now says what a real run would do on
  this host: whether userns-remap would be turned on, and whether Docker
  would be restarted or left alone so running containers keep going.

### Changed
- Module 17 warns when two or more running containers share Docker's default
  bridge network, since turning off inter-container traffic stops them
  reaching each other there.
- The README's Quick start begins with a throwaway-container demo and the
  checksum-verified package install. The pricing table moved to the website.

## [2.5.3] — 2026-11-14

### Fixed
- Module 2 (SSH) turned off password login and root login even when no other
  account could log in with a key, which locked operators out of hosts they
  reach as root or with a password (the usual fresh cloud VPS). It now writes
  those two settings only when an account other than root has a key sshd
  accepts in an authorized_keys file, or sshd trusts a `TrustedUserCAKeys` CA.
  Otherwise it applies the other 11 settings and says how to finish.
  `--dry-run` reports the same. Keys served by an `AuthorizedKeysCommand`
  (LDAP, SSSD) cannot be checked, so those hosts set `UH_SSH_LOCKOUT_CHECK=false`.

## [2.5.2] — 2026-11-12

### Fixed
- A revert left auditd running where it was installed but stopped before
  hardening (Arch), and still reported it as put back: auditd's systemd unit
  refuses `systemctl stop`. The revert now stops it the way auditd documents,
  and warns if a service it should have stopped is still running.
- A full revert left firewalld on the drop zone. It now puts back the default
  zone, the drop zone's SSH setting and whether firewalld was running, as
  reverting module 3 on its own already did.
- Reverting module 2 (SSH) on its own, or a full revert, left the
  `/etc/issue.net` banner behind on hosts that ship no such file (Alpine,
  Arch). It is now removed when it still holds only the module's banner; an
  admin's own banner is restored as before.
- A full revert restored nothing when the backup folder's path held `[`, `*`
  or `?` (for example `UH_BACKUP_ROOT=/mnt/backups[1]`), reporting every file
  as "could not restore".

## [2.5.1] — 2026-11-11

### Security
- The SUID/SGID revert (`--revert-suid`, and the SUID step of a full revert)
  could be made, on versions up to 2.5.0, to set the SUID bit on files the
  hardening never touched. On a host where untrusted users have local accounts,
  that is a path to root. Update to 2.5.1. The revert now puts back only a SUID
  bit module 9 removed, on a root-owned file whose path only root can change.
  Advisory: [GHSA-q47v-xh3h-vfvv](https://github.com/Kal1010101/ultimate-sys-hardening/security/advisories/GHSA-q47v-xh3h-vfvv).
- Module 9 writes its SUID inventory in a new format, one entry per file. Files
  whose name contains a line break are not recorded or stripped, and are
  reported instead.
- An inventory written by 2.5.0 or earlier is never restored unattended
  (`--auto-mode`). Interactively, the files are listed and restored only after
  typing "yes". Re-running module 9 writes an inventory in the new format.

### Changed
- Module 9 no longer strips SUID from files on a path someone other than root
  could change: a symlink, a file not owned by root, or a directory owned by
  another account or writable by its group or everyone. It lists each one as
  "not stripped, path is not under root's sole control (review by hand)". The
  menu's module 9 state (`UH_SUID_SCAN=1`) ignores those files too.

## [2.5.0] — 2026-11-08

### Changed
- Module 3 (Firewall) opens only SSH inbound. It used to open ports 80 and 443
  too, on every host, desktops included. A host that serves the web now opens
  them itself (`ufw allow 80,443/tcp`, or `firewall-cmd --permanent
  --add-service=http --add-service=https && firewall-cmd --reload`). Re-running
  module 3 closes them on nftables hosts hardened earlier. On ufw (see Fixed
  below) and firewalld it does not; close them with `ufw delete allow 80/tcp &&
  ufw delete allow 443/tcp`, or `firewall-cmd --permanent
  --remove-service=http --remove-service=https && firewall-cmd --reload`.

### Fixed
- Module 3 on ufw no longer runs `ufw reset` first, which deleted every rule the
  host already had, including ones made in a distro's firewall GUI. It backs up
  ufw's rule and settings files and adds its policies and the SSH allow on top.
  Because nothing is reset, ufw hosts hardened earlier keep 80/443 open after a
  re-run; close them with `ufw delete allow 80/tcp && ufw delete allow 443/tcp`.
- Reverting module 3 on ufw restores those files and turns ufw back on or off
  as it was, instead of resetting and disabling it, which left distros that ship
  ufw enabled with no firewall. A full revert does the same. Hosts hardened by
  an earlier release have no such backup and still get the old reset, also
  after a 2.5.0 run: their rules (22, 80 and 443 open) are not saved as the
  state before hardening.
- Reverting module 3 on firewalld puts back the default zone the host had (for
  example FedoraWorkstation), the drop zone's SSH setting, and firewalld running
  or not, all recorded before the first run. It used to switch to the public
  zone and stop firewalld on every host. While sshd is running (or over SSH),
  it will not switch back to a zone that does not allow SSH; it says so and
  gives the command to run from a console. This is judged by sshd, not only by
  `$SSH_CONNECTION`, which `sudo` usually clears. Hosts hardened by an earlier
  release have no record and still get the old revert.
- Module 3 on nftables checks that the SSH accept rule loaded before saving
  anything. If it did not, the table is removed again and nothing is saved or
  enabled at boot, so a default-drop ruleset without SSH can never be loaded at
  the next boot.
- Module 3 on nftables no longer overwrites the host's own nftables config. Its
  table goes in `/etc/nftables-uh_filter.nft`, included by one line appended to
  the config, and nftables is enabled at boot without being started (starting
  it loads the config, which may flush every table, Docker's included). Where
  nftables was not enabled at boot before, the host's config was never loaded,
  so it is kept aside (restored on revert) and the boot file loads the module's
  table alone: loading Alpine's dormant default as well drops SSH. Its
  revert found nothing on hosts with the current table and reported "nothing
  reverted"; it now removes the table, the file and the include line, puts the
  config back as it was, and never stops nftables (stopping it flushes every
  table). On hosts hardened by an earlier release, revert restores the
  backed-up config instead of deleting it. A full revert also puts nftables'
  start-at-boot setting back; it used to leave it enabled, and on Alpine the
  restored default config then dropped SSH at the next boot. With
  `--skip-backup`, a config nftables does not load at boot is left alone (it
  could not be restored), and nftables is not enabled at boot; the rules last
  until reboot, and the run says so.
- Reverting module 3 deleted any nftables `ip filter` table, taking it for the
  one releases before 2.5.0 made. ufw and Docker make one through
  iptables-nft, so on a ufw host with `nft` installed the revert wiped ufw's
  and Docker's live IPv4 rules, deleted `/etc/nftables.conf` and stopped
  nftables. Only the table with this tool's combined 22/80/443 accept is
  removed now.
- Reverting module 3 on nftables keeps edits made to the host's nftables config
  after hardening. It takes out only the include line it added; it used to copy
  the backup over the config. Where the module had replaced a config nftables
  did not load at boot and the file was edited since, the edited file stays and
  the config from before hardening is saved next to it as
  `<config>.before-hardening`.
- Hosts hardened by a release from before the firewalld default-zone fix had
  ssh, http and https in the zone that was the default then, usually public.
  Module 3 recorded that zone as the state before hardening, so reverting it
  switched back to that zone and opened 80/443 again. Such a host is now
  recognised (an earlier run of this tool, and all three services in the
  default zone), nothing is recorded, and revert removes http and https from
  that zone. A web server's own public zone, on a host the tool never ran on
  before, is recorded and restored as before.
- Choosing module 3 in the menu ended the program when its revert found nothing
  of the module's to undo (for example, nftables running with only the host's
  own rules).
- Module 17 (Docker) merges its settings into an existing `daemon.json` instead
  of replacing it, so storage location, registry mirrors and the like are kept,
  and a log driver the admin chose is left alone. `userns-remap` is only turned
  on where Docker holds no containers, images or volumes yet: it made existing
  ones disappear from view. Docker is not restarted while that would stop
  running containers, when applying the module or when reverting it.
- Module 13 (AppArmor) switches only the profiles in complain mode to enforce,
  instead of running `aa-enforce` on everything in `/etc/apparmor.d`, and records
  each first. Reverting it, which had no automated way back, now puts exactly
  those profiles back in complain mode, and so does a full revert.
- Module 4 (Fail2Ban) writes its SSH jail to
  `/etc/fail2ban/jail.d/99-ultimate-hardening.local` instead of overwriting
  `jail.local`, which switched off every jail an admin had there. Its jail no
  longer sets `[DEFAULT]` values for other jails.
- Reverting modules 4, 7 and 13, and a full revert, stop and disable fail2ban,
  auditd and AppArmor again if they were not running or not started at boot
  before hardening.
- Reverting module 6 puts the live kernel settings back to their values before
  hardening. Removing the drop-in alone left them hardened until a reboot.
- Module 7 (auditd) loaded no rules on Alpine although it reported "configured
  with 17 audit rules": Alpine's `augenrules --load` calls `/sbin/auditctl`,
  which lives in `/usr/sbin` there. The merged rules are now loaded with
  `auditctl -R`, and success is reported only when `auditctl -l` lists them.
  Reverting the module restores the merged `/etc/audit/audit.rules` (or removes
  it where hardening created it) and reloads the kernel's rules from it: Alpine
  loads that file at every start and never rebuilds it, so the rules came back
  at boot after a revert.
- Checks that piped a command into `grep -q` could fail at random under
  `pipefail` (grep exits early, the command gets SIGPIPE): module 3 reported
  that nothing was applied when it had been. They now capture the output first,
  and a test keeps new ones out.

## [2.4.9] — 2026-11-06

### Fixed
- The `scp` command printed after an AIDE fingerprint is recorded did not work
  from another machine. It named the host by its hostname, which other machines
  may not resolve, and on systems with a 027 umask (module 1 sets one) the
  fingerprint folder was closed to the ordinary account scp logs in as. It now
  names the account that ran sudo and the machine's address (from `hostname -I`,
  or `ip` where hostname has no -I, as on Arch and Alpine), and the folder can
  be entered (not listed) by other accounts.

### Security
- The website sets a Content-Security-Policy: only its own script by hash, no
  third-party loads, no forms or base changes. A new test checks every page in
  `docs/` for this and for contact addresses other than the project's.
- The pre-push hook also refuses commits that carry payment account details.
- Release packages come with a `SHA256SUMS` file, and CI pins every GitHub
  Action to a commit and runs with a read-only token.
- gitleaks scans the full history on every push, and the pre-commit hook scans
  staged changes when gitleaks is installed.

### Documentation
- `docs/installation.md` clones the released tag instead of `main`, and the
  version test now covers it.
- CONTRIBUTING.md's conduct contact is the project address, not a placeholder.
- README and site list a yearly Enterprise price: $490/year for up to 10 hosts.

## [2.4.8] — 2026-11-03

### Added
- AIDE baseline fingerprint: each accepted baseline's SHA-256 is printed, saved
  in `/var/lib/ultimate-hardening/aide-fingerprint`, sent to syslog, and
  optionally copied to a drive folder that is remembered for later runs. A copy
  is always a new file and never written over an existing one, and unattended
  runs never copy to the machine's own disk.
- `--aide-verify <hash|file>` checks the live AIDE database against a
  fingerprint kept elsewhere (exit 0 match, 1 changed, 2 could not check).
- `--aide-fingerprint` records the fingerprint of a baseline accepted by hand.

### Fixed
- Backups on systems without `cmp` (minimal RHEL-family and Arch installs have no
  diffutils): every run copied every unchanged file again and printed
  `cmp: command not found`. Files are now compared by checksum there.

### Documentation
- README and site: the quick-start example uses `--safe-only`, because `--auto-mode`
  on its own also strips SUID bits without asking; the FAQ says which High-risk
  modules prompt and when.
- `--dry-run` is described as it behaves: with `--auto-mode` it prints the changes
  and exits, on its own it previews from the menu.
- README: "SSH can't lock you out" replaced with what the `sshd -t` check does and
  does not catch.
- Site: the PAM card said password policy goes to `pwquality.conf`; it is set in
  `/etc/login.defs` only and PAM is never modified.
- Site: the supported-distributions FAQ lists all eight Linux families and the
  Unix/BSD systems; the firewall line names firewalld.
- "Coming soon" kept only where a reader lands on it on its own; the README's
  standards table states it once above the table.

## [2.4.7] — 2026-11-02

### Added
- `--aide-refresh` replaces the AIDE baseline safely: it refuses while AIDE runs,
  tests the new database and its hash, asks for approval, and keeps a backup.
- `.deb`, `.rpm`, `.apk` and Arch packages, install-tested in CI and attached to
  each release.

### Fixed
- `--aide-refresh` reads the AIDE 0.16 config format used on RHEL 8 and openSUSE
  Leap 15, and a plain 0.16 database is no longer mistaken for a corrupt one.
- The library trust warning no longer fires on a symlinked `lib/` because of the
  link's own mode.
- AIDE on Arch: the module and preflight say the package is in the AUR, and an
  AIDE already installed from there is used instead of being skipped.
- Running the AIDE module again keeps a good baseline instead of accepting every
  change unread.
- AIDE setup no longer reports success after a failed or stopped init: an empty
  or corrupt database is not moved into place, and the menu no longer shows an
  empty database as active.

## [2.4.6] — 2026-10-30

### Fixed
- Restore and revert put back the SELinux label of every file they copy into
  place, so a confined sshd can read a restored `sshd_config` again.
- SSH hardening checks that a running sshd came back after the restart; if it
  did not, the previous config is restored and the module fails.
- The sshd drop-in also sets `X11Forwarding no` and `AllowTcpForwarding no`,
  so a vendor drop-in such as Fedora's `50-redhat.conf` no longer overrides them.
- Config edits change only the first commented default, so commented example
  blocks (sshd_config's `Match` stanza) stay commented.
- SSH hardening leaves settings inside active `Match` blocks alone, and adds a
  missing setting above the first `Match` line instead of inside the last block.
- Full revert removes the sshd drop-in.
- Full revert also removes the Fail2Ban `jail.local` and Docker `daemon.json`
  the tool wrote, and the uncommon-filesystem blacklist when one module is
  reverted.
- Reverting Fail2Ban or Docker hardening no longer deletes a `jail.local` or
  `daemon.json` that was there before the first run; it is restored, or left
  alone when it was never changed.
- A relative or root `UH_BACKUP_ROOT` falls back to `/root`, so pruning old
  backups stays out of the wrong directory.
- The first-run backup tree is created private (mode 700) at every level.
- Wildcards in `--revert-to` no longer widen the backup search.
- Remote syslog over TLS refuses a CA path containing quotes, backslashes or
  control characters, which would otherwise break the generated `rsyslog.conf`.
- Config edits refuse a key that is not a plain identifier.
- `--check-update` strips unsafe characters from the release tag it reads.

### Documentation
- README: an "About this project" section, the exact CI distro list, and a
  Changelog link.

## [2.4.5] — 2026-10-22

### Fixed
- SSH hardening: the login banner no longer writes through a symlinked
  `/etc/issue.net` into the distribution's own file (Fedora links it to
  `/usr/lib/issue.net`). The link is replaced by a regular file, the original
  `/etc/issue.net` is backed up, and revert restores it as a link or a file.
  On a Fedora host hardened by an earlier version,
  `dnf reinstall fedora-release-common` puts the vendor file back.

### Documentation
- The paid-tier lists on the site and in the README include the compromise
  indicator scan.
- The Pro tier covers up to 10 hosts (your own or your clients'), and Pro and
  Enterprise are marked as coming soon.

## [2.4.4] — 2026-10-17

### Fixed
- CIS checks: the uncommon protocol and filesystem checks no longer report
  blacklisted kernel modules as loadable on hosts with a large module
  configuration.
- Firewall (firewalld): applying module 3 no longer lifts the bans fail2ban
  has in place; its jails are restarted after the firewall reload so every
  active ban is applied again.
- Alpine: a kernel upgrade that removes the running kernel's modules is now
  detected (the old module directory can survive with a stray file in it),
  so unattended runs exit with status 10 and say a reboot is required.
- Alpine 3.22: Fail2Ban recognises failed SSH logins again; OpenSSH 10 logs
  them as `sshd-session`, which the filter did not match.

### Changed
- Alpine: when a kernel update is pending, applying all modules sets up the
  firewall and Fail2Ban before system updates, and runs Fail2Ban's ban action
  once against a documentation address, so the firewall and new bans keep
  working until the reboot.

### Documentation
- The website's version badge shows the current release.
- The paid-tier lists on the site and in the README name every paid feature.
- The README and SECURITY.md mention the optional update check.
- The README and the site list the distros CI actually tests.

## [2.4.3] — 2026-10-15

### Fixed
- Alpine: a kernel update pending before module 1 is reported up front, and
  an upgrade that removes the running kernel's modules is flagged. Interactive
  runs offer to reboot at the end; unattended runs never reboot, say a reboot
  is required, and exit with status 10.

### Documentation
- Install commands in the README, SECURITY.md and the site check out the
  latest release tag instead of `main`; the README says how to upgrade.
- The site's install commands now run from the repository root.
- SECURITY.md lists 2.4.x as the supported version.

## [2.4.2] — 2026-10-15

### Fixed
- Firewall (nftables): no longer reports success when the rules could not be
  loaded, and no longer saves an empty ruleset for the next boot.
- Fail2Ban on Alpine: the SSH jail now matches Alpine's `sshd.pam` log lines,
  so repeated failed logins are banned.
- Boot security (module 15) shows N/A, not "disable", on hosts without GRUB
  when `UH_USB_STORAGE_BLACKLIST=false` leaves it nothing to apply.
- Service hints in warnings name the right command on OpenRC and other
  non-systemd hosts.
- Dry run: a package lookup that times out is reported as "not checked"
  instead of stalling the run.

## [2.4.1] — 2026-10-14

### Added
- `examples/.env.example` lists every setting with its default; the
  README's Usage section points to it.

### Changed
- Pre-commit hook clean-up.
- README screenshots sized down and kept to a consistent width.

### Security
- Git hooks refuse real env files (`.env`, `.env.local`, `*.env`, `.envrc`)
  in commits and pushes, and refuse a `.env.example`-style template that
  has a value filled in for a password, token, secret or key.

### CI
- Workflows pin the Ubuntu runner to 24.04 and actions to a major tag,
  with the upgrade policy documented (trial 26.04 on a branch first).

## [2.4.0] — 2026-10-11

A reliability and safety release: a hardening run should never leave a machine
worse off than it found it — not half-configured, not unable to boot, and never
reporting success when it failed. Found and fixed against real Debian, Rocky,
and Alpine VMs.

### Added
- Per-module revert: selecting an already-applied module from the
  interactive menu now reverts it instead of re-applying. 18 of 22
  modules covered; the rest explain why they can't be automated instead
  of failing silently. Verified end-to-end on real guests across all
  three tiers.
- Backup retention: per-run backup directories now prune after
  `UH_BACKUP_RETENTION_DAYS` (default 90). Genesis backups are never
  pruned.
- `UH_USB_STORAGE_BLACKLIST=false` skips module 15's USB storage
  blacklist, for hosts that need USB disks. Default unchanged.
- **Preflight dependency resolution.** Before anything is changed, each
  module's packages are resolved for the platform, what can be installed is
  installed, and anything the enabled repositories cannot supply is named (for
  example, packages that live in EPEL on RHEL). Runs automatically before an
  apply, and standalone with `--preflight` — a "will this work here?" check
  that changes nothing.
- `--safe-only` — with `--auto-mode`, skip the two High-risk modules (9, 16).
- **Choose which backup to revert to.** `--revert` now offers an interactive
  picker of restore points (each labelled with its tier, version, and date);
  `--revert-to <date|timestamp|genesis|latest>` selects one non-interactively;
  and `--list-backups` prints them. The default is unchanged — restore to the
  true original (genesis) state. The menu's revert entries are consolidated
  under one **R) Revert options** submenu (full revert, SUID/SGID-only, or
  revert to a specific dated backup).

### Changed
- **The firewall module is platform-aware.** Module 3 selects the firewall the
  system actually ships — firewalld on RHEL/SUSE, ufw on Debian, nftables
  elsewhere — and writes nftables rules that persist across a reboot.

### Fixed
- SSH hardening was rolled back on RHEL-family and Alpine hosts where sshd
  had never started: `sshd -t` failed for want of host keys, not the
  config. Validation now uses a throwaway key there; no real keys are made.
- The update check now refuses a `UH_UPDATE_REPO` that is not `owner/repo`
  before building the API URL. Its test had passed only where curl was
  missing.
- A host without `find` (e.g. the rockylinux:8 image) listed no restore
  points instead of erroring. The tool now refuses to start when `find`,
  `awk`, `sed`, `grep` or `sort` is missing, and names it.
- The PAM guard test checked nothing on images without `find`, and now
  excuses a changed PAM file only when the package manager confirms it is
  byte-identical to its package (a vendor upgrade), never a tool edit.
- Multi-distro CI never got past package install on 8 of 11 images and ran
  every case in one shared container. It now runs `tests/run.sh` per
  distro, one fresh container per case. EOL Debian 11 dropped.
- `backup_file()` never created a per-run copy on a file's first-ever
  backup, only the permanent genesis copy — de-duplication was checking
  the wrong order.
- SSH module's `sshd -t` safety check could false-reject on a host where
  sshd has never started (missing `/run/sshd`), skipping SSH hardening
  unnecessarily.
- AIDE's daily integrity check was broken on every RHEL-family host — the
  baseline database was never promoted to its final filename.
- The `boot` module's new revert was unreachable on hosts with no GRUB
  (Alpine) — its compliance tag could never show as applied.
- Reverting the firewall module could lock out the live SSH session by
  reloading a stale zone into a running daemon.
- `firewalld` never actually set its own default zone — `--set-default-
  zone` can't be combined with `--permanent`, which failed silently on
  every run.
- Per-module revert could silently no-op, or delete a real file it never
  touched, for tool-generated files and modules that were never actually
  applied.
- Repeated runs against an unchanged host duplicated every backed-up file
  every time; now skipped when byte-identical to the last capture.
- Several `enable_service` callers (firewalld, nftables, audit, apparmor)
  could log success for a service that never started.
- **Unattended updates could leave a machine unbootable.** After a kernel
  upgrade, module 1 now verifies the kernel that will boot next has a matching
  boot image, rebuilds it if it is stale, and — if it cannot — refuses to
  report success and warns not to reboot. Previously a kernel upgrade on Alpine
  left the initramfs behind and the machine failed its next boot.
- **A single failing module aborted the entire run.** Modules now run through a
  wrapper that records the failure and continues, then reports what did and did
  not complete, instead of stopping silently and leaving the system
  half-hardened.
- **The firewall module aborted the run on RHEL.** Module 3 assumed `ufw`; a
  RHEL host without it stopped the run at module 3.
- A `SIGPIPE`-under-`pipefail` bug that could corrupt the CIS score.
- A second `SIGPIPE` bug that made ModSecurity read as "not installed".
- The interactive menu no longer drops you out of the session when one module
  fails — menu actions use the same no-abort path as automated runs.

### Security
Because the tool runs as root, this release closes gaps in its own footprint:
- `PATH` is pinned to the system directories, so a binary planted earlier in
  `PATH` cannot be what root executes.
- The run log (which lists every file touched and the SUID inventory) is now
  created `0600`, and the backup directory `0700` — no longer world-readable.
- The remote-syslog destination and the update-check repository are validated
  before use, closing two injection paths.
- A warning is printed if the shared library was loaded from a directory
  writable by someone other than root or the invoking user.

### Documentation
- README, site and script header describe exactly what the free tier
  includes.
- Removed `docs/free-tier.md`, an unlinked page with outdated counts,
  support claims and statistics.
- Bug report template lists the distributions CI tests.
- README screenshots are rendered from the same generated output as the
  site's terminal windows (`docs/build-readme-shots.sh`).

### Testing
- Fixed two bugs in the lab's own attacker-simulation script (SSH key
  handling, console-unban privilege detection) that produced false
  "unreachable" and false "control engaged" readings.
- Ran the containerized test suite on real Docker for the first time;
  fixed the bugs it found (see Fixed above) plus two stale test
  assertions. Full suite now passes clean.
- Added Arch, openSUSE, and real RHEL 7/8 (via CentOS) as lab guests;
  ran the full module suite on each. Void Linux and Gentoo have no
  cloud-init image and can't be added without a manual OS install.
- Regenerated stale screenshots in `docs/images/`.
- A KVM lab provisions real Debian, Rocky, and Alpine guests, applies
  hardening, and **reboots each guest** to prove the machine survives — which
  is how the boot-chain bug above was found.

---

Compatibility unchanged: 22 hardening modules across 26 platforms (8 Linux
families, macOS, and the BSDs). No telemetry, no licence check, no account — the
only outbound request is the optional, explicitly-invoked `--check-update`. MIT
licensed.

[Unreleased]: https://github.com/Kal1010101/ultimate-sys-hardening/compare/v2.10.0...HEAD
[2.10.0]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.10.0
[2.9.3]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.9.3
[2.9.2]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.9.2
[2.9.1]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.9.1
[2.9.0]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.9.0
[2.8.0]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.8.0
[2.7.0]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.7.0
[2.6.4]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.6.4
[2.6.3]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.6.3
[2.6.2]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.6.2
[2.6.1]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.6.1
[2.6.0]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.6.0
[2.5.3]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.5.3
[2.5.2]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.5.2
[2.5.1]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.5.1
[2.5.0]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.5.0
[2.4.9]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.4.9
[2.4.8]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.4.8
[2.4.7]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.4.7
[2.4.6]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.4.6
[2.4.5]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.4.5
[2.4.4]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.4.4
[2.4.3]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.4.3
[2.4.2]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.4.2
[2.4.1]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.4.1
[2.4.0]: https://github.com/Kal1010101/ultimate-sys-hardening/releases/tag/v2.4.0
