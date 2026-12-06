# Hardening guides for self-hosted apps

These are step-by-step guides for hardening specific self-hosted applications —
the app itself, the containers it runs in, and the reverse proxy in front of it.

They assume the Linux host underneath is already hardened. That is a separate
job, and the tool in this repository is one place to start: see the
[main README](../../README.md) and [installation](../installation.md).

## The guides

- **[Vaultwarden](vaultwarden.md)** — Bitwarden-compatible password manager.
  Signups, the Argon2id admin token, TLS at the edge, fail2ban, and backups.
- **[Immich](immich.md)** — self-hosted photo and video backup. The two data
  locations, who can log in, settings as a config file, and the two-halves
  backup.
- **[Mastodon](mastodon.md)** — federated social server. Generating the required
  secrets, how much you federate, who can sign up, and backups.

## How they are written

Each guide is written against a specific version, named at the top, because
these projects change. They all follow the same shape: back up before you start,
change one setting at a time and confirm it, and a checklist at the end. Every
setting is either traceable to the project's own documentation or was checked
against the version named — each guide says which.

These harden the application. They do not harden the host it runs on; for that,
start with the main tool.
