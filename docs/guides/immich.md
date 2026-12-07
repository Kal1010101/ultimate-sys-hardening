# Hardening a self-hosted Immich

Immich is a self-hosted photo and video backup server — the usual reason people
run it is to stop handing their camera roll to Google Photos. The phone app
uploads automatically, and a web interface browses the library.

What makes it worth hardening is what it holds: not just your photos, but the
metadata inside them. Every image carries the time it was taken and, often, the
GPS coordinates. A library that syncs from a phone is a map of where its owner
has been. People put that behind a domain name so the app can reach it from
anywhere, which means it is also reachable by everyone else.

This guide covers Immich and the containers it runs in: how it is exposed,
who can log in, where the data lives, and backups. It does **not** harden the
Linux host underneath — that is a separate job, and this repository's tool is
one place to start: [README](../../README.md).

Two things to know before you rely on any of this:

- **Immich moves fast and ships breaking changes.** Settings and option names
  shift between releases. Everything below follows the official documentation at
  [docs.immich.app](https://docs.immich.app); confirm each setting against the
  docs for the version you actually run.
- **Most of Immich's settings live in its database, not in environment
  variables.** You change them in the admin interface, or declare them in a
  config file (step 5). The `.env` file only configures the containers
  themselves.

## Before you start

You need a Linux host with Docker, a domain pointing at it, and a reverse proxy
terminating TLS in front of Immich. Start from Immich's official
`docker-compose.yml` and `.env` (linked from the
[install docs](https://docs.immich.app/install/docker-compose)) and apply the
changes below on top of them, rather than copying a compose file from anywhere
else — the official one tracks the current container layout and database image.

Two rules hold throughout:

- **Immich is only reached over HTTPS from outside.** The reverse proxy does
  TLS; the Immich container listens on a private port.
- **Change one thing, then check it.** Several sections below end with a way to
  confirm the setting took effect.

## 1. Know the stack, and guard both data locations

A working Immich is four containers: the server (`immich-server`), machine
learning (`immich-machine-learning`), a Redis/Valkey cache, and a PostgreSQL
database with a vector extension. The official compose file wires them together.

It writes to two places, set in `.env`:

- `UPLOAD_LOCATION` — your actual photos and videos. This is the irreplaceable
  half. Its `library/`, `upload/` and `profile/` folders are the originals.
- `DB_DATA_LOCATION` — the PostgreSQL data, which holds all the metadata
  (albums, faces, the GPS coordinates mentioned above).

Treat both as private, owned by one account and readable by no one else. Run
this from the directory with your `docker-compose.yml`, with the two paths from
`.env` in place of the placeholders:

```bash
chmod 700 "<UPLOAD_LOCATION>" "<DB_DATA_LOCATION>"
```

Pin the version while you are in `.env`. Immich's default tag follows the latest
release; set it to a specific one so an update is a decision, not a surprise:

```ini
IMMICH_VERSION=v3.4.2     # a release you chose — not "release"
```

## 2. Keep the database and cache off the network

Set a strong, unique database password in `.env` before first start. It is what
stops anyone who reaches port 5432 from reading every photo's metadata:

```ini
DB_PASSWORD=<long random string>
```

The database and Redis containers should have **no** `ports:` entry at all. They
talk to the server over Immich's internal Docker network; nothing outside the
host needs to reach them. If the official compose ever publishes them, delete
those lines.

The server itself publishes `2283` on every interface by default
(`2283:2283`). Bind it to loopback so only the reverse proxy can reach it:

```yaml
services:
  immich-server:
    ports:
      - "127.0.0.1:2283:2283"
```

Check it: from another machine, `curl http://<host-ip>:2283` should fail to
connect, while `curl http://127.0.0.1:2283` on the host should answer.

## 3. Put it behind a reverse proxy with TLS

Terminate TLS at the proxy and forward to the server on loopback. A minimal
Caddy site, which also gets and renews the certificate:

```
immich.example.com {
    reverse_proxy 127.0.0.1:2283
}
```

Caddy has no default upload-size limit, so large videos go through as-is. nginx
does, and the default is far too small for photo and video uploads — this is the
single most common Immich proxy failure. Raise it:

```nginx
server {
    client_max_body_size 50000M;     # Immich uploads originals whole

    location / {
        proxy_pass          http://127.0.0.1:2283;
        proxy_set_header    Host              $host;
        proxy_set_header    X-Real-IP         $remote_addr;
        proxy_set_header    X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header    X-Forwarded-Proto $scheme;
    }
}
```

Immich reports its own version in API responses and has no switch to hide it. If
you would rather not advertise it, strip the header at the proxy.

Set the external domain **before** you create any shared links. Immich stores it
in the database, and a known bug means links created under an old domain keep
pointing at it even after you change the setting. Set it once, early, under
Administration → Settings (or in the config file in step 5).

Check it: load `https://immich.example.com`, confirm a valid certificate, and
upload one large video to confirm the proxy does not cut it off.

## 4. Control who can log in

Immich has no open public sign-up to switch off. The first account to register
becomes the admin, and from then on the admin creates every other user under
**Administration → Users**. The security of the instance rests on that admin
account, so:

- Give it a long, unique password.
- Turn on two-factor authentication for it. Recent Immich versions have built-in
  TOTP under your own account settings (Account → Security on current builds);
  if your version has it, enable it on the admin account first. Confirm it is
  present in the version you run rather than assuming.

If you authenticate through an external identity provider, you can configure
OAuth under Administration → Settings and then disable password login, so the
only way in is your provider:

```
# system settings: passwordLogin.enabled = false, oauth.enabled = true
```

One warning that has locked people out: **if you disable both password login and
OAuth, no one can sign in by any method.** The way back in is the CLI, run inside
the server container:

```bash
docker exec -it immich_server immich-admin enable-password-login
# also available: reset-admin-password, enable-oauth-login, disable-oauth-login
```

## 5. Declare settings in a config file

By default Immich's settings live in the database and are edited in the web UI.
You can instead point it at a JSON (or YAML) config file:

```ini
# in .env
IMMICH_CONFIG_FILE=/config/immich.json
```

This does two useful things. The settings become a file you can review, back up
and keep in version control — and setting `IMMICH_CONFIG_FILE` **disables editing
those properties in the web UI**, so a stolen admin session cannot quietly change
them. Export your current settings as JSON from the settings page to get a
starting point, then keep only what you mean to pin. A small example:

```json
{
  "server": {
    "externalDomain": "https://immich.example.com",
    "publicUsers": false
  },
  "passwordLogin": { "enabled": false },
  "oauth": { "enabled": true }
}
```

`server.publicUsers: false` stops users seeing each other's profiles on a
multi-user instance. Check the key names against the
[config-file docs](https://docs.immich.app/install/config-file) for your
version — they do change.

## 6. Be careful how you share

Shared links are created per album or per asset, each with an optional password
and expiry. Two things to know:

- Immich does not delete expired links on its own. If you share often, clear old
  ones yourself, or they keep accumulating.
- A public share means the public can reach your Immich instance. If you share a
  lot, consider not exposing Immich directly at all: a separate sharing proxy
  (for example the community
  [immich-public-proxy](https://github.com/alangrainger/immich-public-proxy))
  serves the shared items without putting the server itself on the internet.

## 7. Back up both halves

The database holds the metadata and the files hold the photos; one without the
other restores nothing. Back up both, and keep them off the host.

Immich can dump the database on a schedule to `UPLOAD_LOCATION/backups`, managed
under Administration → Settings. Useful, but **it does not warn you if a dump
fails**, so do not let it be your only backup. A manual dump, which you can
script and monitor yourself. `DB_USERNAME` and `DB_DATABASE_NAME` are the values
in your `.env`:

```bash
docker exec immich_postgres \
  pg_dump --clean --if-exists --username="<DB_USERNAME>" "<DB_DATABASE_NAME>" \
  | gzip > "immich-db-$(date +%F).sql.gz"
```

Leave out `-t`: a terminal in the pipe mixes carriage returns into the dump.

For the files, back up the whole of `UPLOAD_LOCATION` — the `library/`,
`upload/` and `profile/` folders are the ones you cannot regenerate. Encrypt the
result and store it somewhere other than this host. From the directory with
your `docker-compose.yml`, with the path from `.env`:

```bash
tar czf - "<UPLOAD_LOCATION>" \
  | gpg --symmetric --cipher-algo AES256 \
  > "immich-files-$(date +%F).tar.gz.gpg"
```

When you restore, start from an empty database. Immich's docs are explicit that
restoring over a database that has already run causes Postgres conflicts; delete
`DB_DATA_LOCATION` and restore into a fresh one. Test a restore at least once, so
you know the backup actually works.

## 8. Update deliberately

Because Immich releases often and sometimes breaks compatibility, pin
`IMMICH_VERSION` (step 1), read the
[release notes](https://github.com/immich-app/immich/releases) for the version
you are moving to, then:

```bash
docker compose pull
docker compose up -d
```

Watch the first upload and the first browse after an update; that is where a
half-finished database migration shows up.

## Final checklist

- `https://` loads with a valid certificate; a large video uploads without being
  cut off by the proxy.
- The server port is bound to `127.0.0.1`; the database and Redis publish no
  ports at all.
- `DB_PASSWORD` is long, random and unique.
- The admin account has a strong password and two-factor is on, if your version
  offers it.
- If password login is off, OAuth is on and tested — you are not locked out.
- `UPLOAD_LOCATION` and `DB_DATA_LOCATION` are owner-only.
- Encrypted backups of both the database and `UPLOAD_LOCATION` exist off the
  host, and you have restored them once into a fresh database.
- `IMMICH_VERSION` is pinned to a version you chose.

## What this does not cover

This hardens Immich, its containers and the edge in front of them. It does not
harden the Docker daemon, the host firewall, SSH, or the kernel. Treat those
separately.
