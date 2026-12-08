# Hardening a self-hosted Vaultwarden

Vaultwarden is a lightweight server that speaks the Bitwarden API, so the
official Bitwarden apps and browser extensions talk to it. People self-host it
to keep their passwords on their own machine instead of someone else's.

That is also why it is worth hardening carefully. The box holds every password,
TOTP seed and passkey you own, and most people put it on the public internet so
their phone can reach it. A weak default here can expose every password you own,
not just one account.

This guide covers the application and the container it runs in: signups, the
admin page, the edge, logging, backups and updates. It does **not** harden the
Linux host underneath — that is a separate job. If you want a starting point for
the host, this repository's tool does it:
[README](../../README.md).

Everything below was checked against Vaultwarden **1.37.5** running in Docker.
Versions drift, so confirm option names against the
[`.env.template`](https://github.com/dani-garcia/vaultwarden/blob/main/.env.template)
for the release you run.

## Before you start

You need a Linux host with Docker, a domain name pointing at it, and a reverse
proxy terminating TLS in front of Vaultwarden. The examples use Docker Compose
and Caddy; nginx notes are included where they differ.

Two rules hold throughout:

- **Vaultwarden is never reached over plain HTTP from outside.** It sets
  secure cookies and runs WebAuthn, both of which need HTTPS. The reverse proxy
  does TLS; Vaultwarden itself listens only on a private port.
- **Change one thing, then check it.** Several sections below end with a check
  to confirm the setting took effect.

## 1. Keep the data volume, and guard it

Vaultwarden stores everything under `/data`: the SQLite database, a
`rsa_key.pem` it generates on first start, `config.json`, and the `attachments/`
and `sends/` directories. It refuses to start without a persistent volume rather
than silently lose your vault:

```
# It looks like you did not configure a persistent volume!
# This will result in permanent data loss when the container is removed...
```

`rsa_key.pem` is the key Vaultwarden signs login tokens with. Anyone who reads
it can forge a session for any account. Treat the whole `/data` directory as a
secret: keep it owned by one account and readable by no one else.

```bash
mkdir -p /srv/vaultwarden/data
chmod 700 /srv/vaultwarden
```

## 2. Put it behind a reverse proxy with TLS

Do not publish the container's port 80 to the internet. Bind it to loopback and
let the proxy reach it there, or keep both on an internal Docker network and
publish nothing.

`docker-compose.yml`:

```yaml
services:
  vaultwarden:
    image: vaultwarden/server:1.37.5   # pin a version, not :latest — see step 8
    container_name: vaultwarden
    restart: unless-stopped
    env_file: .env
    volumes:
      - /srv/vaultwarden/data:/data
    ports:
      - "127.0.0.1:8080:80"            # loopback only; the proxy reaches it here
```

Older guides also publish port `3012` for WebSocket notifications. You no longer
need to: since 1.29 Vaultwarden serves notifications over the main port, so
exposing `3012` only widens the surface.

A minimal Caddy site (`Caddyfile`), which also obtains and renews the
certificate for you:

```
vault.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

The nginx equivalent needs the client IP passed through so that step 6 can ban
the right address:

```nginx
location / {
    proxy_pass              http://127.0.0.1:8080;
    proxy_set_header        Host              $host;
    proxy_set_header        X-Real-IP         $remote_addr;
    proxy_set_header        X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header        X-Forwarded-Proto $scheme;
}
```

Then tell Vaultwarden its public address and which header carries the real
client IP (in `.env`):

```ini
DOMAIN=https://vault.example.com
IP_HEADER=X-Forwarded-For
```

`DOMAIN` must be the exact `https://` URL you reach it on. `IP_HEADER` has to
match what your proxy actually sends — Caddy's `reverse_proxy` sets
`X-Forwarded-For`; the default is `X-Real-IP`. Get this wrong and fail2ban will
try to ban the proxy instead of the attacker.

Check it: load `https://vault.example.com` in a browser and confirm a valid
certificate. From the host, `curl -I http://<public-ip>` should not return the
vault directly.

## 3. Turn off public signups

By default anyone who finds the URL can register. Close that:

```ini
SIGNUPS_ALLOWED=false
INVITATIONS_ALLOWED=false
SIGNUPS_VERIFY=true
```

Create your own account *first*, while `SIGNUPS_ALLOWED=true`, then set it to
`false` and restart. After that, new users come only from an admin invitation
(step 4). If you want to allow invitations but not open registration, leave
`INVITATIONS_ALLOWED=true` and keep `SIGNUPS_ALLOWED=false`.

`SIGNUPS_VERIFY=true` requires a working email configuration (`SMTP_*`); drop it
if you have not set mail up, or invited users cannot confirm.

Check it: open the registration page in a private window. It should refuse a
new account.

## 4. Protect (or disable) the admin page

The admin page at `/admin` can read and change every account. It is guarded by a
single token, so that token must be strong and stored hashed — never in plain
text, where a leaked compose file or `docker inspect` hands over the whole
instance.

Generate an Argon2id hash with the built-in command:

```bash
docker run --rm -it vaultwarden/server /vaultwarden hash --preset owasp
```

It prompts for the token twice and prints a PHC string:

```
ADMIN_TOKEN='$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>'
```

How you store that depends on where it goes:

- In a **`.env` file** (recommended, and what `env_file:` above reads), paste it
  as printed, single `$` signs and all. Values from `env_file` are not
  interpolated, so nothing mangles them.
- Inline under **`environment:`** in the compose file, double every `$` to `$$`,
  or Compose will try to expand `$argon2...` as a variable.

Lock the admin login down further:

```ini
ADMIN_RATELIMIT_SECONDS=300
ADMIN_RATELIMIT_MAX_BURST=3
ADMIN_SESSION_LIFETIME=20
```

That allows three attempts per five minutes and expires an idle admin session
after 20 minutes.

If you never use the admin page, the safest option is to not ship the token at
all: unset `ADMIN_TOKEN` and the page is disabled entirely. Do **not** reach for
`DISABLE_ADMIN_TOKEN=true` — that turns the page on with no authentication, and
is only safe behind a separate auth layer you have put in front of it.

Check it: visit `/admin`. It should ask for the token, and the token you set
should work.

**Optional: refuse `/admin` outside your own network.** If you only use the
admin page from home or over a VPN, the proxy can turn everyone else away. The
token still guards the page; this just stops anyone outside your network from
reaching the login at all. Skip it if you have no VPN and need the admin page
while you're away.

Replace the two ranges below with your LAN and VPN ranges. In Caddy, add a
matcher and a `respond` line above `reverse_proxy`:

```
vault.example.com {
    @admin_outside {
        path /admin /admin/*
        not remote_ip 192.168.1.0/24 10.8.0.0/24
    }
    respond @admin_outside 403
    reverse_proxy 127.0.0.1:8080
}
```

In nginx, add a second `location` beside the one from step 2, with the same
proxy lines:

```nginx
location /admin {
    allow                   192.168.1.0/24;   # your LAN
    allow                   10.8.0.0/24;      # your VPN
    deny                    all;
    proxy_pass              http://127.0.0.1:8080;
    proxy_set_header        Host              $host;
    proxy_set_header        X-Real-IP         $remote_addr;
    proxy_set_header        X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header        X-Forwarded-Proto $scheme;
}
```

Check it: from a phone off Wi-Fi and off the VPN, `/admin` should return 403.
On your LAN or VPN it should still ask for the token. If it's refused
everywhere or allowed everywhere, the proxy isn't seeing the real client
address, which can happen when the proxy itself runs in a container.

## 5. Switch off features you do not use

Each of these is on by default and is worth turning off on a personal or
small-team instance:

```ini
SENDS_ALLOWED=false              # Bitwarden Send (sharing files/text)
EMERGENCY_ACCESS_ALLOWED=false   # granting others access if you go dark
ORG_CREATION_USERS=none          # who may create organisations
SHOW_PASSWORD_HINT=false         # never show hints to unauthenticated users
PASSWORD_HINTS_ALLOWED=false     # and do not let users set them at all
```

`SHOW_PASSWORD_HINT=false` matters most: with it on, an attacker can ask the
login page for any email's hint without authenticating. `ORG_CREATION_USERS`
takes `none`, `all`, or a comma-separated list of allowed emails.

Leave `PASSWORD_ITERATIONS` alone unless you have a reason to change it — the
default (600000 PBKDF2 rounds for new accounts) already matches current
guidance, and lowering it weakens every account created afterwards.

## 6. Log to a file and ban repeat failures

Vaultwarden logs to stdout by default, where fail2ban cannot watch it. Send it
to a file on the volume:

```ini
LOG_FILE=/data/vaultwarden.log
LOG_LEVEL=warn
```

A failed login is logged at error level, so `warn` (and anything down to `info`)
captures it while keeping the file small. The line fail2ban matches looks like
this (from the
[Vaultwarden Fail2Ban wiki](https://github.com/dani-garcia/vaultwarden/wiki/Fail2Ban-Setup)):

```
Username or password is incorrect. Try again. IP: <ip>. Username: user@example.com.
```

A filter, `/etc/fail2ban/filter.d/vaultwarden.conf`:

```ini
[Definition]
failregex = ^.*Username or password is incorrect\. Try again\. IP: <ADDR>\. Username:.*$
ignoreregex =
```

A second filter for admin-token guessing,
`/etc/fail2ban/filter.d/vaultwarden-admin.conf`:

```ini
[Definition]
failregex = ^.*Invalid admin token\. IP: <ADDR>.*$
ignoreregex =
```

And the jails, `/etc/fail2ban/jail.d/vaultwarden.local` (point `logpath` at the
host path of the mounted log — `/srv/vaultwarden/data/vaultwarden.log` for the
layout above):

```ini
[vaultwarden]
enabled  = true
filter   = vaultwarden
logpath  = /srv/vaultwarden/data/vaultwarden.log
port     = 80,443
maxretry = 5
bantime  = 1h
findtime = 10m

[vaultwarden-admin]
enabled  = true
filter   = vaultwarden-admin
logpath  = /srv/vaultwarden/data/vaultwarden.log
port     = 80,443
maxretry = 3
bantime  = 24h
findtime = 10m
```

Check it before you trust it. The exact log wording changes between
versions, so test the regex against your real log rather than assuming it
matches:

```bash
fail2ban-regex /srv/vaultwarden/data/vaultwarden.log \
               /etc/fail2ban/filter.d/vaultwarden.conf
```

It should report matches once you have generated a failed login. If it reports
zero, fix the regex before relying on the jail. Also confirm the banned address
is the attacker's, not your proxy's — that is what `IP_HEADER` in step 2 is for.

## 7. Back up the whole volume, encrypted, off the box

Back up all of `/data`, not just the database — the backup is useless without
`rsa_key.pem` and `config.json`, and incomplete without `attachments/`.

Vaultwarden can snapshot the SQLite database for you:

```bash
docker exec vaultwarden /vaultwarden backup
```

That writes a timestamped copy alongside the live database. Combine it with a
copy of the rest of `/data`, encrypt the result, and store it somewhere other
than this host:

```bash
tar czf - -C /srv/vaultwarden data \
  | gpg --symmetric --cipher-algo AES256 \
  > "vaultwarden-$(date +%F).tar.gz.gpg"
```

Then move the `.gpg` file off the machine. Test a restore at least once, so you
know the backup actually works.

## 8. Pin the version and update deliberately

Pin the image to a version tag, as in the compose file above, so an update is
something you choose rather than something that happens when the host reboots.
The web vault is bundled into the server image, so one pull updates both.

Watch the
[releases page](https://github.com/dani-garcia/vaultwarden/releases), read the
notes for breaking changes, then:

```bash
docker compose pull
docker compose up -d
```

## The full `.env`

Everything above, in one file. Replace `DOMAIN`, the `ADMIN_TOKEN` hash and
`IP_HEADER` with yours:

```ini
DOMAIN=https://vault.example.com
IP_HEADER=X-Forwarded-For

SIGNUPS_ALLOWED=false
INVITATIONS_ALLOWED=false
SIGNUPS_VERIFY=true

ADMIN_TOKEN='$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>'
ADMIN_RATELIMIT_SECONDS=300
ADMIN_RATELIMIT_MAX_BURST=3
ADMIN_SESSION_LIFETIME=20

SENDS_ALLOWED=false
EMERGENCY_ACCESS_ALLOWED=false
ORG_CREATION_USERS=none
SHOW_PASSWORD_HINT=false
PASSWORD_HINTS_ALLOWED=false

LOG_FILE=/data/vaultwarden.log
LOG_LEVEL=warn
```

## Final checklist

- `https://` loads with a valid certificate; plain HTTP does not serve the vault.
- The container port is bound to `127.0.0.1`, not `0.0.0.0`.
- Registration is refused in a private window.
- `/admin` demands a token, and the token is stored as an Argon2id hash.
- Signup email hints are off; unused features (Sends, emergency access, org
  creation) are off.
- `fail2ban-regex` matches a real failed-login line, and a test ban hits the
  attacker's IP.
- `/data` is owner-only, and an encrypted backup of the whole directory exists
  off the host — and you have restored it once.
- The image is pinned to a version you chose.

## What this does not cover

This hardens Vaultwarden and its container. It does not harden the Docker daemon,
the host's firewall, SSH, or the kernel. Treat those separately.
