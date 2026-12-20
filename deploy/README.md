# Deployment

## Application image

The root Dockerfile builds the TypeScript frontend and copies only compiled web
assets into a Python runtime. Python dependencies install from a hash-locked
requirements file. The application runs as UID/GID 10001 and serves both the UI
and `/api` on port 8080. It needs no Docker socket or privileged mode.

```sh
docker build -t nyctr:dev .
```

The Dockerfile supports local builds; CI builds and smoke-tests the packaged
application against PostgreSQL on AMD64 and ARM64. The [release workflow](../docs/releases.md)
publishes versioned multi-platform images with SBOM/provenance metadata after
its release checks pass. Use a digest from a completed publication; the presence
of the workflow does not imply that a public release image already exists.

## Encryption key

An administrator can type a key into the console for a source, the model or a
notice signature. Nyctr stores it encrypted in the database. The key that
unlocks it is a separate file, so the database alone is not enough to read what
was typed. Installations that keep naming server secrets (`NYCTR_CONNECTOR_SECRET_*`,
`NYCTR_MODEL_SECRET_*`, `NYCTR_NOTICE_SECRET_*`) need no key file and no extra
volume, and nothing here changes for them.

### Where the key comes from

There are two choices. The first one that applies is used.

1. **A key file you provide.** Set `NYCTR_SECRET_KEY_FILE` to its absolute path,
   for example a mounted Secret. It wins over everything else. Nyctr never
   creates, replaces or writes it, and never falls back to another key if it
   cannot be read. You rotate it yourself.
2. **A key Nyctr makes.** On its first start with no saved keys, Nyctr makes a
   key at `<NYCTR_DATA_DIR>/keys/secrets.key`. The image sets
   `NYCTR_DATA_DIR=/var/lib/nyctr` and `NYCTR_DATA_DIR_MOUNTED=true`, so Nyctr
   makes the key only when `/var/lib/nyctr` is a volume of its own. The image
   creates that directory with mode 0700 for UID/GID 10001.

With neither, typing keys in the console stays unavailable and the console says
so: "Nyctr has nowhere lasting to keep its key. Mount a volume at /var/lib/nyctr,
or provide a key file." Everything else works.

The production Compose file mounts a named volume, `nyctr-data`, at
`/var/lib/nyctr`. It is separate from `live-data`, which holds the database. To
use a key file you provide, add a read-only mount and set `NYCTR_SECRET_KEY_FILE`
to its path:

```yaml
services:
  nyctr:
    environment:
      NYCTR_SECRET_KEY_FILE: /etc/nyctr/keys/secrets.key
    volumes:
      - ./keys:/etc/nyctr/keys:ro
```

Mount the folder that holds the file, not the file itself. A single-file mount
keeps pointing at the old file when you replace it, so a new key would not be
seen until the container is recreated.

The file must belong to UID 10001 with mode 0600 (or 0400), or to root with group
10001 and mode 0440 (how a Kubernetes Secret is mounted). A file that belongs to
your own host user is refused, and the saved keys show as locked.

On Kubernetes, use `secretKey.existingSecret` or `persistence.enabled`; see the
[chart README](../charts/nyctr/README.md#keys-typed-in-the-console).

### What the console says at start

Starting never fails because of the key. Sources, the model and notices that use
a typed key stop and say why. Nothing is sent without its key, and a source that
cannot be read stops collecting.

| What Nyctr finds | What happens |
| --- | --- |
| Demo mode | Nothing is read or made. Typing keys is off |
| A key file you provide, readable | Ready. The card says the key comes from the server |
| A key file you provide, unreadable or wrong | Locked. Nyctr does not make another key |
| A key Nyctr made, matching the database | Ready |
| A key that does not open what is saved | Locked: restore the matching file, or remove the saved keys and type them again |
| No key and no saved keys | Nyctr makes one, and asks you to back it up |
| No key but saved keys exist | Locked. Nyctr never makes a key over saved ones. Restore it from your backup |
| No lasting directory, or not a volume of its own | Typing keys is unavailable; server secrets still work |

The key file is read again on each use, so restoring a missing file works at the
next use without a restart. A key is made at start, and again right after Forget.

### Making your own key file

To prepare a file, initialize it once on a new volume. The command runs as
UID/GID 10001 and prints no key:

```sh
docker build -t nyctr:dev .
docker volume create nyctr-keys
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --mount type=volume,src=nyctr-keys,dst=/var/lib/nyctr \
  --entrypoint python nyctr:dev -m nyctr.secret_key init /var/lib/nyctr/secrets.key
```

It needs an existing private directory, writes a 0600 file and syncs the file and
directory. It refuses any existing path, including a damaged or partial file.
Mount that volume read-only and set `NYCTR_SECRET_KEY_FILE` to the file.

A key file holds one to three distinct generated keys, one per line. The first
encrypts and all of them decrypt. The file must be a regular file owned by the
process or root, with no world access and no group or other write. Operator
projected symlinks work; keep their directory away from untrusted writers. Do
not put the key in the image, the database, the container's writable layer or
`/tmp`, and do not mount tmpfs, ramfs or an emptyDir at `/var/lib/nyctr`, which
disappear when the container is replaced. Nyctr refuses to make a key in most of
these places, but cannot always tell a disk-backed emptyDir from a lasting
volume, so do not rely on the refusal.

### Back up as a pair, store apart

The key and the database are a pair. Neither is any use without the other. Back
them up on the same schedule, and **store them apart**: separate volumes, and
separate backups or a password manager. Then a stolen database backup holds no
usable keys. Keep old backups of the key as long as you keep the database backups
they open.

To back up: take the key file backup first, then the database backup. Do not
make a new key or re-encrypt until both have finished. Rotating the key replaces
the old one, so after any rotation take a new key backup straight away. A
database backup made before the rotation needs the old key.

The database backup is a custom-format dump. From the repository root, with the
production Compose file and env file (`NYCTR` stands for that command below):

```sh
NYCTR="docker compose --env-file .env.production -f compose.yaml -f deploy/compose/compose.production.yaml"
$NYCTR exec -T database pg_dump -Fc -U nyctr nyctr > nyctr.dump
```

To restore into a new Nyctr, in this order. Keep `nyctr.dump` and `secrets.key` in
the current folder. The database is reachable only on the Compose network, so
both steps run through Compose:

```sh
# 1. Restore the database first.
$NYCTR up -d database
$NYCTR exec -T database pg_restore --clean --if-exists -U nyctr -d nyctr < nyctr.dump

# 2. Put the key file into the new data volume before Nyctr starts. A new volume
#    is already owned by 10001 with mode 0700, and this runs as that user. The
#    keys folder is 0700 and the file is 0600.
$NYCTR run --rm -T --no-deps --entrypoint sh nyctr -c '
  umask 077 && mkdir -p /var/lib/nyctr/keys && cat > /var/lib/nyctr/keys/secrets.key' < secrets.key

# 3. Then start Nyctr.
$NYCTR up --build -d
```

If the order is reversed, Nyctr starts without the key file. Where the database
already holds saved keys, it starts locked and makes no key. On an empty database
it makes a key of its own, and once the database is restored it is locked with a
different key. In both cases, put the key file in as in step 2 and restart Nyctr
with `$NYCTR restart nyctr`. A key it made in the meantime is replaced by the file.

**If the key is lost, every typed key is gone for good.** Nyctr keeps running.
Sources, the model and notices that used a typed key then need it typed again,
after an administrator chooses **Forget saved keys** (below). Server secrets are
unaffected.

Encryption protects against theft of the database alone. Anyone who controls the
host, the volumes or the Nyctr process can read both the key and what it opens.

### Rotating the key

- **A key Nyctr made.** An administrator chooses **Make a new key** on the Saved
  keys card. Nyctr writes the new key beside the old one, re-encrypts every saved
  key in one step, and only then drops the old one. A stop at any point leaves a
  file that still opens what is saved. Take a fresh backup of the key afterwards.
- **A key file you provide.** Nyctr does not write it. Provide a file with the new
  key first and the old one second, choose **Re-encrypt saved keys**, then provide
  a file with only the new key. Re-encrypt holds saving back first. A save
  already under way finishes first and is re-encrypted with the rest. A save
  that arrives meanwhile is refused with "Nyctr is still writing its key", saves
  nothing, and works once Re-encrypt is done. If Nyctr cannot open the key folder,
  Re-encrypt changes nothing and the card says the saved keys are locked.

### Losing the key

If the key volume was replaced with an empty one, Forget still works for the key
Nyctr generates. It makes the missing `keys` folder itself, inside the data
directory (`/var/lib/nyctr`, or `/var/lib/nyctr/data` with the chart), with mode
0700, and records in the activity record that there was no key file to set aside.
A `keys` path that is a link or a file is still refused. A key file you named
yourself still needs its own folder: Forget does not make it, and is refused with
the locked sentence until you do.

Choose **Forget saved keys** on the card and type the word `forget`. It removes
every saved key and its check in one step, and is recorded in the activity record
without any key. Affected sources, the model and notices then ask for their key
to be typed again. Nyctr makes its new key straight away, so typing works without
a restart. If it cannot, the card says to restart Nyctr, which then makes the key. A
required volume that is missing is the exception: put the volume back before the
restart, because Nyctr makes no key where it would not last.
Nyctr never makes a key file you named: that file is used again, and if it was
lost the card says to give Nyctr a new key file, which is read the next time a key is used.
If you lose the file before using Forget, Nyctr still holds a check for it, so a new file
cannot open anything: restore the old file, or use Forget first, then give the new one.

If the old file can still be read, Nyctr keeps it: it renames it to
`secrets.key.forgotten-<UTC time>` with mode 0600 in the same directory, so a key
restored from the wrong backup is not lost. This applies only to a key Nyctr
made. A key file you provide is left in place and never renamed, so keep your own
copy of it. The activity record notes that the
file was set aside. A damaged file is never overwritten;
move it away yourself first. Delete the renamed file once you no longer need it.

### Containers and tests

A standalone `docker run` needs the same explicit volume. Removing a container
keeps a named volume; removing the volume deletes the key. A new named volume
keeps the image directory's mode and owner. A bind directory must already belong
to UID/GID 10001 with mode 0700.

An opt-in test runs the real image as UID 10001 with a read-only root. It makes a
key, replaces the container, loses the key volume, restores it, kills the process
during startup, and starts with a key file provided. All values are made up:

```sh
NYCTR_DOCKER_LIFECYCLE=1 python -m pytest tests/deployment/test_docker_lifecycle.py
```

## Local demo

Run `docker compose up --build -d` from the repository root. PostgreSQL must be
healthy before the application starts. The application has a read-only root
filesystem, a small temporary filesystem, dropped Linux capabilities and no
new privileges. PostgreSQL is available only on the Compose network.

The known demo accounts and data are explicitly enabled by `NYCTR_MODE=demo` in
the local Compose file. The app port binds only to `127.0.0.1`. Do not make that
demo service public or attach real provider secrets to it.

## Live Compose configuration

Use `.env.production.example` and the production override shown in the README.
The override uses a separate named database volume, and a second named volume,
`nyctr-data`, for the key that unlocks typed keys. Back up both, and store them
apart (see Encryption key above). The app also records its
database mode and rejects cross-mode reuse. Keep the PostgreSQL password
URL-safe, because it is interpolated into the connection URI; hexadecimal
random output is suitable. Do not change a database volume's initial password
by editing environment variables alone; rotate the existing database user's
password explicitly and then update the application configuration.

Terminate HTTPS at an ingress/reverse proxy and set `NYCTR_PUBLIC_URL` to the
external origin. Keep `NYCTR_COOKIE_SECURE=true`. The production override keeps
the application localhost binding so a host reverse proxy can reach it. Adapt
that binding deliberately if the reverse proxy runs in another container.

To give members their own address, set `NYCTR_PORTAL_URL` to a second HTTPS
origin on a different host, serve both names from the reverse proxy to the same
application, and add `<portal>/api/auth/oidc/callback` to the identity
provider's allowed redirects. The reverse proxy must pass the original `Host`
header through for both names, including any port: Nyctr tells the addresses
apart by it, and a proxy that replaces it with the upstream's name makes every
request look like the console's. What each address allows is described under
"Two addresses" in the [security model](../docs/security-model.md).

The first deployment either bootstraps a local administrator from environment
or uses configured OIDC. Remove local bootstrap credential environment values
after provisioning. They are not an account password-rotation interface.

For a private console CA, prepare a PEM bundle containing **both the private
console CA certificates and public CA roots**, mount it as read-only, and set
`NYCTR_CONNECTOR_CA_BUNDLE` to its container path in a local Compose override.
This bundle replaces the default CA trust for all connector clients, including
NextDNS; a private-only bundle prevents verification of public provider
certificates. Keep the combined bundle's certificates updated. Leave this setting
unset when all connector certificates are already publicly trusted. The server
must also explicitly allow the console's hostname through
`NYCTR_CONNECTOR_HOSTS`. NextDNS uses its fixed official HTTPS origin.

### Trusted reverse proxies and login limits

Set `NYCTR_TRUSTED_PROXIES` to the comma-separated **actual proxy peer IP addresses
seen by the application**. The production Compose override requires this value.
It accepts only addresses and ranges. For example, use
`NYCTR_TRUSTED_PROXIES=10.42.0.10,10.42.0.11` only if those are your trusted proxies.

The list used to be called `FORWARDED_ALLOW_IPS`, the web server's own name for
it. That name is still read for this release when `NYCTR_TRUSTED_PROXIES` is
unset or empty; Nyctr then writes a warning at start and shows one in Setup. If
both are set, `NYCTR_TRUSTED_PROXIES` wins. Move to the new name: under its own
name the list is unknown to the web server.

Always start the web server with `--no-proxy-headers`. The image, the chart,
Compose and the commands in this repository do. A server started by hand
without that flag runs the web server's own forwarded-header handling, which
believes `127.0.0.1` by default and rewrites the peer before Nyctr sees it.
Nyctr's own name for the list keeps that harmless only when no proxy runs on
the server's own host. It is not safe in two cases: with a proxy on the same
host, where a passed-on `X-Forwarded-For: 192.0.2.99, 127.0.0.1` makes Nyctr
take the forged `192.0.2.99`; and while the old name is set, where the web
server believes the whole list.

The list must be exact addresses or bounded ranges. A list that covers every
address, such as `0.0.0.0/0` or `::/0`, is refused at start like `*`.

Do not use `*`, a client network, or a shared container/cluster subnet. (The Helm
chart accepts a bounded range only together with its NetworkPolicy, and only
when you have made sure that nothing but your proxies can reach the pod; Compose
has no such control.) Docker
port forwarding or ingress networking can change the peer address the container
sees; confirm it from connection/access logs before configuring trust. Trust a
NAT/bridge address only when network controls ensure that every connection from
it must pass through your trusted proxy.

Nyctr works out the client's address itself, and the image starts the web server
with its own forwarded-header handling off (`--no-proxy-headers`) and with only
itself on the web server's own list. A peer that is
not listed is the client and its headers are ignored. For a listed peer, Nyctr
reads `X-Forwarded-For` from the right and takes the entry at position
`NYCTR_PROXY_HOPS` (default 1), the one your own proxy wrote; entries to its left
came from the client and are never read. A missing or malformed entry gives no
address, and so does an entry to its right that is not a listed proxy. The
sign-in limit counts by that address, with a separate per-account
quota. If the proxy is not listed, all its users share one 60-attempt quota, and
so do all requests that have no address.

Your proxy must **write the address it saw** as the last entry, by appending it
or by replacing the header. What is in front of the proxy must **keep the
client's address**: a load balancer or NAT that replaces it leaves the proxy
nothing else to write. For a single Nginx proxy terminating HTTPS, either
`$remote_addr` or `$proxy_add_x_forwarded_for` does it:

```nginx
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Forwarded-Proto $scheme;
```

With more than one proxy, set `NYCTR_PROXY_HOPS` to their number and **list every
one of them** in `NYCTR_TRUSTED_PROXIES`. The edge writes the client's address and
the inner proxy appends the edge's. Nyctr checks that each entry to the right of
the one it reads is a listed proxy, so a client that reaches the inner proxy
without passing the edge gets no address, and so does everyone while the edge is
not listed. One limit remains: a client whose own address is inside a listed
range, and which can reach an inner proxy directly, passes for a proxy and can
name any address. Keep direct application access restricted to your
proxies using the loopback binding, firewall rules, or Kubernetes NetworkPolicy;
a peer that arrives under a listed address is believed. If your edge's
addresses cannot be listed (a large public network), leave `NYCTR_PROXY_HOPS=1`:
everyone behind that edge then appears at the edge's address, which is wrong for
them but cannot be forged. With a higher count and the edge unlisted, nobody
gets an address.

Nyctr does not read `X-Forwarded-Proto`. Cookies and sign-in follow the exact
external `NYCTR_PUBLIC_URL` and the secure-cookie setting, whatever a proxy
reports; setting the header is harmless and not needed.

To check the path, sign in as an administrator and open Setup, This
installation, "The address Nyctr sees for you".

## Kubernetes / GitOps

The same image can run behind your existing ingress or Gateway API service.
Initial requirements:

- One replica, container port 8080, UID/GID 10001 and read-only root filesystem.
- A writable temporary mount and PostgreSQL accessible through a secret-backed
  `NYCTR_DATABASE_URL`.
- `NYCTR_MODE=live`, HTTPS public URL, secure cookies and local bootstrap or OIDC.
- `NYCTR_TRUSTED_PROXIES` set to the trusted ingress peer addresses and
  `NYCTR_PROXY_HOPS` to the number of your proxies, the server started with
  `--no-proxy-headers` as the image does, and direct application access
  restricted as described above.
- Provider credentials injected from Kubernetes Secrets/External Secrets; never
  bake tokens or API keys into the image.
- Readiness/liveness probes on `/api/health` and network policy permitting only
  the intended database, identity provider and configured provider endpoints.

Use the [Helm chart](../charts/nyctr/README.md) for the supported templates, values,
and Secret-reference contracts. The chart uses an existing PostgreSQL database;
database provisioning, backups, and identity-provider administration remain with
the operator. It supports optional Ingress or Gateway API HTTPRoute resources,
one application replica, and explicit proxy/network settings.

Chart rendering and isolated kind installation are automated checks. They do not
establish compatibility with a particular private cluster, ingress controller,
or identity provider. Independent acceptance testing uses local Docker fixtures
only; see [the test handoff](../docs/testing/cloudex.md). No homelab deployment is
performed by the release or test workflows.

## Operations and limits

Back up PostgreSQL and validate recovery before relying on collected history.
The initial schema migrates during startup. Keep one application replica during
alpha; concurrent migration and worker orchestration are not production-ready.
The current collectors run on demand. There is no schedule worker or event
receiver yet. Inbox expiry hides old requestable events but is not a retention
purge job; request/audit evidence persists until later retention tooling.

Logs and backups may contain sensitive network identifiers. Apply appropriate
access controls and retention to both. Never expose a development server or
demo credentials through a public ingress.
