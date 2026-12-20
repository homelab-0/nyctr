# Nyctr Helm chart

This chart packages the self-hosted alpha as **one application replica** with an
external PostgreSQL database. It creates a hardened Deployment, ClusterIP
Service, ServiceAccount without an API token, and an optional ingress
NetworkPolicy. It can also create either an Ingress or a Gateway API HTTPRoute.
TLS termination, PostgreSQL, identity-provider setup, credentials, and Gateway
infrastructure remain separately managed.

The chart does not install a database operator, separate worker, AI service or
model gateway. A default installation is read-only, collects every 15 minutes and
has the assistant off; [three explicit settings](#what-nyctr-may-change-and-do-on-its-own)
change that. Validation covers offline rendering and isolated test fixtures; it
does not establish compatibility with a private homelab, real gateway, or real
IdP.

## Requirements and image selection

- Kubernetes 1.28 or later. Gateway routing additionally needs Gateway API 1.2+
  standard CRDs and a controller supporting HTTPRoute request timeouts.
- Helm. Rendering is tested with Helm 3.22.1 and 4.3.1.
- An image you have actually built or obtained from the project's release
  workflow. `ghcr.io/homelab-0/nyctr` is the default repository, **not a claim that
  a particular tag has been published**. Set exactly one explicit `image.tag` or
  `image.digest`; there is no implicit tag and `latest` is rejected. A digest is
  preferable for a reproducible deployment.
- A dedicated, writable PostgreSQL database for live mode. Read-only describes
  provider access; Nyctr still writes its own sessions, evidence, and audit data.

Default values intentionally fail validation until the image and live deployment
settings are explicit. The alpha stays at one replica and uses `Recreate`, so an
upgrade can interrupt service. Horizontal scaling and zero-downtime migration
are not supported by this chart.

## Existing Secrets

Provision Secrets in the **same namespace** using your existing secret manager,
External Secrets, SOPS workflow, or another appropriate mechanism. This chart
does not create Secret objects, generate passwords, or accept inline credentials.

| Purpose | Values | Expected Secret content |
| --- | --- | --- |
| PostgreSQL | `database.existingSecret`, `database.urlKey` | A complete `postgresql+psycopg://…` connection URL |
| Optional local bootstrap | `auth.local.bootstrap.existingSecret`, `emailKey`, `passwordKey` | Administrator email and a password of at least 12 characters |
| OIDC | `auth.oidc.existingSecret`, `clientSecretKey` | Confidential application client secret |
| Provider credential | Each `connectors.secrets` entry | API key selected by that entry's `key` |
| Key for typed keys (optional) | `secretKey.existingSecret`, `key` | A key file made as in the [deploy README](../../deploy/README.md#making-your-own-key-file), one to three lines |
| Private console trust | `connectors.caBundle.existingSecret`, `key` | Combined PEM bundle containing private CA and required public roots |

Configure database authentication and TLS at PostgreSQL and in the connection
URL. Helm cannot inspect Secret contents or establish connectivity. Missing
Secrets/keys prevent the pod from starting; invalid database/authentication
configuration is rejected by the application. Use separate databases for live
and demo mode, and preserve the external database when upgrading or uninstalling.

## Live configuration with Authentik and Envoy Gateway

The following is a **shape to adapt**, with fictional domains, proxy IPs, labels,
and Secret names. Replace the image tag with a built/published tag. Confirm the
actual Envoy peer addresses and pod labels in your cluster; this example does not
discover them.

```yaml
image:
  tag: sha-REPLACE_WITH_PUBLISHED_COMMIT
publicUrl: https://nyctr.example.org
forwardedAllowIps:
  - 10.42.0.10
database:
  existingSecret: nyctr-database
  urlKey: database-url
auth:
  local:
    enabled: false
  oidc:
    enabled: true
    issuer: https://auth.example.org/application/o/nyctr/
    clientId: nyctr
    existingSecret: nyctr-oidc
    adminGroups: [nyctr-admins]
    allowedGroups: [nyctr-members]
httpRoute:
  enabled: true
  parentRefs:
    - name: internal
      namespace: networking
      sectionName: https
networkPolicy:
  ingressFrom:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: envoy-gateway-system
      podSelector:
        matchLabels:
          app.kubernetes.io/name: envoy
```

Set the IdP's exact issuer URL, including a trailing slash if it has one. The
redirect URI is `https://nyctr.example.org/api/auth/oidc/callback`. Configure the
IdP to include the trusted groups as a list in the **signed ID token**; a claim
present only in userinfo is not sufficient. `auth.oidc.groupsClaim` defaults to
`groups`. Empty `allowedGroups` permits any valid identity from that issuer, so
use an explicit list for a restricted workspace. Configured administrator groups
are also allowed to sign in.

The Gateway must already have an HTTPS listener and its certificate. Its
`allowedRoutes` must permit routes from Nyctr's namespace. The chart's required
`sectionName` selects a listener but cannot prove that the referenced listener
uses HTTPS. Verify the route's `Accepted`/`ResolvedRefs` conditions and the actual
TLS connection. The HTTPRoute hostname is derived from `publicUrl`; its default
100-second request timeout accommodates the current bounded collection request.
See the [Gateway API HTTPRoute reference](https://gateway-api.sigs.k8s.io/reference/api-types/httproute/).

For a traditional Ingress, disable HTTPRoute and configure:

```yaml
ingress:
  enabled: true
  className: your-ingress-class
  tlsSecretName: nyctr-tls
```

Both routing options are mutually exclusive. The Ingress hostname also comes
from `publicUrl`. Configure HTTPS redirect and a request timeout of at least
100 seconds in your ingress controller. If you already manage routing outside
the chart, leave both disabled and target the ClusterIP Service.

### A separate address for members

```yaml
publicUrl: https://nyctr.example.org    # the console, for administrators
portalUrl: https://blocked.example.org  # where members go about a blocked site
```

With `portalUrl` set, the HTTPRoute or Ingress carries both hostnames to the same
Service, and the Ingress TLS secret must be valid for both. Before deploying:

- Add `https://blocked.example.org/api/auth/oidc/callback` to the identity
  provider's allowed redirects, next to the console's. Sign-in returns to the
  address it started from.
- Create DNS for the second name. An annotation such as
  `external-dns.alpha.kubernetes.io/hostname` needs both names.
- Make sure your gateway or ingress passes the original `Host` header to the
  pod, which is the default for both. Nyctr tells the addresses apart by it.
- Use two different hostnames. Two ports of one hostname are refused, because
  a browser shares cookies between them.

On the portal address every session has member rights, including an
administrator's, so the console cannot be reached through it. On the console
address a member is not signed in and is sent to the portal. This narrows what
a session can do on each name. It is a network boundary only if you also route
the two hostnames separately, because the application tells them apart by the
Host header. See "Two addresses" in the
[security model](../../docs/security-model.md).

### Proxy identity and network restrictions

Live mode requires `forwardedAllowIps`: IPv4/IPv6 addresses of trusted proxy
peers **as seen by the application**. The chart rejects wildcard trust and
hostnames.

Exact addresses are the default and the safest choice. Gateways whose proxy pods
get a new address on every restart (Envoy Gateway, most ingress controllers)
make an exact list impractical, so a range is accepted under two conditions:

- `networkPolicy.enabled` is true. The policy's `ingressFrom` should then decide
  who can open a connection at all, and the range only says that those peers'
  forwarding headers are believed.
- The range is no wider than `/16` for IPv4 or `/48` for IPv6, for example the
  cluster's pod network.

Enabling the policy is necessary but it is not a guarantee, and the chart cannot
check the rest. Before trusting a range, make sure that only your proxies can
reach the pod:

- `ingressFrom` selects the proxy pods and nothing else. A peer it admits that
  sits inside the range can claim to be any client.
- No other NetworkPolicy, or policy of your network plugin, selects the Nyctr
  pod and admits more. Kubernetes adds the allowances of every policy that
  selects a pod together.
- Your network plugin enforces NetworkPolicy. Where it does not, the policy
  is ignored.

If you cannot establish all three, use exact proxy addresses.

Those three cover who can connect to the pod. A client that reaches Nyctr
through your proxy from an address inside the trusted range, such as another pod
in the same cluster, is recorded under its own address: see the next section.

```yaml
forwardedAllowIps:
  - 10.42.0.0/16
networkPolicy:
  enabled: true
  ingressFrom:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: envoy-gateway-system
      podSelector:
        matchLabels:
          app.kubernetes.io/name: envoy
```

### Which address Nyctr takes for a client

Nyctr works out the client's address itself; the web server no longer does.
The chart passes `forwardedAllowIps` to Nyctr as `NYCTR_TRUSTED_PROXIES`, a name
the web server does not read, so its own forwarded-header handling never learns
the list.

1. A peer that is not in `forwardedAllowIps` is the client. Its headers are
   ignored.
2. For a peer that is, Nyctr reads `X-Forwarded-For` from the right and takes
   the entry at position `proxyHops` (default 1): the one your own proxy wrote.
   Entries to its left came from the client and are never read. Every entry to
   its right must itself be in `forwardedAllowIps`.
3. A missing or malformed entry, or an entry to the right that is not a listed
   proxy, gives no address. Such requests share one sign-in quota, and no
   device is recognised for them.

What you must provide:

- **The proxy appends the address it saw** to `X-Forwarded-For`, or replaces the
  header with it. Most gateways and ingress controllers do so by default.
- **The edge keeps the client's address.** If a load balancer or node in front
  of the proxy replaces the client's address with its own, the proxy can only
  write that one, and every member appears at it.
- **More than one proxy** (an edge in front of the gateway): set `proxyHops`
  to their number, and **list every one of them** in `forwardedAllowIps`. The
  edge writes the client's address and the gateway appends the edge's. Nyctr
  checks that each entry to the right of the one it reads is a listed proxy. A
  client that reaches the gateway without passing the edge has its own address
  there instead, and gets no address: a wrong address is worse than none. The
  same happens to everyone while the edge is missing from the list.
- **The limit that remains.** A client whose own address lies inside a listed
  range, and which can reach an inner proxy directly, passes for a proxy and
  can name any address. Nyctr cannot tell the two apart. Keep such clients
  from reaching the inner proxy, or list exact addresses, not a range.
- **An edge that cannot be listed** (a large public network, wider than the
  ranges the chart accepts): leave `proxyHops: 1`. Everyone behind that edge
  then appears at the edge's address, which is wrong for them but cannot be
  forged. With a higher count and the edge unlisted, nobody gets an address.

Nyctr does not read `X-Forwarded-Proto`. Its cookies and its single sign-on
return address follow `publicUrl` and `portalUrl`, whatever a proxy reports.
An unlisted proxy puts all its users in one sign-in quota; a list
that is too wide lets a peer in it name any address. See the
[deployment proxy guidance](../../deploy/README.md#trusted-reverse-proxies-and-login-limits).

To check the path, sign in as an administrator and open Setup, This
installation, "The address Nyctr sees for you". It shows the address, whether
the connection came from a listed proxy, and which entry was read.

Exact IP lists must be updated when proxy peer addresses change. Do not trust a NAT or
bridge address unless network controls guarantee that connections through it
come only from the intended proxies. Use the chart's NetworkPolicy or equivalent
existing controls to restrict direct access. The default policy is ingress-only,
and live mode requires explicit allowed peers when it is enabled. Your CNI must
enforce NetworkPolicy. The chart does **not** restrict egress; configure separate
egress rules for DNS, PostgreSQL, the IdP, and intended providers as appropriate.

### Optional local bootstrap and provider configuration

Instead of OIDC, enable local authentication and reference a bootstrap Secret:

```yaml
auth:
  local:
    enabled: true
    bootstrap:
      existingSecret: nyctr-bootstrap
```

After the administrator exists, remove the bootstrap Secret reference and set
`auth.local.existingAccount: true`. This explicitly acknowledges an already
provisioned database; it does not create an account or rotate its password.
The chart requires an administrator path: local bootstrap/existing account or
nonempty OIDC administrator groups.

Optional provider configuration is injected through Secret references:

```yaml
connectors:
  hosts: [console.example.internal]
  secrets:
    - envName: NYCTR_CONNECTOR_SECRET_UNIFI
      existingSecret: nyctr-unifi
      key: api-key
    - envName: NYCTR_CONNECTOR_SECRET_NEXTDNS
      existingSecret: nyctr-nextdns
      key: api-key
  caBundle:
    existingSecret: nyctr-connector-ca
    key: combined.pem
```

UniFi destinations require the explicit hostname allowlist. NextDNS uses its
fixed official origin. The mounted CA bundle **replaces** default trust roots
for both integration clients: include the required public roots along with the
private console CA. A private-only bundle can break NextDNS TLS verification.
It does not configure OIDC, PostgreSQL, or browser certificate trust. A provider
key alone never lets Nyctr change that provider; see the next section. Proxmox
and Pi-hole destinations also need their hostname in `connectors.hosts` and
their own `NYCTR_CONNECTOR_SECRET_*` entry.

### Keys typed in the console

An administrator can type a source, model or notice key into the console. Nyctr
stores it encrypted in the database, and a separate key file unlocks it. Pick
where that file comes from:

```yaml
# A key file you provide. It wins, is mounted read-only, and Nyctr never writes it.
secretKey:
  existingSecret: nyctr-secret-key
  key: secrets.key   # the entry in the Secret
```

```yaml
# Or a key Nyctr makes on its first start, kept on a volume.
persistence:
  enabled: true
  size: 64Mi
  storageClassName: ""        # empty uses the cluster default
  existingClaim: ""           # or name a claim you made yourself
```

The Secret becomes a read-only file and the chart sets `NYCTR_SECRET_KEY_FILE`
to it. The volume is mounted at `/var/lib/nyctr`. The
claim the chart makes is kept when the release is removed, because deleting it
deletes the key. If you set both, the Secret is used and the volume stays unused
for the key. Both are refused in demo mode.

The pod runs as UID 10001 with `fsGroup: 10001`. A new volume arrives owned by
root and writable by that group, and Nyctr will not keep a key in a directory
it does not own and others can write to. So with `persistence.enabled` the chart
sets `NYCTR_DATA_DIR=/var/lib/nyctr/data`, and Nyctr makes that folder inside the
volume itself, private to UID 10001. The key is then at
`/var/lib/nyctr/data/keys/secrets.key`. Back up the whole volume.

If the storage neither applies `fsGroup` nor lets UID 10001 write, Nyctr has
nowhere lasting to keep its key and the console says so. Do not run the pod as
root to get around that. The container test covers a volume handed over owned by
root and writable by the group. The chart ran on a local-path volume in a kind
cluster, not on a storage class that applies `fsGroup`.

**After restoring the volume.** The chart sets `fsGroupChangePolicy:
OnRootMismatch`, so Kubernetes does not rewrite permissions on an ordinary
restart. It does walk the whole volume when the volume's root does not match, as
with a volume restored from a backup or copied to a new claim. That walk adds
group write to the key file, and Nyctr refuses a key file the group can write, so
the console shows the saved keys as locked ("Nyctr's key file can't be read").
Before starting the pod, set the volume's root to group 10001 with mode 2770, so
Kubernetes finds it matching and does not walk it again. Set `data` and `keys` to
mode 0700 and `secrets.key` to 0600, all owned by UID 10001, and the saved keys
open again.

A key Secret that is missing, or lacks the named entry, does not stop the pod:
the console starts and shows the saved keys as locked, with the sentence for a
key file the server provides that can't be read, and to restore it. With nothing
saved after a Forget, the console says "Give Nyctr a new key file. It is read the
next time a key is used." instead. If Nyctr still holds a check for the old file,
it says to restore that file, or to use Forget saved keys before giving a new
one. Add the Secret and the next use picks it up.

With neither set, typing keys stays unavailable, and the console says Nyctr has
nowhere lasting to keep its key. Keys that name a server secret keep working. The
chart never makes a Secret for you and never uses `lookup`: a Secret made at
render time is replaced each time Flux or Argo applies the chart again, and that
would silently change the key and lock every saved key.

Back the key up as a pair with the database, and store the two apart. If the key
is lost, saved keys cannot be recovered; an administrator chooses **Forget saved
keys** and types them again. Rotation, the states the console shows and the
difference between a key you provide and one Nyctr makes are in the
[deploy README](../../deploy/README.md#encryption-key). Encryption protects a
stolen database on its own. It does not protect against someone who controls the
cluster, the volume or the pod. One replica only: two pods on separate volumes
would each make a key, and the console would show the mismatch as locked.

### What Nyctr may change and do on its own

Changes and the assistant are off by default. Scheduled collection is on: a
live installation collects every 15 minutes until an administrator changes the
schedule in the Console. Demo mode rejects every setting in this section and
never collects.

```yaml
# Integrations Nyctr may change. Only integrations that can change their source
# are accepted (today nextdns and unifi_network); the pod refuses to start on
# any other name.
providerWrites: [nextdns]

collection:
  # Optional starting interval, 60 to 86400 seconds, used until an administrator
  # saves a schedule in the Console. 0 or unset leaves the product default.
  intervalSeconds: 300
  nudge:
    # Optional. A Secret holding a token of 32 or more characters lets a network
    # console call /api/hooks/collect to ask for a collection now.
    existingSecret: nyctr-nudge
    tokenKey: nudge-token   # the key inside that Secret; this is the default

assistant:
  # Any OpenAI-compatible endpoint. Set both or neither.
  baseUrl: http://model-gateway.ai.svc.cluster.local:4000/v1
  model: local/reasoner
  # Optional, when the endpoint needs a key.
  existingSecret: nyctr-model
  apiKeyKey: api-key      # the key inside that Secret; this is the default
  # Optional. off (the default) sends no trace header to baseUrl. standard sends
  # only the traceparent header. proxy and proxy_body send that header and put
  # the other trace fields in the request body's metadata. See docs/model.md.
  trace: proxy
  # Optional. An administrator can also connect the model in the Console, on
  # these servers (besides baseUrl's own) and with these keys, named there by
  # envName. A bare name allows HTTPS on port 443 only; plain HTTP or another
  # port is written in full. Empty lists allow no other server and no other key.
  hosts: ["http://model-gateway.ai.svc.cluster.local:4000", llm.example.org]
  secrets:
    - envName: NYCTR_MODEL_SECRET_GATEWAY
      existingSecret: nyctr-model
      key: api-key
```

The pod cannot start if a referenced Secret lacks the named key, so set
`tokenKey` or `apiKeyKey` when your Secret uses a different one.

The guest cut-off rule and lock-out act at every collection, whatever started
it: the schedule, an administrator pressing Collect, or a nudge. The schedule is
on unless an administrator turns it off in the Console (Setup, This
installation), so once the cut-off rule is written and switched on it can cut a
guest off without anyone at the console. A nudge can do the same. With the
schedule off and no nudge, the rule and lock-out act only when an administrator
collects. The chart cannot turn the schedule off; that is done in the Console.

Turn changes on one integration at a time, after a read-only collection from it
looks right. With `providerWrites` set, Nyctr acts only on an administrator's
approval or written rule, and only in the ways listed in the
[security model](../../docs/security-model.md). The assistant receives a bounded,
redacted evidence pack and has no credentials; a plain-HTTP endpoint is accepted
for an in-cluster gateway, so keep that traffic inside the cluster. The chart
adds no egress rules: allow the pod to reach each provider and the model
endpoint yourself.

Environment-backed secret rotations require an application restart; changing
an existing Secret alone does not cause Helm to roll the Deployment. After
updating a Secret through your normal workflow, restart the Deployment or use a
separately managed restart controller. CA contents are mounted read-only; restart
as part of a coordinated trust rotation to avoid inconsistent in-flight requests.

## Helm and Flux usage

From `v0.1.0-alpha.2` each release publishes this chart to
`oci://ghcr.io/homelab-0/charts/nyctr` under the release version. The chart never
chooses an image: set `image.digest` to the digest recorded by the same release.
Render your nonsecret values for review first:

```sh
helm template nyctr oci://ghcr.io/homelab-0/charts/nyctr --version 0.1.0-alpha.2 \
  -n nyctr -f nyctr-values.yaml
helm upgrade --install nyctr oci://ghcr.io/homelab-0/charts/nyctr --version 0.1.0-alpha.2 \
  -n nyctr --create-namespace -f nyctr-values.yaml --wait --timeout 5m
```

From a repository checkout, use the chart path instead:

```sh
helm lint ./charts/nyctr -f nyctr-values.yaml --strict
helm template nyctr ./charts/nyctr -n nyctr -f nyctr-values.yaml
```

For Flux, point an `OCIRepository` at the published chart and put the same
nonsecret values in the HelmRelease. An outline is:

```yaml
apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata:
  name: nyctr
  namespace: nyctr
spec:
  interval: 15m
  layerSelector:
    mediaType: application/vnd.cncf.helm.chart.content.v1.tar+gzip
    operation: copy
  ref:
    tag: 0.1.0-alpha.2
  url: oci://ghcr.io/homelab-0/charts/nyctr
---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: nyctr
  namespace: nyctr
spec:
  interval: 10m
  chartRef:
    kind: OCIRepository
    name: nyctr
  values:
    # Insert the complete reviewed nonsecret configuration from above.
    image:
      digest: sha256:REPLACE_WITH_THE_RELEASE_DIGEST
```

This outline is intentionally incomplete until actual dependencies and values
are supplied. Ensure the namespace, database, and referenced Secrets exist before
reconciliation. The chart does not change Talos configuration or need privileged
pods, host paths, a container-runtime socket, or Kubernetes API credentials.
See the [Flux HelmRelease reference](https://fluxcd.io/flux/components/helm/helmreleases/).

## Isolated demos and verification

Known synthetic accounts require both `mode: demo` and
`demo.allowKnownCredentials: true`. Demo mode refuses Ingress/HTTPRoute, public
origins, proxy trust, OIDC, and live provider credentials. Use a dedicated
namespace/cluster and loopback-only port forwarding; ClusterIP is not an
authorization boundary against other workloads in the cluster.

`ci/demo-postgres-values.yaml` is for the isolated kind CI workflow. It expects
a locally loaded `nyctr:ci-smoke` image and an independently created **synthetic**
`nyctr-db` Secret with key `database-url`. `ci/demo-ephemeral-values.yaml` selects
a disposable SQLite emptyDir instead. That data disappears when the pod is
replaced; it is never accepted for live mode. Neither file selects a published
image or contains credentials. Keep PostgreSQL persistence validation in the
external-database test, not the disposable demo.

From the repository checkout, using the API development dependencies:

```sh
HELM_BIN=/path/to/verified/helm \
  services/api/.venv/bin/python -m pytest tests/deployment -q
helm lint ./charts/nyctr -f charts/nyctr/ci/live-values.yaml --strict
```

The offline tests render real manifests and reject conflicting routes, missing
secrets/authentication configuration, unsafe forwarding trust, inline credentials,
extra replicas, invalid image selection, and exposed demos. Container/kind tests
exercise synthetic data only. TLS routing, actual proxy identity, real provider
responses, IdP configuration, backup recovery, and upgrades require validation in
the intended environment before relying on the deployment.
