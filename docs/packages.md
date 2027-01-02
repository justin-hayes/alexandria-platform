# Packages

The `external-secrets` package installs External Secrets chart `3.0.0` from
`ghcr.io/external-secrets/charts` with the Bitwarden SDK server enabled and
push reconcilers off. Its local `components/external-secrets` source declares
`ClusterSecretStore bitwarden-platform`, limited to the explicit namespaces
`external-secrets`, `platform-gateway`, `tailscale`, `argocd`, and
`monitoring`;
`ClusterSecretStore bitwarden-mouseion`, limited to the explicit namespaces
`external-secrets` and `mouseion`; and the `platform-canary` and
`mouseion-canary` `ExternalSecret`s. Repository checks require every
`ExternalSecret` to use explicit `spec.data`, project- or component-scoped
`<scope>.<secret>.<key>` remote keys, `refreshInterval: 1h0m0s` with
`refreshPolicy: Periodic`, and target creation/deletion policies `Owner` and
`Retain`; they forbid `dataFrom.find`, `PushSecret`, inline CA bundles, and
namespace regex or selector allowlists.

The `platform-gateway` package installs `cert-manager-desec-webhook` chart
`2.0.2` from `ghcr.io/su541/helm` (OCI artifact
`oci://ghcr.io/su541/helm/cert-manager-desec-webhook`) into `cert-manager`,
with image `ghcr.io/su541/cert-manager-desec-webhook:2.0.2@sha256:5a196a9553b0eaa3cc597afe65188dcc180072638d70862e8d61e30ae7add591`
pinned by digest. Its local `components/platform-gateway` source declares the
`platform-gateway` Namespace; `ExternalSecret desec-token` reading
`platform-gateway.desec.token` into Secret `desec-io-token` key `token`;
namespaced Issuer `letsencrypt-production` using the Let's Encrypt production
ACME server `https://acme-v02.api.letsencrypt.org/directory` and DNS-01 through
webhook group `de.su541.acme`, solver `desec`; Certificate `wildcard-apps`
covering `*.apps.justinhayes.me` into Secret `wildcard-apps-tls` with
private-key rotation on renewal; and Role/RoleBinding
`desec-webhook:secret-reader` giving the webhook ServiceAccount
`desec-webhook-cert-manager-desec-webhook` get access only to Secret
`desec-io-token` in `platform-gateway`. Chart `2.0.2` unconditionally renders a
`<fullname>:secret-reader` Role/RoleBinding in the release namespace and has no
value to disable it, so the Application points its `secretName` value at the
unused name `desec-webhook-unused-token`; the only grant on `desec-io-token` is
the intended `platform-gateway` Role/RoleBinding. The `platform` AppProject also permits
the `kube-system` destination and the `APIService` kind solely because the chart
renders its authentication-reader RoleBinding in `kube-system` and its
`APIService` is cluster-scoped. The Gateway later consumes `wildcard-apps-tls`.
Repository checks forbid `ClusterIssuer` and HTTP-01 solvers. Cert-manager keeps
its default authoritative-nameserver check with no recursive-only option.

Pinned `cert-manager-desec-webhook` 2.0.2 source review: the solver reads only
the token Secret referenced by `apiKeySecretRef` in the Issuer's namespace (the
chart also reads the apiserver requestheader ConfigMap for delegated
authentication) and contacts the Kubernetes API server and the deSEC API at
`https://desec.io/api/v1/` to look up the responsible domain and manage TXT
records. It contacts no other hosts and sends no data elsewhere.

The `tailscale` package installs the Tailscale Operator chart `1.106.6` from
`https://pkgs.tailscale.com/helmcharts` into the `tailscale` namespace. The
Operator authenticates with the `tag:k8s-operator` tag; its proxies default to
`tag:alexandria-platform`; the API server proxy and Tailscale Ingress class are
disabled. Its local `components/tailscale` source creates the `tailscale`
Namespace and the `operator-oauth` `ExternalSecret`, which materializes the
chart's `operator-oauth` Secret keys `client_id` and `client_secret` from
Bitwarden keys `tailscale.operator-oauth.client_id` and
`tailscale.operator-oauth.client_secret`. The Namespace carries
`pod-security.kubernetes.io/enforce: privileged` because the Tailscale proxies
run privileged Pods: Talos enforces the `baseline` policy in a namespace
without the label. Rendered output
checks forbid Tailscale `Ingress` resources and OAuth credential Secrets or
values, and require any `Connector` to advertise only `192.168.0.240/32`;
private DNS is delivered by the `private-dns` package.

The `private-dns` package is a local-only catalog unit (not a chart package)
using the single local Git source `components/private-dns`. It
runs two CoreDNS `1.15.0` replicas in `platform-dns`, pinned by image digest
`registry.k8s.io/coredns/coredns:v1.15.0@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26`
with required pod anti-affinity so the replicas run on different Nodes. Its
Corefile loads an authoritative, non-recursive zone for `apps.justinhayes.me`
with no forwarder: `*.apps.justinhayes.me` answers A `192.168.0.240` with TTL
300, AAAA is NODATA, and every other name is refused. A `LoadBalancer`
`Service` with `loadBalancerClass: tailscale`,
`allocateLoadBalancerNodePorts: false`, hostname `private-dns` and
`tailscale.com/proxy-group: private-dns` exposes it as Tailscale Service
`svc:private-dns` on TCP and UDP 53 through the two-replica ingress
`ProxyGroup` `private-dns`. The cluster-scoped `ProxyClass` `private-dns`
requires `private-dns` ProxyGroup Pods to run on different Nodes using
`statefulSet.pod.affinity.podAntiAffinity` selecting
`tailscale.com/parent-resource: private-dns` and
`tailscale.com/parent-resource-type: proxygroup` on topology key
`kubernetes.io/hostname`; `ProxyGroup.spec.proxyClass` names it. Both the Service annotation
`tailscale.com/tags: tag:alexandria-platform` and `ProxyGroup.spec.tags` set
the tag the #60 policy auto-approves for `svc:private-dns`. Split DNS is not
part of this package.

The `gateway` package is a local-only catalog unit (not a chart package) using
the single local Git source `components/gateway`. It creates
the single shared `Gateway` `shared` in `platform-gateway` with class `cilium`,
requesting only address `192.168.0.240`; its one `HTTPS` listener on port 443
serves `*.apps.justinhayes.me`, terminates TLS with the `wildcard-apps-tls`
certificate Secret, and allows routes only from namespaces whose
`alexandria.io/gateway-access` label is `"true"`. It has no HTTP port 80
listener and declares no route. Its Application requires Argo prune
confirmation.

The `tailnet-route` package is a local-only catalog unit (not a chart package)
using the single local Git source `components/tailnet-route`. It declares a
cluster-scoped Tailscale `Connector`
`gateway-route` with two replicas and tag `tag:alexandria-platform`, advertising
only `192.168.0.240/32` with Tailscale's default subnet-router SNAT, plus a
cluster-scoped `ProxyClass` `gateway-route` whose required pod anti-affinity
keeps the two Connector Pods in the `tailscale` namespace on different Nodes.
Tailscale Operator 1.106.6 declares `Connector` and `ProxyClass` as
cluster-scoped, so neither carries a namespace; the Application's destination
remains `tailscale`, where the operator creates the Connector StatefulSet. The
`platform` AppProject allows both cluster-scoped kinds. Repository checks
reject any `Connector` that advertises a route other than exactly
`192.168.0.240/32`, configures an exit node or app connector, and any Tailscale
`Ingress`.

The `platform-smoke` boundary is split across two Applications in the `platform`
project, ordered in sync waves 7 and 8 after the existing catalog and both with
Argo prune confirmation. The boundary Application
(`components/platform-smoke-boundary`) creates the `platform-smoke` Namespace
with the exact WORKLOAD-02 labels: tenancy `platform`, workload `platform-smoke`,
lifecycle `active`, `alexandria.io/gateway-access: "true"`, and restricted Pod
Security enforce, audit, and warn pinned to `v1.36`. It also declares the
WORKLOAD-08 `ResourceQuota` (3 Pods, 2 Services, 0 PersistentVolumeClaims,
aggregate requests 250m CPU and 256Mi memory, aggregate limits 500m CPU and
512Mi memory), a consistent `LimitRange` with default requests 125m/128Mi and
default/max limits 250m/256Mi per container, a tokenless `platform-smoke`
`ServiceAccount` (`automountServiceAccountToken: false`), and default-deny
`CiliumNetworkPolicy` resources. The only policy allowances are the Cilium
Gateway Envoy (`fromEntities: [ingress]`) to front Pods on TCP 8080, with an L7
HTTP rule allowing only `GET` on `^/dial(\?[^#]*)?$` (exact path `/dial` with an
optional query string), front Pods to back Pods on TCP 8080
with an L7 HTTP rule allowing only `GET` on `^/hostname$`, and DNS to
`kube-system` `kube-dns` on TCP and UDP 53; Internet egress, undeclared ports,
`netexec` handlers such as `/shell` and `/shutdown`, and all other traffic
remain denied.

The restricted `platform-smoke` Workload Application (`components/platform-smoke`)
owns only the application resources: two Deployments (`front` and `back`), their
two Services, and `HTTPRoute` `smoke` for host `smoke.apps.justinhayes.me`
attached to Gateway `platform-gateway/shared` matching only `GET` on exact path
`/dial` routed to Service `front` port `8080`. Both Deployments use strategy
`Recreate` (no surge) to fit the WORKLOAD-08 quota and run `agnhost` `2.53` from
`registry.k8s.io/e2e-test-images/agnhost:2.53` pinned by manifest-list digest
`sha256:99c6b4bb4a1e1df3f0b3752168c89358794d02258ebebc26bf21c29399011a85` as
`/agnhost netexec --http-port=8080 --udp-port=8081`, with `/readyz` readiness
and `/healthz` liveness probes on port 8080 and the restricted security context
(non-root UID 65532, RuntimeDefault seccomp, no privilege escalation, all
capabilities dropped, read-only root filesystem). A required pod anti-affinity
on `alexandria.io/workload: platform-smoke` with topology key
`kubernetes.io/hostname` places the front and back Pods on different Nodes.
Front `/dial?host=back&port=8080&request=hostname` reaches the back Pod through
Service `back` and returns its hostname in the agnhost JSON `responses` array;
the controlled denied-traffic checks still reach the front Pod and prove that
Internet `1.1.1.1:443`, UDP `8081`, and port 80 are refused. `netexec` also
listens on UDP 8081, an undeclared port that the default-deny policy rejects,
and no PersistentVolumeClaims or privileged containers are declared.

`access` declares Argo CD's `HTTPRoute` for `argocd.apps.justinhayes.me`, from
the shared Gateway's HTTPS listener to Service `argocd-server` port 80, and
two `ExternalSecret`s labelled `app.kubernetes.io/part-of: argocd` so Argo CD
can read them: `argocd/argocd-dex-github` with the GitHub OAuth App's
`clientID` and `clientSecret`, and
`argocd/argocd-notifications-healthchecks` with `healthchecks-url` from
`argocd.notifications.healthchecks_url` in Bitwarden's `alexandria-platform`
project. The second has its own name because Ansible's Helm release owns
`argocd-notifications-secret`; Argo CD Notifications reads it once
`alexandria-infra` configures the webhook service. The `argocd` namespace, its
Gateway access label, the sign-in settings, the permissions and the network
restriction on `argocd-server` belong to `alexandria-infra`.

The `kubelet-serving-cert-approver` package is a local-only catalog unit (not a
chart package) using the single local Git source
`components/kubelet-serving-cert-approver`. Based on the
`alex1989hu/kubelet-serving-cert-approver` `v0.12.1` upstream
`deploy/standalone-install.yaml` manifest, it declares the
`kubelet-serving-cert-approver` Namespace with upstream labels and restricted
Pod Security audit, enforce, and warn labels, a ServiceAccount, a ClusterRole
`certificates:kubelet-serving-cert-approver`, a ClusterRoleBinding
`kubelet-serving-cert-approver` whose `roleRef` names that ClusterRole, and one
Deployment replica running
`ghcr.io/alex1989hu/kubelet-serving-cert-approver:0.12.1@sha256:445a8e5584f659701092d2ec8b625da8929dc75fe4d45274333bd9fe6db8fb75`
with `imagePullPolicy: IfNotPresent` and argument `serve`. Its only `signers`
rule approves the signer `kubernetes.io/kubelet-serving`, which repository
checks require for any role that may approve signers. The upstream events
ClusterRole and its RoleBinding in `default` are left out so the `platform`
project needs no access to `default`, and the upstream metrics Service is left
out because nothing reads it. The package approves the kubelet serving
certificates that let Metrics Server verify each Node. Recovery: the Deployment
is stateless and Git is its source
of truth. To restore an unavailable approver, re-sync or recreate its Argo CD
Application `kubelet-serving-cert-approver` from Git; when a replica runs it
revisits pending `kubernetes.io/kubelet-serving` CertificateSigningRequests
allowed by its ClusterRole. If the approver cannot approve, stop and do not
turn kubelet verification off in Metrics Server or pass a forbidden insecure
flag; roll back the Application and restore it from Git.

The `local-path-storage` package is a local-only catalog unit (not a chart
package) using the single local Git source `components/local-path-storage`.
Based on the `local-path-provisioner` `v0.0.39` upstream manifest, it declares the
`local-path-storage` Namespace with `pod-security.kubernetes.io/enforce:
privileged`, the default `StorageClass` `local-path` with `volumeBindingMode:
WaitForFirstConsumer` and `reclaimPolicy: Delete`, and the provisioner RBAC,
ConfigMap and Deployment. Every Node uses the data directory
`/var/mnt/local-path-provisioner`, configured in the provisioner ConfigMap
`nodePathMap` and mounted as a hostPath. The provisioner runs
`docker.io/rancher/local-path-provisioner:v0.0.39@sha256:1032cd465cdc5be1a30ac0516d19faa853effcb8affba6b5a3d9c71779dc54a7`;
helper Pods run
`docker.io/library/busybox:1.37.0@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028`.
This package is the only owner of the `local-path` class. Repository checks on
local files and rendered output reject a second default StorageClass, and any
default other than `local-path` with provisioner `rancher.io/local-path`.
Deleting the package deletes the provisioner but not the data directories, so
check that no volume is left first.

The `metrics-server` package is a local-only catalog unit (not a chart package)
using the single local Git source `components/metrics-server`. Based on the
`metrics-server` `v0.9.2` upstream manifest, it declares the `metrics-server`
Namespace with `pod-security.kubernetes.io/enforce: restricted`, the RBAC,
Service, one-replica Deployment and `APIService` `v1beta1.metrics.k8s.io`. Every
namespaced object, binding subject and the `APIService` point to the
`metrics-server` namespace; the only exception is the upstream RoleBinding
`metrics-server-auth-reader`, which stays in `kube-system` so Metrics Server can
read the API server authentication configuration there. The Deployment runs
`registry.k8s.io/metrics-server/metrics-server:v0.9.2@sha256:4d9d1c00911c693b5c17f5306c76955822a9c4b822ae6e8d37ff6829b5eadbd1`
with the upstream arguments unchanged (`--cert-dir=/tmp`, `--secure-port=10250`,
`--kubelet-preferred-address-types=InternalIP,ExternalIP,Hostname`,
`--kubelet-use-node-status-port`, `--metric-resolution=15s`), so it verifies
kubelet certificates. Repository checks forbid the `--kubelet-insecure-tls` and
`--deprecated-kubelet-completely-insecure` container arguments with or without
a value on local files and rendered output, so kubelet certificate verification
stays on. This package is the only owner of the `APIService`. The package holds
no state: to recover it, restore the Application `metrics-server` from Git.
Without it, only `kubectl top` and the `metrics` readiness gate stop working.

The catalog deliberately has no ApplicationSet, directory generator, recursive
hierarchy, speculative environment overlay, or mutable package reference.
Applications join the catalog only when built, and unique ascending sync waves
express their lifecycle order: cert-manager, external-secrets,
cert-manager-desec-webhook, tailscale-operator, private-dns, gateway,
tailnet-route, platform-smoke-boundary, platform-smoke, readonly-access, access,
kubelet-serving-cert-approver, local-path-storage, metrics-server,
mouseion-boundary, mouseion, monitoring, loki, log-collector.
Local resources in
chart-backed packages carry nonzero resource-level
`argocd.argoproj.io/sync-wave` annotations. Resources in positive waves apply
after their chart's CRDs and controllers, while resources in wave `"-1"` such
as network policies, `Role`/`RoleBinding` pairs and `PrometheusRule` resources
apply before the chart workloads and controllers so policies, permissions and
alert rules precede them. The exceptions to the positive-wave rule are
`operator-oauth`, which the Tailscale operator mounts and so applies before the
chart in the wave of its Namespace, Mouseion's `HTTPRoute`, which applies in
wave `"0"` with the chart's Deployments and Services so the public route does
not wait for the NLP model download, the monitoring package, whose Namespaces,
`ExternalSecret`s, `CiliumNetworkPolicy` resources and `PrometheusRule`
resources apply in wave `"-1"` before the chart workloads so default-deny,
allow policies and alert rules precede them while its `HTTPRoute`,
`ScrapeConfig`s and dashboard `ConfigMap` apply in wave `"1"` after the
chart's CRDs and controllers, and the `loki` and `log-collector`
packages, whose `CiliumNetworkPolicy` resources, collector events
`Role`/`RoleBinding` and `PrometheusRule` apply in wave `"-1"` before their
chart workloads so policies, permissions and alert rules precede them. Every child
Application sets `Prune=confirm` in both its `argocd.argoproj.io/sync-options`
annotation and `spec.syncPolicy.syncOptions`, and carries the
`resources-finalizer.argocd.argoproj.io` finalizer so deletion cascades.
Locally declared high-blast-radius resources (Namespaces, Gateway,
Certificates, and ClusterSecretStores) also carry the resource-level
`argocd.argoproj.io/sync-options: Prune=confirm` annotation. Chart-internal
webhook TLS Certificates are chart-managed and cannot carry local annotations.

Renovate opens update pull requests for the container images pinned in the
`local-path-storage`, `metrics-server` and `kubelet-serving-cert-approver`
Deployments without merging them automatically; Kubernetes API-version updates
are disabled, so it proposes only image updates. Because Renovate changes only
the image reference, the reviewer of such a pull request also updates the
pinned image assertions in `tests/test_validate_repository.py` and the version
and digest text in `docs/packages.md`, and compares the upstream manifests of
both versions and applies any other changed fields by hand. The `busybox`
helper image in the `local-path-storage` ConfigMap is still updated by hand.

The `mouseion-boundary` package is a local-only catalog unit using the single
local Git source `components/mouseion-boundary`, synced in wave 14 by an
Application in the `platform` project with Argo prune confirmation. It creates
the `mouseion` Namespace with the WORKLOAD-02 labels (tenancy `workload`,
workload `mouseion`, lifecycle `active`, `alexandria.io/gateway-access: "true"`)
and restricted Pod Security enforce, audit, and warn pinned to `v1.36`. It also
declares:

- a `ResourceQuota` with the WORKLOAD-05 aggregates (requests 6 CPU, 12Gi memory
  and 10Gi ephemeral storage; limits 10 CPU, 18Gi and 30Gi) and object ceilings
  (30 Pods, 10 Services, 20 ConfigMaps, 20 Secrets, 20 Jobs), plus 2
  PersistentVolumeClaims requesting at most 15Gi of storage;
- a `LimitRange` with the WORKLOAD-06 container defaults (requests
  100m/128Mi/256Mi ephemeral, limits 1 CPU/1Gi/2Gi) and maxima (4 CPU/8Gi/10Gi);
- a tokenless `mouseion` `ServiceAccount` with no Kubernetes permissions;
- a `default-deny` `CiliumNetworkPolicy` for both directions;
- the allowances below, selecting Pods by the chart's
  `app.kubernetes.io/name: mouseion` and `app.kubernetes.io/component` labels;
- the `alexandria-ca` `ConfigMap`, whose key `ca.crt` holds the public CA from
  `ansible/files/postgresql-ca.crt` in `alexandria-infra`;
- the two cache claims and three `ExternalSecret`s below.

| Claim | Size | Holds |
| --- | --- | --- |
| `mouseion-stanza` | 10Gi | Stanza models |
| `mouseion-huggingface` | 5Gi | Hugging Face models |

Both are `ReadWriteOnce` `local-path` claims, labelled
`alexandria.io/disposable: "true"`: the caches can be downloaded again and have
no backup (WORKLOAD-07). A `local-path` claim stays `Pending` until a Pod uses
it, so both carry `argocd.argoproj.io/ignore-healthcheck: "true"`.

| `ExternalSecret` and Secret | Secret key | Bitwarden name |
| --- | --- | --- |
| `mouseion-database` | `password` | `mouseion.database.password` |
| `mouseion-object-store` | `secret-access-key` | `mouseion.object-store.secret-access-key` |
| `mouseion-llm` | `api-key` | `mouseion.llm.api-key` |

All read through `ClusterSecretStore bitwarden-mouseion` every hour. Following
ADR 0210 section 2 in `mouseion`, the object store access key ID is a chart
value rather than a Secret, and there is no read-only database login.
The database password must be URL-safe. Repository checks require exactly these
claims and `ExternalSecret`s and reject any other one, or a raw Secret, in the
namespace.

| Pod | Allowed connection |
| --- | --- |
| web | from the Gateway on TCP 8080 |
| web | to NLP on TCP 50051 |
| web | to `192.168.0.15:5432` and `192.168.0.16:443` |
| web, NLP | to cluster DNS on UDP and TCP 53, for `**.cluster.local` and that Pod's internet hosts only |
| web | to `raw.githubusercontent.com`, `zenodo.org` and `api.openai.com` on TCP 443 |
| NLP | to `raw.githubusercontent.com`, `huggingface.co`, `cas-server.xethub.hf.co` and `us.aws.cdn.hf.co` on TCP 443 |

The internet hosts are those of Mouseion's cluster contract (ADR 0210 section 3),
by exact name. Hugging Face chooses its storage hosts, so a change there is a
reviewed policy change. The Nodes are admitted by the data-service admission
changes, applied before the move; until the operator applies those changes, the
`db01` and `obj01` firewalls refuse those connections.

Cilium's DNS-based FQDN policy enforces those names: each Pod may query only its
own exact hosts and names under `cluster.local`, and may open TCP 443 only to the
addresses its hosts resolved to. Both DNS policies require
`matchPattern: "**.cluster.local"` beside the exact names, so that Service names,
such as web's NLP Service, and search-suffix queries resolve. The leading `**.`
matches one or more labels; `*.` would match only one.
It does not inspect the HTTPS host name, so another host that shares one of
those addresses, such as behind a CDN, stays reachable at the IP level.

The workload folder `workloads/mouseion` holds the chart values, the release
metadata and the `mouseion` HTTPRoute. Repository checks treat only `values.yaml`
and `release.yaml` as chart inputs rather than Kubernetes resources. The
`HTTPRoute` `mouseion` carries resource sync-wave `"0"`, the same wave as the
chart's Deployments and Services, so the public route applies without waiting
for the NLP model download; the web server serves while the models download.
Repository checks require wave `"0"` for this route and reject wave `"0"` for
any other chart-backed local resource. The values map
`postgres.infra.justinhayes.me` to `192.168.0.15` and `s3.infra.justinhayes.me`
to `192.168.0.16` in the web Pod and name `alexandria-ca`. Repository checks
require exactly these policies, host aliases and CA name.

The `mouseion` Workload Application runs in the restricted `mouseion` project
in wave 15, with the same automated sync, prune confirmation and finalizer as
the other Applications. Its two sources are the published chart at
`oci://ghcr.io/justin-hayes/mouseion/chart` with `path: .` and no separate chart
name, at the exact version in `release.yaml`, with release name `mouseion` and
`helm.valueFiles: ["$values/workloads/mouseion/values.yaml"]`, and the platform
repository at `main`, path `workloads/mouseion`, with `ref: values`. The second
source both supplies `$values` and renders the folder's `HTTPRoute` `mouseion`
for `mouseion.apps.justinhayes.me`, attached to Gateway
`platform-gateway/shared` and routing all paths to Service `mouseion-web` port
8080. The values file is the one copy of Mouseion's chart values: repository
checks require `helm.valueFiles` to be exactly that single path and reject
`helm.values` and `helm.valuesObject` (inline values) and any other values-file
path, as well as a separate values file or `ref: values` for another
Application, a `mouseion` Application in another project, a chart version,
chart source URL or chart path differing from the pin, a release name other
than `mouseion`, and a route to another host or with another shape.

`release.yaml` pins the Mouseion release: its `follow` setting (`main` or
`hold`, initially `hold`), the chart version and manifest digest, the web and
NLP image digests, and the dictionary image digest and version. On `hold` the
updater does nothing; setting `main` resumes automatic main-build updates
(`alexandria-infra` ADR 0017 §3).
`values.yaml` is the complete set of chart values, with LLM features on using
model `gpt-5.6-luna`, reasoning effort `low`, idiom reasoning effort `medium`,
reasoning effort support on, and Secret `mouseion-llm` key `api-key`; the base
URL and timeout keep the server's defaults, and Idiom-card languages stay empty.
It leaves the web and NLP image digests to the published chart's defaults, while
keeping the dictionary digest because the chart has no default for it.
Repository checks refuse `web.image` or `nlp.image` in the values, require LLM
features on with the `mouseion-llm` key, require the dictionary image to match
the pinned digest, and require the claims and Secrets above and the database
host and object store endpoint by their verified names, to give both NLP
containers a memory request of 3Gi and limit of 5Gi, and to fit the namespace's
limits and quota.

The render step then renders Application `mouseion`'s sources once. It pulls the
chart without credentials, reads the manifest from the public registry, requires
its digest to be the one `release.yaml` pins, and renders the chart archive that
manifest names, checked against its own digest, using the values file the
Application names. Helm's registry client and Docker's stored credentials are
not used. The result must:

- hold only `Deployment`s and `Service`s, which is all the chart supplies
  (ADR 0210 section 2); the `AppProject` separately allows the `HTTPRoute` and
  `ExternalSecret` that the platform itself may add;
- meet the `restricted` Pod Security Standard of Kubernetes 1.36, with
  `RuntimeDefault` seccomp, read-only root filesystems, no added capability and
  no projected service account token;
- connect the web Pod to PostgreSQL with `verify-full` and to the object store
  over HTTPS, by the names above, with the `alexandria-ca` certificate;
- turn LLM features on in the web container, taking `MOUSEION_LLM_API_KEY` from
  Secret `mouseion-llm` key `api-key`;
- use the pinned web image in the web Deployment, the pinned dictionary image
  as its image volume, the pinned NLP image in both NLP containers, all by
  digest, and no `imagePullSecrets`;
- fit the quota. The check refuses shapes its sum does not model: a strategy
  other than `Recreate`, a restartable container, Pod-level `resources`,
  `overhead`, a `runtimeClassName`, resource claims or an ephemeral volume.

The `mouseion` `AppProject` is checked both as written and as each catalog root
renders it.

To move to a new release by hand, change the pin values together in one
reviewed change in the three pin files:

- `workloads/mouseion/release.yaml`: the chart version, chart digest, web and
  NLP image digests, and the dictionary version and digest when it changes;
- the Mouseion Application's chart `targetRevision` in
  `clusters/homelab/applications/mouseion.yaml`;
- the Mouseion chart `version` in `validation/catalog.json`.

When the dictionary changes, also update the dictionary image digest in
`workloads/mouseion/values.yaml` (the chart has no default for it); the
dictionary stays manual (`alexandria-infra` ADR 0017 §1). Tests and the package
table derive from `release.yaml` rather than repeating the moving pins.

The updater maintains main builds by rebuilding the `automation/mouseion` branch
from current `main` and changing only the pin values in those three files, so
the branch is always `main`'s tree plus those values, and
`scripts/validate_repository.py updater-diff <base>` refuses any other change,
including `follow` and the dictionary pin (`alexandria-infra` ADR 0017 §2). It
keeps one open pull request from that branch to `main`, titled
`build(mouseion): deploy <version>`, whose body links the Mouseion commit and
states one migration line from the chart annotations (`alexandria-infra` ADR
0017 §3), and enables squash auto-merge. It pushes the branch and opens the pull
request with a short-lived token of the GitHub App
`alexandria-mouseion-updater`, whose key is in the environment
`mouseion-updater`, so `validate` starts from the `pull_request` event and
counts as the required check (`alexandria-infra` ADR 0017 §2). The workflow acts only on a pull request whose head
is this repository's `automation/mouseion` branch at the branch head commit,
reconciles the pull request and auto-merge even when the
branch already matches without needing a push, and runs the updater check for
branch `automation/mouseion` using the script from `main`. On `hold` the updater
does nothing, and an open pull request it left falls behind `main` and cannot
merge.

Then run the validation and render checks:

```bash
python3 scripts/validate_repository.py all
python3 -m unittest discover -s tests
python3 scripts/render_sources.py --output rendered
```

The `mouseion` AppProject allows only the platform Git repository, the exact
chart URL `oci://ghcr.io/justin-hayes/mouseion/chart`, the `mouseion`
destination and the `Service`, `Deployment`, `HTTPRoute` and `ExternalSecret`
kinds. Argo CD matches a project's `sourceRepos` against a source's `repoURL`
only, so the exact OCI chart URL is the strongest chart boundary the project
can express without changing chart publication; the static checks and the
reviewed Git change lock the chart path `"."`, the version equal to the release
pin, the release name `mouseion` and the single values file. Repository checks
reject any other source, destination or kind, a different chart URL, path,
version or release name, a route to another host, any other Application with a
values file or `ref: values`, a wave-0 local resource in another chart-backed
Application, and a `mouseion` Application in another project.

Decommissioning Mouseion follows the WORKLOAD-12 order. Each step is a reviewed
Git change and is checked before the next one:

1. Remove Gateway eligibility and routes.
2. Verify dependency and data disposition.
3. Remove the Workload resources and the generated Secrets.
4. Explicitly dispose of the caches.
5. Delete the Namespace last, in a separate approved change.

Remote Bitwarden values survive Namespace deletion.

To recover the boundary, revert the faulty commit so that Argo CD syncs the last
good manifests again; pruning still needs confirmation. See
`docs/platform/return-to-git.md` and `docs/platform/rollback-or-rebuild.md` in
`alexandria-infra`.

The `monitoring` package installs `kube-prometheus-stack` chart `96.11.2` from
`https://prometheus-community.github.io/helm-charts` in wave 16, with release
name and `fullnameOverride` `monitoring` and the required
`ServerSideApply=true` sync option. Every rendered monitoring container image,
including the Prometheus, Alertmanager, operator, config reloader, Node
Exporter, kube-state-metrics and Grafana images and the Grafana sidecar, is
pinned by digest in the chart values. Its local `components/monitoring` source
declares Namespace `monitoring` with restricted Pod Security and the
`alexandria.io/gateway-access: "true"` label, and Namespace `monitoring-node`
with privileged Pod Security, both in resource sync-wave `-1` with prune
confirmation. Prometheus
runs on `node03` with a 20 GiB `ReadWriteOnce` `local-path` claim, 30 days
retention and a 16GB `retentionSize`, and selects ServiceMonitors, PodMonitors
and rules without Helm release labels. Alertmanager also runs on `node03`
with a 1 GiB `ReadWriteOnce` `local-path` claim, uses the existing
`alertmanager-config` Secret, and requests 25m CPU and 64Mi memory with a
128Mi memory limit and no CPU limit. Grafana runs without a volume, requests
100m CPU and 256Mi memory with a 1Gi memory limit and no CPU limit, reads its
GitHub OAuth client ID and secret from Secret `grafana-github` via
`envFromSecret`, takes its sign-in settings from the chart ConfigMap with the
GitHub provider enabled, login form and anonymous access off, initial
administrator creation disabled, `allow_assign_grafana_admin` enabled, and
`role_attribute_strict` with the numeric user ID role expression, has its role
namespaced, reads only ConfigMaps in its sidecars restricted to the
`monitoring` namespace, skips sidecar reload calls, runs the datasources
sidecar as a native init container with a startup probe, and disables the test
framework. Node Exporter runs alone in
`monitoring-node` and exposes host network and process metrics; its Service
and ServiceMonitor live there too. Prometheus verifies kubelet certificates,
and the operator's admission webhook certificate comes from cert-manager with
the chart's hook patch job disabled, so the chart renders no Helm hooks.
kube-state-metrics collects an explicit list of resources that excludes
Secrets, leaving only the Prometheus operator's chart ClusterRole with
cluster-wide Secret access. Metrics for etcd, the scheduler, the controller
manager and kube-proxy are disabled, while the chart's remaining default
rules stay unchanged. Prometheus, Alertmanager, Grafana, the operator,
kube-state-metrics and Node Exporter set CPU and memory requests and memory
limits without CPU limits; Prometheus requests 250m and 1Gi with a 2Gi memory
limit, the operator and kube-state-metrics request 50m and 128Mi with a 256Mi
memory limit, and Node Exporter requests 25m and 32Mi with a 64Mi memory
limit. Its local
`components/monitoring` source also declares five `CiliumNetworkPolicy`
resources in resource sync-wave `-1`, all denying ingress by default in
`monitoring` and `monitoring-node` while leaving egress unrestricted: the
default-deny policies, `allow-monitoring-internal` allowing all ingress from
Pods in the `monitoring` namespace, `allow-apiserver-to-operator` allowing
the API server and remote Nodes to reach the Prometheus operator webhook on
TCP 10250, and `allow-gateway-to-grafana` allowing the Gateway ingress entity
to reach Grafana Pods on TCP 3000. Node Exporter's host-network traffic is not
covered by these policies. The same local source declares
`ExternalSecret alertmanager-config` in resource sync-wave `-1`, which
materializes Secret `alertmanager-config` key `alertmanager.yaml` from
Bitwarden keys `monitoring.alertmanager-config.telegram_bot_token`,
`monitoring.alertmanager-config.telegram_chat_id` and
`monitoring.alertmanager-config.healthchecks_ping_url` through a Go template,
and `ExternalSecret grafana-github` in resource sync-wave `-1`,
which materializes Secret `grafana-github` keys
`GF_AUTH_GITHUB_CLIENT_ID` and `GF_AUTH_GITHUB_CLIENT_SECRET` from Bitwarden
keys `monitoring.grafana-github.client_id` and
`monitoring.grafana-github.client_secret`. It also declares `HTTPRoute grafana`
in resource sync-wave `1` for host `grafana.apps.justinhayes.me`, attached to
Gateway `platform-gateway/shared`, routing to Service `monitoring-grafana` port
80. Its Alertmanager configuration copies the chart's default `global` and
`inhibit_rules`, routes `Watchdog` only to the `healthchecks` webhook receiver
at the Healthchecks.io ping URL with route `group_interval: 5m` and
`repeat_interval: 4m` for an effective 5-minute cadence with Alertmanager's
post-send deduplication and recovery notifications off, routes the five VM
alerts `BucketAlmostFull`, `PostgreSQLConnectionsHigh`, `PostgreSQLDown`,
`VMHealthCheckFailing` and `VMHealthCheckNotRunning` to a dedicated Telegram
child route before the general route, grouped by `alertname`, `service`,
`check` and `bucket` so each failed check or bucket sends its own message that
names the machine and the check or bucket, routes `warning` or `critical`
alerts to the Telegram receiver with recovery notifications enabled, and
leaves `info` and `InfoInhibitor` unmatched at the root `null` receiver.
Grafana's `additionalDataSources` adds
the Loki data source with uid `loki` at
`http://loki.monitoring.svc.cluster.local:3100`, and the
`alexandria.io/datasources: prometheus-alertmanager-loki` Pod annotation
replaces the Grafana Pod so its datasources sidecar reads the new data source
at start. The same local source declares `ScrapeConfig vm-node-exporter` in
namespace `monitoring` in resource sync-wave `1`, with job `node-exporter` and
one static target per VM, `192.168.0.15:9100` for `db01` and
`192.168.0.16:9100` for `obj01`, each entry labelled `instance` and `service`
with the VM name so the chart's `TargetDown` names the machine and the chart's
machine rules and dashboards cover both VMs. It also declares `ScrapeConfig
vm-garage` in namespace `monitoring` in resource sync-wave `1`, with job
`garage` and target `192.168.0.16:3903` labelled `instance` and `service`
`obj01`, using the default `/metrics` path. No rule of our own is added for
Garage; the chart's `TargetDown` covers a Garage that does not answer.
Prometheus selects ScrapeConfigs
without Helm release labels because the chart value
`scrapeConfigSelectorNilUsesHelmValues: false` renders `scrapeConfigSelector: {}`.
It also declares `ScrapeConfig vm-postgresql` in namespace `monitoring` in
resource sync-wave `1`, with job `postgresql` and one static target,
`192.168.0.15:9187` for `db01`, labelled `instance` and `service` with `db01`.
All three ScrapeConfigs apply in wave `1` after the chart's CRDs and
controller.
It declares `PrometheusRule postgresql` in namespace `monitoring` in resource
sync-wave `-1`, with group `postgresql` and two rules: `PostgreSQLDown`
(`pg_up == 0`, `severity: critical`, `for: 5m`), which fires when the exporter
answers but PostgreSQL does not, and `PostgreSQLConnectionsHigh`
(`sum by (service) (pg_stat_activity_count{backend_type="client backend"}) / on (service) max by (service) (pg_settings_max_connections) > 0.8`,
`severity: warning`, `for: 10m`), which fires when PostgreSQL on a VM uses over
80 percent of the server's connections, counting only `client backend`
sessions and not autovacuum workers that do not consume connection slots; both
annotations name the VM, and the second gives the share in percent.
The same local source declares `PrometheusRule standalone-vms` in namespace
`monitoring` in resource sync-wave `-1`, with one group `standalone-vms` and
three `warning` rules on the health-check metrics that Node Exporter reads from
the VMs' health-check files: `VMHealthCheckFailing` (`for: 10m`) fires when
`alexandria_health_check_ok == 0`, naming the VM and the failed check;
`VMHealthCheckNotRunning` (`for: 5m`) fires when the last run
(`alexandria_health_check_timestamp_seconds`) is older than 15 minutes, or when
a VM that answers (`up` for job `node-exporter` with service `db01` or `obj01`)
has no timestamp series at all, naming the VM; and `BucketAlmostFull`
(`for: 15m`) fires when `alexandria_bucket_bytes` exceeds 80 percent of
`alexandria_bucket_quota_bytes`, naming the bucket, the VM and the percentage
in use. All three rules route to Telegram through the dedicated VM-alert
Alertmanager route and are tested with `promtool test rules` in the unit tests.
The same local source declares a `ConfigMap data-services` in namespace
`monitoring` in resource sync-wave `1` with the label `grafana_dashboard: "1"`
and key `data-services.json`: the Grafana dashboard "Data services" (uid
`data-services`), using the `prometheus` data source and no variables. It
applies in wave `1` after the chart; Grafana's sidecar watches ConfigMaps
continuously, so it does not need to precede Grafana. Its eleven panels show
the state of each health check, the time since the last check, PostgreSQL
connections by database counting only `client backend` sessions with the server
limit as a line, transactions per second including commits and rollbacks,
database sizes, the time since the last archived WAL,
failed WAL archiving in the last hour, bucket sizes against their quotas, S3
requests and errors per second, and Garage blocks with errors and waiting.
Machine metrics are not repeated because the chart's Node Exporter dashboard
shows them.
The `monitoring` Application owns the
chart resources, the two Namespaces, the network policies, the Alertmanager
configuration and Grafana OAuth ExternalSecrets, the ScrapeConfigs, the
PostgreSQL and standalone-vms PrometheusRules, the Data services dashboard
ConfigMap, the Grafana route and its catalog entry. Grafana is the only routed
monitoring component; Prometheus and
Alertmanager are reached by port-forward.

The `loki` package installs `loki` chart `22.8.1` from
`https://grafana-community.github.io/helm-charts` in wave 17, with release name
and `fullnameOverride` `loki`, destination `monitoring` and the local
`components/loki` source. It runs one monolithic single-binary instance on
`node03` with a 10 GiB `ReadWriteOnce` `local-path` claim, keeping logs for 30
days (`retention_period: 720h`) with compactor retention enabled and deleting
from filesystem storage. Its schema configuration starts at `2020-01-01` and
`limits_config` sets `reject_old_samples: false`, so pre-cutover and delayed
logs within the retention period are accepted and have a schema store.
`ingester` sets `max_chunk_age: 48h`: Loki refuses a line older than half of that
behind the newest line of its stream, and the collectors drop refused lines, so
logs delayed by up to 24 hours are kept. Logs
are filesystem storage, not backed up, and lost
with the Node, like metrics (`alexandria-infra` ADR 0016 §3); `local-path` does
not enforce the claim size and Loki has no size limit, so the retention period
and the Node's disk alerts are the protection. Authentication is off, the
gateway, caches, canary and chart test are disabled, usage reporting to Grafana
Labs is off, the image is pinned by digest, and the container requests 50m CPU
and 256Mi memory with a 1Gi memory limit and no CPU limit. The chart's
`ServiceMonitor` is enabled; Loki has no sign-in and no route. `components/loki`
declares one `CiliumNetworkPolicy`, `allow-log-collector-to-loki` in resource
sync-wave `-1`, allowing the log collector Pods in `monitoring-node` to reach
Loki Pods on TCP 3100; existing `allow-monitoring-internal` already allows
Pods in `monitoring` to reach Loki. The `loki` Application owns the chart
resources, its ServiceMonitor, the network policy and its catalog entry.

The `log-collector` package installs `opentelemetry-collector` chart `0.185.0`
from `https://open-telemetry.github.io/opentelemetry-helm-charts` in wave 18,
with release name and `fullnameOverride` `log-collector`, destination
`monitoring-node` and the local `components/log-collector` source. It runs as a
DaemonSet of the smaller `k8s` Collector image pinned by digest, running as root
in the privileged `monitoring-node` namespace and reading `/var/log/pods` to
send every container's log except its own to
`http://loki.monitoring.svc.cluster.local:3100/otlp`, starting at the beginning
of existing files. The `file_log` receiver includes both
`/var/log/pods/*/*/*.log` and retained rotations
`/var/log/pods/*/*/*.log.*`, and excludes the collector's own current and
rotated logs under
`/var/log/pods/monitoring-node_log-collector*_*/opentelemetry-collector/`.
Before a line is queued or sent, the `transform/redact` processor replaces the
path of every `hc-ping.com` address in `log.body` with
`hc-ping.com/[redacted]`. Its pattern matches the host case-insensitively with
an optional explicit port and optional JSON-escaped slashes, and requires a
host boundary so lookalike hostnames are unchanged; `error_mode: propagate`
drops lines when the replacement fails (ADR 0018 §4, `alexandria-infra#381`).
The `transform/events` processor gives Kubernetes events the service name
`kubernetes-events`, because Loki otherwise files them under `unknown_service`.
The logs pipeline has only `k8s_attributes`, `memory_limiter`,
`transform/redact` and `transform/events` processors, with no batch processor, so the exporter disk
queue acknowledges before receiver checkpoints. Log positions and the sending
queue are stored on each Node's disk under `/var/lib/otelcol`; the queue uses
`file_storage` with `block_on_overflow: true`, and receiver and exporter
retries set `max_elapsed_time: 0s` so retries have no time limit. Its cluster
role reads Pods, Namespaces,
ReplicaSets and `events.k8s.io` events with `get`, `list` and `watch` only,
naming no Secrets and no leases. The `k8sobjects` receiver watches only
`events.k8s.io` events, excluding `DELETED`, and uses the
`k8s_leader_elector/events` extension so that one collector at a time collects
events while holding the lease `log-collector-events` in `monitoring-node`. The
chart's `kubernetesEvents` preset is off and the receiver and leader elector
are configured manually; the chart's `kubernetesObjects` and `clusterMetrics`
presets are also off, because their leader election would grant every Node's
collector change over every lease in the cluster. In
`components/log-collector`, the `log-collector-events` Role and RoleBinding in
`monitoring-node`, in resource sync-wave `-1`, bind ServiceAccount
`log-collector` to let it create leases and get, update and patch only the
lease `log-collector-events`. The chart's `PodMonitor` scrapes its telemetry on
TCP 8888, which is its only declared container port.
`components/log-collector` also declares one `CiliumNetworkPolicy`,
`allow-prometheus-to-log-collector` in resource sync-wave `-1`, allowing only
the Prometheus Pods in `monitoring` to reach the collector Pods on TCP 8888.
The chart's liveness and readiness probes use the `health_check` extension
endpoint `${env:MY_POD_IP}:13133`; kubelet reaches that port locally on the
Node only, so it is an intended exception to the policy's only-Prometheus rule
and no network policy allows it. It
declares `PrometheusRule` `log-collector` in `monitoring-node`, in resource
sync-wave `-1`, with one group `log-collector` and one rule `LogsNotArriving`
(`severity: warning`, `for: 10m`): a Node that existed 2 hours ago
(`kube_node_info offset 2h`) with no collector Pod whose
`otelcol_exporter_sent_log_records` increased in the last 2 hours. It starts
from the Node list, so it fires when a collector is gone and has no metrics,
attributes collector Pod metrics to Nodes with `kube_pod_info` over the same
2-hour window so a removed collector waits the full 2 hours, and suppresses
Nodes with a collector whose metrics series is younger than 2 hours, so a
newly joined Node or newly scraped collector waits 2 hours of observation
before it can alert; its annotations name the Node. The rule is tested with
`promtool test rules` in the
unit tests, and the pull-request check installs pinned Prometheus `promtool`
3.17.0. The `log-collector` Application owns the chart resources, its
PodMonitor, its events Role and RoleBinding, the PrometheusRule, the network
policy and its catalog entry.
