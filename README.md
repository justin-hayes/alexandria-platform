# alexandria-platform

The private Desired-state repository for the Alexandria Reconciled platform.
Argo CD reads the protected `main` branch. The Bootstrap substrate remains
owned by `alexandria-infra`; this repository starts at the handoff boundary.

## Layout

- `clusters/homelab/bootstrap/` contains only the explicit `platform` and
  `mouseion` AppProjects.
- `clusters/homelab/` is the complete, explicit catalog for the homelab. It
  starts with only the projects; each Application and its component catalog are
  added by the ticket that builds them (ADR 0008 §6).
- `components/` holds the local Kubernetes resources for each lifecycle unit.
  A chart-backed package Application uses two sources: an upstream Helm chart
  pinned to an exact version plus its local `components/` folder. A local-only
  catalog unit is not a chart package and uses a single local Git source in
  `components/`: `private-dns`, `gateway`, `tailnet-route`,
  `platform-smoke-boundary`, and `platform-smoke`.
- `validation/` records ownership, catalog, and schema policy used by pull
  requests.
- `scripts/validate_repository.py` performs credential-free policy checks.
- `scripts/render_sources.py` renders the catalog roots, catalog Helm chart
  sources with `helm template`, and local component Kustomize sources for
  schema and rendered-policy validation, and extracts chart CRD schemas.
- `scripts/crd_schemas.py` derives kubeconform schemas from pinned CRD
  openAPIV3Schema definitions and verifies the committed Gateway API and
  Cilium schemas against their pinned source digests.

The `external-secrets` package installs External Secrets chart `3.0.0` from
`ghcr.io/external-secrets/charts` with the Bitwarden SDK server enabled and
push reconcilers off. Its local `components/external-secrets` source declares
`ClusterSecretStore bitwarden-platform`, limited to the explicit namespaces
`external-secrets`, `platform-gateway`, `tailscale`, and `argocd`;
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
`tailscale.operator-oauth.client_secret`. Rendered output checks forbid
Tailscale `Ingress` resources and OAuth credential Secrets or values, and
require any `Connector` to advertise only `192.168.0.240/32`; private DNS is
delivered by the `private-dns` package.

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

The catalog deliberately has no ApplicationSet, directory generator, recursive
hierarchy, speculative environment overlay, or mutable package reference.
Applications join the catalog only when built, and unique ascending sync waves
express their lifecycle order: cert-manager, external-secrets,
cert-manager-desec-webhook, tailscale-operator, private-dns, gateway,
tailnet-route, platform-smoke-boundary, platform-smoke. Local resources in
chart-backed packages carry resource-level `argocd.argoproj.io/sync-wave`
annotations so they apply after their chart's CRDs and controllers. Every child
Application sets `Prune=confirm` in both its `argocd.argoproj.io/sync-options`
annotation and `spec.syncPolicy.syncOptions`, and carries the
`resources-finalizer.argocd.argoproj.io` finalizer so deletion cascades.
Locally declared high-blast-radius resources (Namespaces, Gateway,
Certificates, and ClusterSecretStores) also carry the resource-level
`argocd.argoproj.io/sync-options: Prune=confirm` annotation. Chart-internal
webhook TLS Certificates are chart-managed and cannot carry local annotations.

## Local validation

The pull-request gate requires Python 3.13, PyYAML 6.0.2, Helm 3.18.4, Go
1.26.6 for the pinned Kubeconform validator, and a `kubectl` client with
Kustomize support:

```bash
python3 -m pip install pyyaml==6.0.2
helm version --short
go install github.com/yannh/kubeconform/cmd/kubeconform@v0.6.7
python3 scripts/crd_schemas.py --verify
python3 scripts/validate_repository.py all
python3 -m unittest discover -s tests -v --durations 0
kubectl kustomize clusters/homelab/bootstrap > bootstrap.yaml
kubectl kustomize clusters/homelab > platform.yaml
python3 scripts/render_sources.py --output rendered
kubeconform -strict -summary -kubernetes-version 1.36.0 \
  -schema-location 'rendered/crd-schemas/{{ .ResourceKind }}{{ .KindSuffix }}.json' \
  -schema-location 'validation/schemas/crd/{{ .ResourceKind }}{{ .KindSuffix }}.json' \
  -schema-location 'validation/schemas/{{ .ResourceKind }}{{ .KindSuffix }}.json' \
  -schema-location 'https://raw.githubusercontent.com/yannh/kubernetes-json-schema/d1c4696e4196b30341bd6831f1eaead0585ce936/{{ .NormalizedKubernetesVersion }}-standalone{{ .StrictSuffix }}/{{ .ResourceKind }}{{ .KindSuffix }}.json' \
  -schema-location 'https://raw.githubusercontent.com/yannh/kubernetes-json-schema/d1c4696e4196b30341bd6831f1eaead0585ce936/{{ .NormalizedKubernetesVersion }}/{{ .ResourceKind }}{{ .KindSuffix }}.json' \
  bootstrap.yaml platform.yaml rendered/catalog/*.yaml \
  rendered/helm/*.yaml rendered/kustomize/*.yaml
```

Pull-request checks fetch only public Helm charts from public chart
repositories without credentials. They never contact a cluster, LAN service,
secret manager, private registry, or private package source.

`render_sources.py` renders the catalog roots and each Application's actual
sources (rejecting unsupported Argo source options such as Helm `parameters`,
`valueFiles`, or source-specific Kustomize options), checks rendered policy and
duplicate identities, and extracts kubeconform JSON schemas from the pinned
chart CRDs into `rendered/crd-schemas/`. Gateway API `v1.6.3` and Cilium
`v1.20.6` CRD schemas are committed under `validation/schemas/crd/` and
verified against their pinned source URLs and SHA-256 digests by
`scripts/crd_schemas.py --verify`. Kubeconform runs without
`-ignore-missing-schemas`; every rendered kind must match a pinned schema. The
pinned Kubernetes schema commit supplies the standard `CustomResourceDefinition`
schema, which the standalone-strict bundle omits. `validation/schema-policy.json`
continues to require exact dotted fields for raw repository YAML.
