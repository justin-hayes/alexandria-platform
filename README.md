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
- `components/` holds the local Kubernetes resources for each package. A package
  Application uses either two sources (an upstream Helm chart pinned to an exact
  version plus its local `components/` folder) or a single local Git source.
- `validation/` records ownership, catalog, and schema policy used by pull
  requests.
- `scripts/validate_repository.py` performs credential-free policy checks.
- `scripts/render_sources.py` renders catalog Helm chart sources with `helm
  template` and local component Kustomize sources for schema validation.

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

The `tailscale` package installs the Tailscale Operator chart `1.106.6` from
`https://pkgs.tailscale.com/helmcharts` into the `tailscale` namespace. The
Operator authenticates with the `tag:k8s-operator` tag; its proxies default to
`tag:alexandria-platform`; the API server proxy and Tailscale Ingress class are
disabled. Its local `components/tailscale` source creates the `tailscale`
Namespace and the `operator-oauth` `ExternalSecret`, which materializes the
chart's `operator-oauth` Secret keys `client_id` and `client_secret` from
Bitwarden keys `tailscale.operator-oauth.client_id` and
`tailscale.operator-oauth.client_secret`. Rendered output checks forbid
`Connector` resources, Tailscale `Ingress` resources, and OAuth credential
Secrets or values; the Connector arrives with #13 and private DNS with #4.
The chart's operator and proxy images use its exact `v1.106.6` appVersion.

The `private-dns` package is a local Git source in `components/private-dns`. It
runs two CoreDNS `1.15.0` replicas in `platform-dns`, pinned by image digest
`registry.k8s.io/coredns/coredns:v1.15.0@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26`
with required pod anti-affinity so the replicas run on different Nodes. Its
Corefile loads an authoritative, non-recursive zone for `apps.justinhayes.me`
with no forwarder: `*.apps.justinhayes.me` answers A `192.168.0.240` with TTL
300, AAAA is NODATA, and every other name is refused. A `LoadBalancer`
`Service` with `loadBalancerClass: tailscale`, hostname `private-dns` and
`tailscale.com/proxy-group: private-dns` exposes it as Tailscale Service
`svc:private-dns` on TCP and UDP 53 through the two-replica ingress
`ProxyGroup` `private-dns`. Both the Service annotation
`tailscale.com/tags: tag:alexandria-platform` and `ProxyGroup.spec.tags` set
the tag the #60 policy auto-approves for `svc:private-dns`. Split DNS and the
shared Gateway are not part of this package.

The catalog deliberately has no ApplicationSet, directory generator, recursive
hierarchy, speculative environment overlay, or mutable package reference.
Applications join the catalog only when built, and sync waves express their
lifecycle order. High-blast-radius resources opt into explicit Argo prune
confirmation at the resource boundary.

## Local validation

The pull-request gate requires Python 3.13, PyYAML 6.0.2, Helm 3.18.4, Go
1.26.6 for the pinned Kubeconform validator, and a `kubectl` client with
Kustomize support:

```bash
python3 -m pip install pyyaml==6.0.2
helm version --short
go install github.com/yannh/kubeconform/cmd/kubeconform@v0.6.7
python3 scripts/validate_repository.py all
python3 -m unittest discover -s tests -v --durations 0
kubectl kustomize clusters/homelab/bootstrap > bootstrap.yaml
kubectl kustomize clusters/homelab > platform.yaml
python3 scripts/render_sources.py --output rendered
kubeconform -strict -summary -ignore-missing-schemas -kubernetes-version 1.36.0 \
  -schema-location default \
  -schema-location 'https://raw.githubusercontent.com/yannh/kubernetes-json-schema/master/{{.NormalizedKubernetesVersion}}/{{.ResourceKind}}{{.KindSuffix}}.json' \
  -schema-location 'validation/schemas/{{ .ResourceKind }}{{ .KindSuffix }}.json' \
  bootstrap.yaml platform.yaml rendered/helm/*.yaml rendered/kustomize/*.yaml
```

Pull-request checks fetch only public Helm charts from public chart
repositories without credentials. They never contact a cluster, LAN service,
secret manager, private registry, or private package source.

Kubeconform uses `-ignore-missing-schemas` so unknown custom resource kinds are
skipped; `validation/schema-policy.json` requires their exact dotted fields.
The non-standalone Kubernetes schema location supplies the standard
`CustomResourceDefinition` schema, which the standalone-strict bundle omits.
