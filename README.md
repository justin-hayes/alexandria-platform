# alexandria-platform

## Introduction

The Desired-state repository for a homelab cluster, reconciled by Argo CD from
the protected `main` branch. The Bootstrap substrate remains owned by
`alexandria-infra`; this repository starts at the handoff boundary. See
[Package details](docs/packages.md) for the long description of each package.

## How it fits

A merged pull request to `main` is the desired state. Argo CD reconciles that
revision into the platform packages, while `alexandria-infra` owns the
Bootstrap substrate that precedes this repository's handoff.

```mermaid
flowchart LR
    PR["Merged pull request to main"] --> Argo["Argo CD<br/>reconciles main"]
    Argo --> Packages["Platform packages<br/>clusters/homelab"]
    Infra["alexandria-infra<br/>owns Bootstrap substrate"] --> Argo
```

## Packages

| Package | Purpose | Version | Sync wave |
| --- | --- | --- | --- |
| `cert-manager` | Issues and renews TLS certificates. | `v1.22.0` | 0 |
| `external-secrets` | Materializes Kubernetes Secrets from Bitwarden by reference. | `3.0.0` | 1 |
| `cert-manager-desec-webhook` | Solves DNS-01 challenges through the deSEC webhook. | `2.0.2` | 2 |
| `tailscale-operator` | Connects the cluster to the tailnet and provides Tailscale services. | `1.106.6` | 3 |
| `private-dns` | Serves authoritative DNS for app names through Tailscale. | local source | 4 |
| `gateway` | Exposes HTTPS app routes through the shared Cilium Gateway. | local source | 5 |
| `tailnet-route` | Routes the Gateway address to the tailnet through a Tailscale Connector. | local source | 6 |
| `platform-smoke-boundary` | Creates the restricted namespace, quotas and network policies for the smoke test. | local source | 7 |
| `platform-smoke` | Proves the private HTTPS path with a two-part test workload. | local source | 8 |
| `readonly-access` | Grants the read-only operator identity named resources, without Secrets or changes. | local source | 9 |
| `access` | Gives the operator Argo CD at its private address with GitHub sign-in. | local source | 10 |
| `kubelet-serving-cert-approver` | Approves kubelet serving certificate requests limited to the `kubernetes.io/kubelet-serving` signer. | local source | 11 |
| `local-path-storage` | Provides the default `local-path` storage class from a directory on each Node. | local source | 12 |
| `metrics-server` | Supplies Node and Pod CPU and memory figures to `kubectl top`. | local source | 13 |
| `mouseion-boundary` | Creates the active Mouseion namespace, with gateway access, limits, network policies, CA, cache claims and secrets. | local source | 14 |
| `mouseion` | Runs Mouseion from its pinned published chart, one values file and wave-0 route. | pinned in release.yaml | 15 |
| `monitoring` | Collects Node and Kubernetes metrics with Prometheus and its exporters. | `96.11.2` | 16 |
| `loki` | Stores container logs for 30 days and searches them beside metrics in Grafana. | `22.8.1` | 17 |
| `log-collector` | Sends every container's log except its own, and Kubernetes events, to Loki, with secret addresses redacted. | `0.185.0` | 18 |

Application `mouseion` is the active Mouseion Workload Application in the
restricted `mouseion` project (wave 15). Its chart source is the published OCI
chart `oci://ghcr.io/justin-hayes/mouseion/chart` with `path: .` and no
separate chart name, at the exact version pinned in
`workloads/mouseion/release.yaml`, with release name `mouseion`. It reads its
one values file from the platform source `workloads/mouseion` (`ref: values`)
and that source renders the wave-0 `HTTPRoute` for
`mouseion.apps.justinhayes.me` (all paths to Service `mouseion-web` port 8080)
so the public route applies with the chart instead of waiting for NLP model
downloads. The `mouseion` AppProject allows only that exact OCI chart URL and
the platform Git repository; because Argo CD matches `sourceRepos` against
`repoURL` only, static checks and reviewed Git lock the chart path, release pin,
release name and values file. Checks reject inline values, another values-file
path or a separate values file for any other Application, another chart source
URL, path, version or release name, another route host, a `mouseion`
Application in another project, and a wave-0 local resource in another
chart-backed Application.

## Design rules

- **Exact versions:** Helm charts use an exact version and container images
  are pinned by digest.
- **Explicit catalog:** every deployed package is listed explicitly in
  `validation/catalog.json`. There is no ApplicationSet, directory generator,
  recursive hierarchy, speculative environment overlay, or mutable package
  reference.
- **Secrets only by reference:** manifests name secrets and let External
  Secrets materialize them from Bitwarden; credentials are never committed.
- **Confirmation before pruning:** every Application, and every locally declared
  high-blast-radius resource, requires explicit Argo CD prune confirmation.

## Repositories

- [`alexandria-platform`](https://github.com/justin-hayes/alexandria-platform) — the Desired-state repository for the Reconciled platform.
- [`alexandria-infra`](https://github.com/justin-hayes/alexandria-infra) — the Bootstrap substrate and infrastructure-as-code for the homelab.
- [`mouseion`](https://github.com/justin-hayes/mouseion) — the application the platform runs from its pinned published release.

## Local validation

The pull-request gate requires Python 3.13, PyYAML 6.0.2, Helm 3.18.4,
Alertmanager `amtool` 0.35.1, Prometheus `promtool` 3.17.0, Go 1.26.6 for the
pinned Kubeconform validator, gitleaks 8.30.1, and a `kubectl` client with
Kustomize support. Install `amtool` from the
`alertmanager-0.35.1.linux-amd64.tar.gz` release archive after checking SHA-256
`626bb9ae4486e14044705a6d6a0394f2ad8e3bf40df918f18f15b3d3775aa069`. Install
`promtool` from the `prometheus-3.17.0.linux-amd64.tar.gz` release archive
after checking SHA-256
`9a73a05033c76ccec9dba2285eabdd897d347186908fa79417356f915fdb9427`. Install
gitleaks from its Linux x64 GitHub release archive after checking SHA-256
`551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`:

```bash
python3 -m pip install pyyaml==6.0.2
helm version --short
go install github.com/yannh/kubeconform/cmd/kubeconform@v0.6.7
gitleaks_config="$(mktemp)"
printf '[extend]\nuseDefault = true\n' > "$gitleaks_config"
gitleaks git . --log-opts="-m HEAD" --redact --config "$gitleaks_config"
git log --format='%B' HEAD | gitleaks stdin --redact --config "$gitleaks_config"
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

Pull-request checks fetch only public Helm charts and their public OCI
manifests from public chart repositories without credentials. They never contact
a cluster, LAN service, secret manager, private registry, or private package
source.

The `identifiers` check, also run by `all`, refuses private identifiers in the
repository's files: generated tailnet names, IPv4 and IPv6 addresses in the
tailnet ranges, and email addresses outside the project's own domains. A
finding names the file, line and kind without repeating the value. Example
values are accepted: names under `example.ts.net` and `<tailnet>.ts.net`,
`100.64.0.0` to `100.64.0.255`, `100.100.100.100`, an address such as
`fd7a:115c:a1e0::1` with one trailing group, and addresses at `justinhayes.me`
or its subdomains, `example.com` or its subdomains, any domain ending in
`.invalid`, or the exact Git SSH address `git@github.com`. Other addresses at
`github.com` or its subdomains are refused. The only exempt systemd unit is the
explicit `postgresql@19-main.service`; a new systemd unit string must be added
explicitly to both repositories' constants. The check skips only the validator
itself (`scripts/validate_repository.py`), `.pyc` files and `.git` metadata,
and it still scans files under `tests/fixtures`. Files are read with UTF-8
replacement characters, so ASCII identifiers beside invalid bytes are still
found. The secret scan applies the same exclusions plus only the two explicit
known-bad fixture files (`tests/fixtures/policies/committed-token.yaml` and
`tests/fixtures/policies/tailscale-oauth-secret.yaml`).

The `validate` job checks out the full history and scans every commit reachable
from the pull request with gitleaks 8.30.1 pinned by SHA-256, including merge
commit diffs (`gitleaks git . --log-opts="-m HEAD" --redact`) and commit
messages (`git log --format='%B' HEAD | gitleaks stdin --redact`). It runs with
redacted output, so a finding never prints the secret in the log. No
`.gitleaks.toml` is committed in this repository: the job writes a trusted
temporary configuration containing `[extend] useDefault = true` and passes it
with `--config`, so pull-request contents cannot replace the scanner policy.
Gitleaks' built-in default rule allowlists are the pinned scanner policy, not
repository test-value allowances. If a test value ever needs an exception,
allow that exact value (anchored and escaped in the regex), never a path or
prefix.

`render_sources.py` renders the catalog roots and each Application's actual
sources (rejecting unsupported Argo source options such as Helm `parameters` or
source-specific Kustomize options, with the one separate values file that
Application `mouseion` reads from `workloads/mouseion/values.yaml`), checks
rendered policy and duplicate identities, and extracts kubeconform JSON schemas
from the pinned chart CRDs into `rendered/crd-schemas/`. Gateway API `v1.6.3` and Cilium
`v1.20.6` CRD schemas are committed under `validation/schemas/crd/` and
verified against their pinned source URLs and SHA-256 digests by
`scripts/crd_schemas.py --verify`. Kubeconform runs without
`-ignore-missing-schemas`; every rendered kind must match a pinned schema. The
pinned Kubernetes schema commit supplies the standard `CustomResourceDefinition`
schema, which the standalone-strict bundle omits. `validation/schema-policy.json`
continues to require exact dotted fields for raw repository YAML.

Through Application `mouseion`, it pulls the published Mouseion chart
anonymously and renders the archive named by the manifest digest that
`workloads/mouseion/release.yaml` pins, using the Application's declared
release name and the values file that same Application names, alongside the
local source's route. The render fails when the registry serves another digest
for that version, or when the result breaks the `mouseion` namespace's rules
(see [packages](docs/packages.md)).

## Licence

This repository is licensed under the [Apache License 2.0](LICENSE). Report
security problems through the [security policy](SECURITY.md).
