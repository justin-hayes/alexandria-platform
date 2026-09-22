# alexandria-platform

The private Desired-state repository for the Alexandria Reconciled platform.
Argo CD reads the protected `main` branch. The Bootstrap substrate remains
owned by `alexandria-infra`; this repository starts at the handoff boundary.

## Layout

- `clusters/homelab/bootstrap/` contains only Argo CD health configuration and
  the explicit `platform` and `mouseion` AppProjects.
- `clusters/homelab/` is the complete, explicit catalog for the homelab.
- `components/` contains one catalog per independently versioned or recoverable
  lifecycle unit.
- `workloads/mouseion/` contains the future Workload binding without deploying
  Mouseion.
- `validation/` records ownership and catalog policy used by pull requests.
- `scripts/validate_repository.py` performs credential-free policy checks.

The catalog deliberately has no ApplicationSet, directory generator, recursive
hierarchy, speculative environment overlay, or mutable package reference.
Sync waves express lifecycle order. High-blast-radius resources opt into
explicit Argo prune confirmation at the resource boundary.

## Local validation

The pull-request gate requires Python 3.13, PyYAML 6.0.2, Go 1.26.6 for the
pinned Kubeconform validator, and a `kubectl` client with Kustomize support:

```bash
python3 -m pip install pyyaml==6.0.2
go install github.com/yannh/kubeconform/cmd/kubeconform@v0.6.7
python3 scripts/validate_repository.py all
kubectl kustomize clusters/homelab/bootstrap
kubectl kustomize clusters/homelab
```

The checks never contact a cluster, LAN service, registry, secret manager, or
private package source.
