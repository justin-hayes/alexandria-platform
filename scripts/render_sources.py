#!/usr/bin/env python3
"""Render catalog roots, Helm charts and local Kustomize sources for schema checks."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Callable

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from crd_schemas import (
    download_pinned_sources,
    extract_crd_schemas,
    extract_crd_scopes,
    write_schemas,
)
from validate_repository import (
    EXACT_CHART_VERSION,
    MOUSEION_APPLICATION_NAME,
    MOUSEION_CHART_NAME,
    MOUSEION_CHART_REPO,
    check_argo_graph,
    check_mouseion_release,
    check_rendered_documents,
    check_rendered_ownership,
    check_rendered_set,
    is_chart_source,
    load_mouseion_release,
    mouseion_chart_failures,
    mouseion_project_failures,
    reachable_yaml_files,
    source_option_failures,
    yaml_files,
)


ROOT = Path(__file__).resolve().parents[1]


class ValueSafeLoader(yaml.SafeLoader):
    """A safe loader that reads a bare `=` as the string it is."""


def _construct_value(loader: yaml.SafeLoader, node: yaml.ScalarNode) -> str:
    return loader.construct_scalar(node)


ValueSafeLoader.add_constructor("tag:yaml.org,2002:value", _construct_value)


BUILT_IN_API_GROUPS = frozenset(
    {
        "",
        "admissionregistration.k8s.io",
        "apiextensions.k8s.io",
        "apiregistration.k8s.io",
        "apps",
        "authentication.k8s.io",
        "authorization.k8s.io",
        "autoscaling",
        "batch",
        "certificates.k8s.io",
        "coordination.k8s.io",
        "discovery.k8s.io",
        "events.k8s.io",
        "flowcontrol.apiserver.k8s.io",
        "internal.apiserver.k8s.io",
        "networking.k8s.io",
        "node.k8s.io",
        "policy",
        "rbac.authorization.k8s.io",
        "resource.k8s.io",
        "scheduling.k8s.io",
        "storage.k8s.io",
        "storagemigration.k8s.io",
    }
)

BUILT_IN_CLUSTER_SCOPED_KINDS = frozenset(
    {
        "APIService",
        "CSIDriver",
        "CSINode",
        "CertificateSigningRequest",
        "ClusterRole",
        "ClusterRoleBinding",
        "ClusterTrustBundle",
        "ComponentStatus",
        "CustomResourceDefinition",
        "DeviceClass",
        "FlowSchema",
        "IPAddress",
        "IngressClass",
        "MutatingAdmissionPolicy",
        "MutatingAdmissionPolicyBinding",
        "MutatingWebhookConfiguration",
        "Namespace",
        "Node",
        "PersistentVolume",
        "PodSecurityPolicy",
        "PriorityClass",
        "PriorityLevelConfiguration",
        "ResourceSlice",
        "RuntimeClass",
        "SelfSubjectAccessReview",
        "SelfSubjectReview",
        "SelfSubjectRulesReview",
        "ServiceCIDR",
        "StorageClass",
        "StorageVersion",
        "StorageVersionMigration",
        "SubjectAccessReview",
        "TokenReview",
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
        "ValidatingWebhookConfiguration",
        "VolumeAttachment",
        "VolumeAttributesClass",
    }
)


def document_group_kind(document: dict) -> tuple[str, str] | None:
    kind = document.get("kind")
    if not isinstance(kind, str) or not kind:
        return None
    api_version = document.get("apiVersion")
    group = ""
    if isinstance(api_version, str) and "/" in api_version:
        group = api_version.split("/", 1)[0]
    return group, kind


def resource_scope(
    group: str, kind: str, crd_scopes: dict[tuple[str, str], str]
) -> str | None:
    scope = crd_scopes.get((group, kind))
    if scope in {"Cluster", "Namespaced"}:
        return scope
    if group in BUILT_IN_API_GROUPS:
        return "Cluster" if kind in BUILT_IN_CLUSTER_SCOPED_KINDS else "Namespaced"
    return None


def project_kind_failures(
    name: str,
    application: dict,
    documents: list[dict],
    projects: dict[str, dict],
    crd_scopes: dict[tuple[str, str], str],
) -> list[str]:
    """Judge one child Application's rendered kinds against its AppProject."""
    spec = application.get("spec")
    project_name = spec.get("project") if isinstance(spec, dict) else None
    project = projects.get(project_name) if isinstance(project_name, str) else None
    if not isinstance(project, dict):
        return [f"Application {name!r}: AppProject {project_name!r} is missing"]
    project_spec = project.get("spec")
    project_spec = project_spec if isinstance(project_spec, dict) else {}
    failures: list[str] = []
    for document in documents:
        if not isinstance(document, dict):
            continue
        group_kind = document_group_kind(document)
        if group_kind is None:
            continue
        group, kind = group_kind
        scope = resource_scope(group, kind, crd_scopes)
        if scope is None:
            message = (
                f"Application {name!r}: no CRD scope known for "
                f"group {group!r} kind {kind!r}"
            )
        else:
            field = (
                "clusterResourceWhitelist"
                if scope == "Cluster"
                else "namespaceResourceWhitelist"
            )
            entries = project_spec.get(field)
            allowed = isinstance(entries, list) and any(
                isinstance(entry, dict)
                and entry.get("group") == group
                and entry.get("kind") == kind
                for entry in entries
            )
            if allowed:
                continue
            message = (
                f"Application {name!r}: group {group!r} kind {kind!r} "
                f"is not allowed by AppProject {project_name!r} {field}"
            )
        if message not in failures:
            failures.append(message)
    return failures


def rendered_project_kind_failures(
    catalog_documents: list[dict],
    rendered_by_application: dict[str, list[dict]],
    projects: dict[str, dict],
    crd_scopes: dict[tuple[str, str], str],
) -> list[str]:
    """Judge each rendered child Application against the project it declares."""
    rendered_applications: dict[str, dict] = {}
    for document in catalog_documents:
        if not isinstance(document, dict) or document.get("kind") != "Application":
            continue
        metadata = document.get("metadata")
        if isinstance(metadata, dict) and isinstance(metadata.get("name"), str):
            rendered_applications[metadata["name"]] = document
    failures: list[str] = []
    for name, application_documents in rendered_by_application.items():
        application = rendered_applications.get(name)
        if not isinstance(application, dict):
            failures.append(
                f"Application {name!r}: rendered Application document is missing"
            )
            continue
        failures.extend(
            project_kind_failures(
                name, application, application_documents, projects, crd_scopes
            )
        )
    return failures


def load_documents(path: Path) -> list[dict]:
    try:
        documents = list(
            yaml.load_all(path.read_text(encoding="utf-8"), Loader=ValueSafeLoader)
        )
    except (OSError, yaml.YAMLError) as error:
        raise ValueError(str(error)) from error
    return [document for document in documents if document is not None]


def validate_rendered(
    path: Path, *, require_prune: bool = True
) -> tuple[int, list[dict]]:
    try:
        documents = load_documents(path)
    except (OSError, ValueError, yaml.YAMLError) as error:
        print(f"ERROR: rendered output {path} is invalid YAML: {error}", file=sys.stderr)
        return 2, []
    failures = check_rendered_documents(
        documents, str(path), require_prune=require_prune
    )
    for failure in failures:
        print(f"ERROR: {failure}", file=sys.stderr)
    return (2 if failures else 0), documents


def applications(root: Path, catalog: dict) -> dict[str, dict]:
    reachable = reachable_yaml_files(root, catalog)
    found: dict[str, dict] = {}
    for path in yaml_files(root):
        if path.resolve() not in reachable:
            continue
        for document in load_documents(path):
            if not isinstance(document, dict) or document.get("kind") != "Application":
                continue
            metadata = document.get("metadata")
            if isinstance(metadata, dict) and isinstance(metadata.get("name"), str):
                found[metadata["name"]] = document
    return found


MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
CHART_LAYER_TYPE = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"


def anonymous_fetch_with_headers(
    url: str, headers: dict
) -> tuple[bytes, dict[str, str]]:
    request = urllib.request.Request(url)
    for name, value in headers.items():
        # The token must not follow a blob's redirect to another host.
        if name == "Authorization":
            request.add_unredirected_header(name, value)
        else:
            request.add_header(name, value)
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read(), dict(response.headers.items())


def anonymous_fetch(url: str, headers: dict) -> bytes:
    return anonymous_fetch_with_headers(url, headers)[0]


def _sha256(content: bytes) -> str:
    return f"sha256:{hashlib.sha256(content).hexdigest()}"


def pinned_chart(
    repository: str,
    version: str,
    pinned: str,
    fetch: Callable[[str, dict], bytes] = anonymous_fetch,
) -> bytes:
    """The chart archive of the pinned manifest, pulled anonymously.

    The manifest the registry serves for the version must be the pinned one, and
    the archive must be the one that manifest names. Helm's registry client is
    not used, because it falls back to Docker's stored credentials. Uses
    ghcr.io's token endpoint; a registry that differs fails the render.
    """
    host, _, path = repository.removeprefix("oci://").partition("/")
    token = json.loads(
        fetch(f"https://{host}/token?scope=repository:{path}:pull", {})
    )["token"]
    authorization = {"Authorization": f"Bearer {token}"}
    manifest = fetch(
        f"https://{host}/v2/{path}/manifests/{version}",
        {**authorization, "Accept": MANIFEST_TYPE},
    )
    if _sha256(manifest) != pinned:
        raise ValueError(
            f"{repository}:{version} is {_sha256(manifest)}, "
            "not the digest release.yaml pins"
        )
    document = json.loads(manifest)
    layers = document.get("layers") if isinstance(document, dict) else None
    digests = [
        layer.get("digest")
        for layer in layers or []
        if isinstance(layer, dict) and layer.get("mediaType") == CHART_LAYER_TYPE
    ]
    if len(digests) != 1:
        raise ValueError(f"{repository}:{version} did not return a chart manifest")
    archive = fetch(f"https://{host}/v2/{path}/blobs/{digests[0]}", authorization)
    if _sha256(archive) != digests[0]:
        raise ValueError(f"{repository}:{version} chart archive does not match")
    return archive


def value_file_paths(
    value_files: object, root: Path = ROOT
) -> list[Path] | None:
    """Resolve the chart source's value files, with $values at the repo root."""
    if not isinstance(value_files, list) or not value_files:
        print(
            "ERROR: chart source valueFiles must be a non-empty list",
            file=sys.stderr,
        )
        return None
    paths: list[Path] = []
    for entry in value_files:
        if not isinstance(entry, str) or not entry.startswith("$values/"):
            print(
                f"ERROR: unsupported Helm value file {entry!r}; only $values/ paths are supported",
                file=sys.stderr,
            )
            return None
        candidate = (root / entry.removeprefix("$values/")).resolve()
        if not candidate.is_relative_to(root.resolve()) or not candidate.is_file():
            print(
                f"ERROR: Helm value file {entry!r} is missing or outside the repository",
                file=sys.stderr,
            )
            return None
        paths.append(candidate)
    return paths


def render_mouseion(
    output: Path,
    root: Path = ROOT,
    fetch: Callable[[str, dict], bytes] = anonymous_fetch,
    *,
    release_name: str,
    namespace: str,
    value_files: list[Path],
) -> tuple[Path, list[dict]] | None:
    """Render the pinned Mouseion chart once, for its Application."""
    failures = check_mouseion_release(root)
    if failures:
        for failure in failures:
            print(f"ERROR: {failure}", file=sys.stderr)
        return None
    chart = load_mouseion_release(root)[0]["chart"]
    try:
        archive = pinned_chart(
            f"{MOUSEION_CHART_REPO}/{MOUSEION_CHART_NAME}",
            chart["version"],
            chart["digest"],
            fetch,
        )
    except (OSError, ValueError, KeyError) as error:
        print(f"ERROR: cannot pull the Mouseion chart: {error}", file=sys.stderr)
        return None
    command = [
        "helm",
        "template",
        release_name,
    ]
    with tempfile.TemporaryDirectory(dir=output) as temp:
        archive_path = Path(temp) / "chart.tgz"
        archive_path.write_bytes(archive)
        command.extend(
            [
                str(archive_path),
                "--namespace",
                namespace,
                "--include-crds",
            ]
        )
        for values_path in value_files:
            command.extend(["--values", str(values_path)])
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
        )
    if result.returncode != 0:
        print(
            f"ERROR: helm template failed for Mouseion: {result.stderr.strip()}",
            file=sys.stderr,
        )
        return None
    target = output / f"{release_name}-chart.yaml"
    target.write_text(result.stdout, encoding="utf-8")
    status, documents = validate_rendered(target, require_prune=False)
    failures = mouseion_chart_failures(documents, root)
    for failure in failures:
        print(f"ERROR: {target}: {failure}", file=sys.stderr)
    return None if status != 0 or failures else (target, documents)


def catalog_root_failures(documents: list[dict], source: str) -> list[str]:
    """Judge a rendered catalog root: what Argo CD receives."""
    return check_rendered_set(documents, source, require_prune=True) + [
        f"{source}: {message}" for message in mouseion_project_failures(documents)
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    catalog_output = output / "catalog"
    helm_output = output / "helm"
    kustomize_output = output / "kustomize"
    schema_output = output / "crd-schemas"
    for directory in (catalog_output, helm_output, kustomize_output, schema_output):
        directory.mkdir(parents=True, exist_ok=True)
    graph_failures = check_argo_graph(ROOT)
    if graph_failures:
        for failure in graph_failures:
            print(f"ERROR: {failure}", file=sys.stderr)
        return 2
    catalog = json.loads((ROOT / "validation/catalog.json").read_text(encoding="utf-8"))
    documents = applications(ROOT, catalog)
    try:
        crd_sources = json.loads(
            (ROOT / "validation/crd-sources.json").read_text(encoding="utf-8")
        )
        pinned_documents = download_pinned_sources(crd_sources)
    except (OSError, ValueError, yaml.YAMLError) as error:
        print(f"ERROR: cannot download pinned CRD sources: {error}", file=sys.stderr)
        return 2
    crd_scopes: dict[tuple[str, str], str] = {}
    for source_documents in pinned_documents.values():
        crd_scopes.update(extract_crd_scopes(source_documents))
    rendered: list[Path] = []
    all_catalog_docs: list[dict] = []
    all_child_docs: list[dict] = []
    rendered_by_application: dict[str, list[dict]] = {}
    crd_schemas: dict[str, dict] = {}

    for relative in catalog.get("roots", []):
        if not isinstance(relative, str):
            print(f"ERROR: catalog root {relative!r} is malformed", file=sys.stderr)
            return 2
        result = subprocess.run(
            ["kubectl", "kustomize", relative],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            print(
                f"ERROR: kubectl kustomize failed for root {relative!r}: {result.stderr.strip()}",
                file=sys.stderr,
            )
            return 2
        target = catalog_output / f"{Path(relative).name}.yaml"
        target.write_text(result.stdout, encoding="utf-8")
        status, docs = validate_rendered(target, require_prune=True)
        if status != 0:
            return 2
        failures = catalog_root_failures(docs, str(target))
        for failure in failures:
            print(f"ERROR: {failure}", file=sys.stderr)
        if failures:
            return 2
        all_catalog_docs.extend(docs)
        rendered.append(target)
        print(target)

    rendered_catalog_apps = {
        document.get("metadata", {}).get("name")
        for document in all_catalog_docs
        if isinstance(document, dict)
        and document.get("kind") == "Application"
        and isinstance(document.get("metadata"), dict)
    }
    expected_names = {
        entry["name"]
        for entry in catalog.get("applications", [])
        if isinstance(entry, dict) and isinstance(entry.get("name"), str)
    }
    if rendered_catalog_apps != expected_names:
        print(
            "ERROR: rendered catalog Applications do not match validation/catalog.json",
            file=sys.stderr,
        )
        return 2

    for entry in catalog.get("applications", []):
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        local_path = entry.get("path")
        if not isinstance(name, str) or not isinstance(local_path, str):
            print(f"ERROR: catalog application {entry!r} is malformed", file=sys.stderr)
            return 2
        application = documents.get(name)
        if not isinstance(application, dict):
            print(f"ERROR: Application {name!r} is missing or unreachable", file=sys.stderr)
            return 2
        spec = application.get("spec")
        if not isinstance(spec, dict):
            print(f"ERROR: Application {name!r} spec is malformed", file=sys.stderr)
            return 2
        chart_source: dict | None = None
        local_source: object
        if "sources" in spec:
            sources = spec.get("sources")
            if not isinstance(sources, list):
                print(f"ERROR: Application {name!r} sources are malformed", file=sys.stderr)
                return 2
            chart_sources = [
                source
                for source in sources
                if is_chart_source(source, name)
            ]
            local_sources = [
                source
                for source in sources
                if isinstance(source, dict)
                and not is_chart_source(source, name)
            ]
            if len(chart_sources) != 1 or len(local_sources) != 1:
                print(
                    f"ERROR: Application {name!r} must have exactly one chart source and one local source",
                    file=sys.stderr,
                )
                return 2
            chart_source = chart_sources[0]
            local_source = local_sources[0]
        elif "source" in spec:
            local_source = spec.get("source")
        else:
            print(f"ERROR: Application {name!r} has no source", file=sys.stderr)
            return 2
        for source, is_chart in ((local_source, False), (chart_source, True)):
            if source is None:
                continue
            if not isinstance(source, dict):
                print(f"ERROR: Application {name!r} source is malformed", file=sys.stderr)
                return 2
            for message in source_option_failures(source, name, chart=is_chart):
                print(f"ERROR: {message}", file=sys.stderr)
                return 2
        if not isinstance(local_source, dict) or local_source.get("path") != local_path:
            print(
                f"ERROR: Application {name!r} local source path does not match the catalog",
                file=sys.stderr,
            )
            return 2
        local_result = subprocess.run(
            ["kubectl", "kustomize", local_path],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if local_result.returncode != 0:
            print(
                f"ERROR: kubectl kustomize failed for {local_path!r}: {local_result.stderr.strip()}",
                file=sys.stderr,
            )
            return 2
        local_target = kustomize_output / f"{name}.yaml"
        local_target.write_text(local_result.stdout, encoding="utf-8")
        status, local_docs = validate_rendered(local_target, require_prune=True)
        if status != 0:
            return 2
        if not local_docs:
            print(
                f"ERROR: Application {name!r} local source rendered no resources",
                file=sys.stderr,
            )
            return 2
        all_child_docs.extend(local_docs)
        rendered_by_application[name] = list(local_docs)
        rendered.append(local_target)
        print(local_target)
        if chart_source is None:
            continue
        expected = entry.get("chart")
        repo_url = chart_source.get("repoURL")
        chart = chart_source.get("chart")
        revision = chart_source.get("targetRevision")
        mouseion = name == MOUSEION_APPLICATION_NAME
        chart_valid = mouseion or (isinstance(chart, str) and bool(chart))
        if (
            not isinstance(repo_url, str)
            or not repo_url
            or not chart_valid
            or not isinstance(revision, str)
            or not EXACT_CHART_VERSION.match(revision)
        ):
            print(
                f"ERROR: Application {name!r} chart source is invalid or not exact",
                file=sys.stderr,
            )
            return 2
        if mouseion:
            matches_catalog = (
                isinstance(expected, dict)
                and expected.get("repoURL") == repo_url
                and expected.get("path") == chart_source.get("path")
                and expected.get("version") == revision
            )
        else:
            matches_catalog = isinstance(expected, dict) and (
                expected.get("repoURL") == repo_url
                and expected.get("chart") == chart
                and expected.get("version") == revision
            )
        if not matches_catalog:
            print(
                f"ERROR: Application {name!r} chart source does not match the catalog",
                file=sys.stderr,
            )
            return 2
        helm = chart_source.get("helm")
        helm = helm if isinstance(helm, dict) else {}
        release = helm.get("releaseName") or name
        values_text: str | None = None
        if helm.get("values") is not None:
            values_text = helm["values"]
            if not isinstance(values_text, str):
                print(
                    f"ERROR: Application {name!r} helm.values must be a string",
                    file=sys.stderr,
                )
                return 2
        if helm.get("valuesObject") is not None:
            if values_text is not None:
                print(
                    f"ERROR: Application {name!r} sets both values and valuesObject",
                    file=sys.stderr,
                )
                return 2
            values_text = yaml.safe_dump(helm["valuesObject"])
        resolved_value_files: list[Path] | None = None
        if helm.get("valueFiles") is not None:
            if values_text is not None:
                print(
                    f"ERROR: Application {name!r} sets both inline values and valueFiles",
                    file=sys.stderr,
                )
                return 2
            resolved_value_files = value_file_paths(helm["valueFiles"], ROOT)
            if resolved_value_files is None:
                return 2
        destination = spec.get("destination")
        namespace = destination.get("namespace") if isinstance(destination, dict) else None
        if not isinstance(namespace, str) or not namespace:
            print(
                f"ERROR: Application {name!r} destination namespace is missing",
                file=sys.stderr,
            )
            return 2
        if name == MOUSEION_APPLICATION_NAME:
            mouseion = render_mouseion(
                helm_output,
                ROOT,
                anonymous_fetch,
                release_name=release,
                namespace=namespace,
                value_files=resolved_value_files,
            )
            if mouseion is None:
                return 2
            target, helm_docs = mouseion
        else:
            command = ["helm", "template", str(release)]
            if repo_url.startswith("oci://") or "://" not in repo_url:
                oci_repo = repo_url if repo_url.startswith("oci://") else f"oci://{repo_url}"
                command.append(f"{oci_repo.rstrip('/')}/{chart}")
            else:
                command.extend([str(chart), "--repo", repo_url])
            command.extend(
                [
                    "--version",
                    revision,
                    "--namespace",
                    namespace,
                    "--include-crds",
                ]
            )
            with tempfile.TemporaryDirectory(dir=output) as temp:
                if values_text is not None:
                    values_file = Path(temp) / "values.yaml"
                    values_file.write_text(values_text, encoding="utf-8")
                    command.extend(["--values", str(values_file)])
                result = subprocess.run(command, capture_output=True, text=True, check=False)
            if result.returncode != 0:
                print(
                    f"ERROR: helm template failed for {name!r}: {result.stderr.strip()}",
                    file=sys.stderr,
                )
                return 2
            target = helm_output / f"{name}-{chart}.yaml"
            target.write_text(result.stdout, encoding="utf-8")
            status, helm_docs = validate_rendered(target, require_prune=False)
            if status != 0:
                return 2
            if not helm_docs:
                print(
                    f"ERROR: Application {name!r} chart source rendered no resources",
                    file=sys.stderr,
                )
                return 2
        crd_schemas.update(extract_crd_schemas(helm_docs))
        all_child_docs.extend(helm_docs)
        rendered_by_application[name].extend(helm_docs)
        rendered.append(target)
        print(target)

    if not rendered:
        print("ERROR: no sources were rendered", file=sys.stderr)
        return 2
    if crd_schemas:
        write_schemas(crd_schemas, schema_output)
    projects: dict[str, dict] = {}
    for document in all_catalog_docs:
        if not isinstance(document, dict) or document.get("kind") != "AppProject":
            continue
        metadata = document.get("metadata")
        if isinstance(metadata, dict) and isinstance(metadata.get("name"), str):
            projects[metadata["name"]] = document
    crd_scopes.update(
        extract_crd_scopes(all_catalog_docs + all_child_docs)
    )
    failures: list[str] = rendered_project_kind_failures(
        all_catalog_docs, rendered_by_application, projects, crd_scopes
    )
    failures.extend(
        check_rendered_set(
            all_child_docs,
            "rendered",
            require_prune=False,
            require_gateway=True,
        )
    )
    failures.extend(
        check_rendered_ownership(all_catalog_docs + all_child_docs, ROOT)
    )
    for failure in failures:
        print(f"ERROR: {failure}", file=sys.stderr)
    return 2 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
