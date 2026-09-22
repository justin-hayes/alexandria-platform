#!/usr/bin/env python3
"""Credential-free policy checks for the Alexandria platform repository."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Iterable

import yaml


ROOT = Path(__file__).resolve().parents[1]
SECRET_PATTERNS = (
    re.compile(r"(?:gh[pousr]|github_pat|AKIA)[A-Za-z0-9_-]{12,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(
        r"(?im)^\s*[A-Za-z0-9_.-]*(?:password|secret|token|private[_-]?key|"
        r"api[_-]?key|access[_-]?key)\s*[:=]\s*[\"']?"
        r"(?!dry-run|short-lived|replace-with|example|dummy|test)"
        r"[A-Za-z0-9+/=_-]{20,}[\"']?\s*(?:#.*)?$"
    ),
)
MUTABLE_REFERENCE = re.compile(
    r"(?:version|ref|revision|tag)\s*:\s*[\"']?"
    r"(?:latest|stable|master|HEAD|\*|[~^><])(?:[\"']|\s|$)",
    re.IGNORECASE,
)
PINNED_ACTION = re.compile(r"uses:\s*[^\s@]+@([0-9a-f]{40})\b")


def report(path: Path, message: str) -> str:
    return f"{path.relative_to(ROOT)}: {message}"


def files() -> Iterable[Path]:
    yield from sorted(path for path in ROOT.rglob("*") if path.is_file())


def yaml_files() -> Iterable[Path]:
    for path in files():
        if (
            path.suffix in {".yaml", ".yml"}
            and "tests" not in path.parts
            and ".github/workflows" not in path.as_posix()
        ):
            yield path


def load_documents(path: Path) -> list[dict]:
    try:
        documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError) as error:
        raise ValueError(str(error)) from error
    return [document for document in documents if document is not None]


def check_secrets() -> list[str]:
    failures: list[str] = []
    for path in files():
        if path.name == "validate_repository.py" or path.suffix == ".pyc":
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if any(pattern.search(text) for pattern in SECRET_PATTERNS):
            failures.append(report(path, "secret-like material is committed"))
    return failures


def check_immutable_references() -> list[str]:
    failures: list[str] = []
    workflow_paths = [path for path in files() if ".github/workflows" in path.as_posix()]
    for path in workflow_paths:
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "uses:" in line and not PINNED_ACTION.search(line):
                failures.append(report(path, f"line {line_number} uses an unpinned action"))
    for path in yaml_files():
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if MUTABLE_REFERENCE.search(line):
                failures.append(report(path, f"line {line_number} uses a mutable reference"))
    return failures


def check_yaml_documents() -> list[str]:
    failures: list[str] = []
    for path in yaml_files():
        try:
            documents = load_documents(path)
        except ValueError as error:
            failures.append(report(path, f"invalid YAML: {error}"))
            continue
        if path.name == "kustomization.yaml":
            continue
        for document in documents:
            if not isinstance(document, dict):
                failures.append(report(path, "document must be a mapping"))
                continue
            if not document.get("apiVersion") or not document.get("kind"):
                failures.append(report(path, "resource must declare apiVersion and kind"))
            metadata = document.get("metadata")
            if not isinstance(metadata, dict) or not metadata.get("name"):
                failures.append(report(path, "resource must declare metadata.name"))
    return failures


def nested_value(document: dict, dotted_path: str) -> object:
    value: object = document
    for part in dotted_path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def check_schema_policy() -> list[str]:
    policy_path = ROOT / "validation/schema-policy.json"
    failures: list[str] = []
    try:
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return [report(policy_path, f"invalid schema policy: {error}")]
    schemas = policy.get("schemas", {})
    for path in yaml_files():
        if path.name == "kustomization.yaml":
            continue
        for document in load_documents(path):
            if not isinstance(document, dict):
                continue
            schema_key = f"{document.get('apiVersion')}/{document.get('kind')}"
            required = schemas.get(schema_key)
            if required is None:
                failures.append(report(path, f"no pinned schema policy for {schema_key}"))
                continue
            for field in required:
                if nested_value(document, field) is None:
                    failures.append(report(path, f"schema requires {field}"))
    return failures


def check_catalog_paths() -> list[str]:
    failures: list[str] = []
    catalog_path = ROOT / "validation/catalog.json"
    try:
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return [report(catalog_path, f"invalid catalog policy: {error}")]
    for relative in catalog["roots"] + catalog["workload_bindings"]:
        path = ROOT / relative
        if not path.is_dir() or not (path / "kustomization.yaml").is_file():
            failures.append(report(catalog_path, f"catalog path is incomplete: {relative}"))
    for unit in catalog["lifecycle_units"]:
        path = ROOT / "components" / unit
        if not path.is_dir() or not (path / "kustomization.yaml").is_file():
            failures.append(report(catalog_path, f"lifecycle unit is incomplete: {unit}"))
    return failures


def check_ownership() -> list[str]:
    policy_path = ROOT / "validation/ownership.json"
    try:
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return [report(policy_path, f"invalid ownership policy: {error}")]
    bootstrap = set(policy.get("bootstrap", []))
    reconciled = set(policy.get("reconciled", []))
    failures = [
        report(policy_path, f"ownership overlaps for {resource}")
        for resource in sorted(bootstrap & reconciled)
    ]
    if not bootstrap or not reconciled:
        failures.append(report(policy_path, "both ownership domains must be non-empty"))
    claims = policy.get("resource_claims", {})
    bootstrap_claims = set(claims.get("bootstrap", []))
    reconciled_claims = set(claims.get("reconciled", []))
    for resource in sorted(bootstrap_claims & reconciled_claims):
        failures.append(report(policy_path, f"resource claims overlap for {resource}"))
    actual_resources = set()
    for path in yaml_files():
        for document in load_documents(path):
            if not isinstance(document, dict) or document.get("kind") == "Kustomization":
                continue
            metadata = document.get("metadata", {})
            actual_resources.add(
                f"{document.get('apiVersion')}/{document.get('kind')}/"
                f"{metadata.get('namespace')}/{metadata.get('name')}"
            )
    for resource in sorted((bootstrap_claims | reconciled_claims) - actual_resources):
        failures.append(report(policy_path, f"claimed resource is not declared: {resource}"))
    return failures


def check_kustomizations() -> list[str]:
    failures: list[str] = []
    for path in ROOT.rglob("kustomization.yaml"):
        try:
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as error:
            failures.append(report(path, f"invalid Kustomization: {error}"))
            continue
        if not isinstance(document, dict) or document.get("kind") != "Kustomization":
            failures.append(report(path, "must be a Kustomization"))
            continue
        if document.get("generators") or document.get("configMapGenerator") or document.get("secretGenerator"):
            failures.append(report(path, "generators are forbidden"))
        for resource in document.get("resources", []):
            if not isinstance(resource, str) or resource.startswith("http"):
                failures.append(report(path, "resources must be explicit local paths"))
                continue
            target = path.parent / resource
            if not target.exists():
                failures.append(report(path, f"resource does not exist: {resource}"))
    return failures


def check_argo_graph() -> list[str]:
    failures: list[str] = []
    catalog = json.loads((ROOT / "validation/catalog.json").read_text(encoding="utf-8"))
    expected = {item["name"]: item for item in catalog["applications"]}
    applications = []
    for path in yaml_files():
        for document in load_documents(path):
            if isinstance(document, dict) and document.get("kind") == "Application":
                applications.append((path, document))
    actual_names = {application[1]["metadata"]["name"] for application in applications}
    if actual_names != set(expected):
        failures.append("catalog: explicit Applications do not match validation/catalog.json")
    waves = []
    for path, application in applications:
        metadata = application["metadata"]
        spec = application["spec"]
        expected_application = expected.get(metadata["name"])
        if expected_application is None:
            continue
        source = spec.get("source", {})
        if source.get("repoURL") != "https://github.com/justin-hayes/alexandria-platform.git":
            failures.append(report(path, f"{metadata['name']} has an unexpected source"))
        if source.get("targetRevision") != "main" or source.get("path") != expected_application["path"]:
            failures.append(report(path, f"{metadata['name']} must use protected main and an explicit path"))
        if spec.get("project") != expected_application["project"]:
            failures.append(report(path, f"{metadata['name']} has an unexpected AppProject"))
        if spec.get("project") == "default":
            failures.append(report(path, f"{metadata['name']} may not use the default AppProject"))
        if spec.get("destination", {}).get("namespace") != expected_application["namespace"]:
            failures.append(report(path, f"{metadata['name']} has an unexpected destination namespace"))
        automated = spec.get("syncPolicy", {}).get("automated", {})
        if automated.get("allowEmpty") is not False or not automated.get("prune") or not automated.get("selfHeal"):
            failures.append(report(path, f"{metadata['name']} must enable safe automated sync"))
        if metadata.get("annotations", {}).get("argocd.argoproj.io/sync-options") != "Prune=confirm":
            failures.append(report(path, f"{metadata['name']} must require prune confirmation"))
        try:
            wave = int(metadata.get("annotations", {}).get("argocd.argoproj.io/sync-wave", "-1"))
            waves.append(wave)
            if wave != expected_application["wave"]:
                failures.append(report(path, f"{metadata['name']} has an unexpected sync wave"))
        except ValueError:
            failures.append(report(path, f"{metadata['name']} has an invalid sync wave"))
    if waves != sorted(waves) or len(set(waves)) != len(waves):
        failures.append("catalog: lifecycle Application sync waves must be unique and ordered")
    projects = {
        document["metadata"]["name"]: document
        for path in yaml_files()
        for document in load_documents(path)
        if isinstance(document, dict) and document.get("kind") == "AppProject"
    }
    for _, application in applications:
        spec = application["spec"]
        project = projects.get(spec.get("project"), {})
        destinations = project.get("spec", {}).get("destinations", [])
        destination = spec.get("destination", {})
        if not any(
            item.get("server") == destination.get("server")
            and item.get("namespace") == destination.get("namespace")
            for item in destinations
        ):
            failures.append(
                f"catalog: {application['metadata']['name']} targets a namespace outside its AppProject"
            )
    return failures


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("check", choices=("all", "secrets", "immutable", "catalog"))
    args = parser.parse_args()
    if args.check == "secrets":
        failures = check_secrets()
    elif args.check == "immutable":
        failures = check_immutable_references()
    elif args.check == "catalog":
        failures = (
            check_yaml_documents()
            + check_schema_policy()
            + check_catalog_paths()
            + check_ownership()
            + check_kustomizations()
            + check_argo_graph()
        )
    else:
        failures = (
            check_secrets()
            + check_immutable_references()
            + check_yaml_documents()
            + check_schema_policy()
            + check_catalog_paths()
            + check_ownership()
            + check_kustomizations()
            + check_argo_graph()
        )
    for failure in failures:
        print(f"ERROR: {failure}", file=sys.stderr)
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
