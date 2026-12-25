#!/usr/bin/env python3
"""Render every catalog Helm chart and local Kustomize source for schema checks."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from validate_repository import check_rendered_documents


ROOT = Path(__file__).resolve().parents[1]
EXACT_CHART_VERSION = re.compile(
    r"^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)


def yaml_files(root: Path) -> list[Path]:
    return sorted(
        path
        for path in root.rglob("*")
        if path.is_file()
        and path.suffix in {".yaml", ".yml"}
        and "tests" not in path.parts
        and ".github/workflows" not in path.as_posix()
    )


def load_documents(path: Path) -> list[dict]:
    documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    return [document for document in documents if document is not None]


def validate_rendered(path: Path) -> int:
    try:
        documents = load_documents(path)
    except (OSError, yaml.YAMLError) as error:
        print(f"ERROR: rendered output {path} is invalid YAML: {error}", file=sys.stderr)
        return 2
    failures = check_rendered_documents(documents, str(path))
    for failure in failures:
        print(f"ERROR: {failure}", file=sys.stderr)
    return 2 if failures else 0


def applications(root: Path) -> dict[str, dict]:
    found: dict[str, dict] = {}
    for path in yaml_files(root):
        for document in load_documents(path):
            if not isinstance(document, dict) or document.get("kind") != "Application":
                continue
            metadata = document.get("metadata")
            if isinstance(metadata, dict) and isinstance(metadata.get("name"), str):
                found[metadata["name"]] = document
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    helm_output = output / "helm"
    kustomize_output = output / "kustomize"
    helm_output.mkdir(parents=True, exist_ok=True)
    kustomize_output.mkdir(parents=True, exist_ok=True)
    catalog = json.loads((ROOT / "validation/catalog.json").read_text(encoding="utf-8"))
    documents = applications(ROOT)
    rendered: list[Path] = []
    for entry in catalog.get("applications", []):
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        local_path = entry.get("path")
        if not isinstance(name, str) or not isinstance(local_path, str):
            print(f"ERROR: catalog application {entry!r} is malformed", file=sys.stderr)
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
        if validate_rendered(local_target) != 0:
            return 2
        rendered.append(local_target)
        print(local_target)
        if "chart" not in entry:
            continue
        expected = entry.get("chart")
        application = documents.get(name)
        if not isinstance(application, dict):
            print(f"ERROR: Application {name!r} is missing", file=sys.stderr)
            return 2
        spec = application.get("spec")
        if not isinstance(spec, dict):
            print(f"ERROR: Application {name!r} spec is malformed", file=sys.stderr)
            return 2
        sources = [
            source
            for source in spec.get("sources", [])
            if isinstance(source, dict) and "chart" in source
        ]
        if len(sources) != 1:
            print(
                f"ERROR: Application {name!r} must have exactly one chart source",
                file=sys.stderr,
            )
            return 2
        source = sources[0]
        repo_url = source.get("repoURL")
        chart = source.get("chart")
        revision = source.get("targetRevision")
        if (
            not isinstance(repo_url, str)
            or not repo_url
            or not isinstance(chart, str)
            or not chart
            or not isinstance(revision, str)
            or not EXACT_CHART_VERSION.match(revision)
        ):
            print(
                f"ERROR: Application {name!r} chart source is invalid or not exact",
                file=sys.stderr,
            )
            return 2
        if not isinstance(expected, dict) or (
            expected.get("repoURL") != repo_url
            or expected.get("chart") != chart
            or expected.get("version") != revision
        ):
            print(
                f"ERROR: Application {name!r} chart source does not match the catalog",
                file=sys.stderr,
            )
            return 2
        helm = source.get("helm")
        helm = helm if isinstance(helm, dict) else {}
        release = helm.get("releaseName") or name
        if helm.get("valueFiles"):
            print(
                f"ERROR: Application {name!r} valueFiles are not supported by this renderer",
                file=sys.stderr,
            )
            return 2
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
        destination = spec.get("destination")
        namespace = destination.get("namespace") if isinstance(destination, dict) else None
        if not isinstance(namespace, str) or not namespace:
            print(
                f"ERROR: Application {name!r} destination namespace is missing",
                file=sys.stderr,
            )
            return 2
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
        if validate_rendered(target) != 0:
            return 2
        rendered.append(target)
        print(target)
    if not rendered:
        print("ERROR: no sources were rendered", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
