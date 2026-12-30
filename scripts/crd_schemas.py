#!/usr/bin/env python3
"""Derive kubeconform JSON schemas from pinned CRD openAPIV3Schema definitions."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
SOURCES_FILE = ROOT / "validation/crd-sources.json"
SCHEMA_DIR = ROOT / "validation/schemas/crd"


def schema_filename(kind: str, group: str, version: str) -> str:
    group_first = group.split(".")[0].lower() if group else ""
    suffix = f"-{group_first}-{version}" if group_first else f"-{version}"
    return f"{kind.lower()}{suffix}.json"


def normalize_schema(node: object) -> object:
    """Convert CRD OpenAPI v3 schema keywords into JSON Schema for kubeconform."""
    if isinstance(node, list):
        return [normalize_schema(item) for item in node]
    if not isinstance(node, dict):
        return node
    normalized: dict[str, object] = {}
    for key, value in node.items():
        if key.startswith("x-kubernetes"):
            continue
        if key in {"description", "title", "example", "nullable"}:
            continue
        normalized[key] = normalize_schema(value)
    if node.get("nullable") is True:
        schema_type = normalized.get("type")
        if isinstance(schema_type, str):
            normalized["type"] = [schema_type, "null"]
        elif isinstance(schema_type, list):
            if "null" not in schema_type:
                normalized["type"] = [*schema_type, "null"]
        else:
            normalized.setdefault("anyOf", [])
            if isinstance(normalized["anyOf"], list):
                normalized["anyOf"].append({"type": "null"})
        enum = normalized.get("enum")
        if isinstance(enum, list) and None not in enum:
            normalized["enum"] = [*enum, None]
    if node.get("x-kubernetes-int-or-string") is True and "type" not in normalized:
        normalized.setdefault("anyOf", [{"type": "integer"}, {"type": "string"}])
    if node.get("x-kubernetes-preserve-unknown-fields") is True:
        normalized.setdefault("additionalProperties", True)
    if node.get("x-kubernetes-embedded-resource") is True:
        normalized.setdefault("type", "object")
        normalized.setdefault("additionalProperties", True)
    return normalized


def extract_crd_schemas(documents: object) -> dict[str, dict]:
    schemas: dict[str, dict] = {}
    for document in documents:
        if not isinstance(document, dict) or document.get("kind") != "CustomResourceDefinition":
            continue
        spec = document.get("spec")
        if not isinstance(spec, dict):
            continue
        group = spec.get("group")
        names = spec.get("names")
        kind = names.get("kind") if isinstance(names, dict) else None
        versions = spec.get("versions")
        if not isinstance(group, str) or not isinstance(kind, str) or not isinstance(versions, list):
            continue
        for version_entry in versions:
            if not isinstance(version_entry, dict):
                continue
            version = version_entry.get("name")
            schema = version_entry.get("schema")
            openapi = schema.get("openAPIV3Schema") if isinstance(schema, dict) else None
            if not isinstance(version, str) or not isinstance(openapi, dict):
                continue
            normalized = normalize_schema(openapi)
            if not isinstance(normalized, dict):
                continue
            normalized["$schema"] = "https://json-schema.org/draft/2020-12/schema"
            schemas[schema_filename(kind, group, version)] = normalized
    return schemas


def extract_crd_scopes(documents: object) -> dict[tuple[str, str], str]:
    """Map each CRD's (group, kind) to its declared scope."""
    scopes: dict[tuple[str, str], str] = {}
    for document in documents:
        if not isinstance(document, dict) or document.get("kind") != "CustomResourceDefinition":
            continue
        spec = document.get("spec")
        if not isinstance(spec, dict):
            continue
        group = spec.get("group")
        names = spec.get("names")
        kind = names.get("kind") if isinstance(names, dict) else None
        scope = spec.get("scope")
        if not isinstance(group, str) or not isinstance(kind, str) or not isinstance(scope, str):
            continue
        scopes[(group, kind)] = scope
    return scopes


def write_schemas(schemas: dict[str, dict], output_dir: Path) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for filename, schema in sorted(schemas.items()):
        target = output_dir / filename
        target.write_text(
            json.dumps(schema, separators=(",", ":"), sort_keys=True) + "\n",
            encoding="utf-8",
        )
        written.append(target)
    return written


def load_crd_documents(path: Path) -> list[object]:
    return [
        document
        for document in yaml.safe_load_all(path.read_text(encoding="utf-8"))
        if document is not None
    ]


def download_pinned_sources(sources: dict) -> dict[str, list[object]]:
    documents: dict[str, list[object]] = {}
    for name, entry in sorted(sources.items()):
        url = entry.get("url")
        expected_sha256 = entry.get("sha256")
        if not isinstance(url, str) or not isinstance(expected_sha256, str):
            raise ValueError(f"pinned CRD source {name!r} is malformed")
        with urllib.request.urlopen(url, timeout=60) as response:
            payload = response.read()
        actual_sha256 = hashlib.sha256(payload).hexdigest()
        if actual_sha256 != expected_sha256:
            raise ValueError(
                f"pinned CRD source {name!r} sha256 mismatch: expected {expected_sha256}, got {actual_sha256}"
            )
        documents[name] = [
            document
            for document in yaml.safe_load_all(payload.decode("utf-8"))
            if document is not None
        ]
    return documents


def pinned_schemas(sources_file: Path = SOURCES_FILE) -> dict[str, dict]:
    sources = json.loads(sources_file.read_text(encoding="utf-8"))
    documents = download_pinned_sources(sources)
    schemas: dict[str, dict] = {}
    for name, entries in documents.items():
        extracted = extract_crd_schemas(entries)
        for filename, schema in extracted.items():
            schema["$comment"] = f"Derived from pinned CRD source {name}"
            schemas[filename] = schema
    return schemas


def verify_pinned(schema_dir: Path = SCHEMA_DIR, sources_file: Path = SOURCES_FILE) -> list[str]:
    failures: list[str] = []
    expected = pinned_schemas(sources_file)
    actual_files = {path.name for path in schema_dir.glob("*.json")} if schema_dir.is_dir() else set()
    for filename in sorted(set(expected) - actual_files):
        failures.append(f"missing pinned CRD schema {filename}")
    for filename in sorted(actual_files - set(expected)):
        failures.append(f"unexpected pinned CRD schema {filename}")
    for filename in sorted(set(expected) & actual_files):
        actual = json.loads((schema_dir / filename).read_text(encoding="utf-8"))
        if actual != expected[filename]:
            failures.append(f"pinned CRD schema {filename} is not current")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write pinned schemas to validation/schemas/crd")
    parser.add_argument("--verify", action="store_true", help="verify committed pinned schemas match pinned sources")
    parser.add_argument("--output", type=Path, help="write derived pinned schemas to this directory")
    args = parser.parse_args()
    if not (args.write or args.verify or args.output):
        parser.error("choose --write, --verify or --output")
    try:
        if args.verify:
            failures = verify_pinned()
            for failure in failures:
                print(f"ERROR: {failure}", file=sys.stderr)
            return int(bool(failures))
        schemas = pinned_schemas()
        if args.write:
            write_schemas(schemas, SCHEMA_DIR)
        if args.output:
            write_schemas(schemas, args.output)
    except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
