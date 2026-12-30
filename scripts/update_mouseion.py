#!/usr/bin/env python3
"""Pin the newest Mouseion main build in the platform repository.

Reads the Mouseion pins on ``main`` and the public GHCR registry anonymously.
On ``follow: hold`` it does nothing.  With ``follow: main`` it selects the
highest ``0.0.0-main.<run>.<attempt>`` chart tag, numbered numerically, and
rewrites only the six pin values in the three allowed files:

- ``clusters/homelab/applications/mouseion.yaml``: the chart source
  ``targetRevision``;
- ``validation/catalog.json``: Mouseion's ``chart.version``;
- ``workloads/mouseion/release.yaml``: ``chart.version``, ``chart.digest``,
  ``web.digest`` and ``nlp.digest``.

If the build is newer than the pinned one, it prepares the
``automation/mouseion`` branch with one commit and prints a JSON metadata
object to stdout; otherwise it prints nothing and changes nothing.  The
metadata includes whether the branch changed and its commit so the workflow
can reconcile the pull request, validation dispatch and auto-merge on every
run, even when the branch already matches.  A missing or malformed digest
fails the run before anything is changed.

Options and environment overrides (command-line options win):
  --repo-root            MOUSEION_REPO_ROOT            git repo to update
  --work-branch          MOUSEION_WORK_BRANCH          branch to prepare
  --registry-repository  MOUSEION_REGISTRY_REPOSITORY  chart OCI repository
  --registry-base        MOUSEION_REGISTRY_BASE        registry URL override

``--registry-base`` replaces the https origin of the chart repository and is
used by the local fake-registry tests.  ``--registry-repository`` defaults to
``oci://ghcr.io/justin-hayes/mouseion/chart`` and ``--work-branch`` to
``automation/mouseion``.  The ``--select-pr`` and ``--needs-dispatch`` modes
apply the workflow's safe PR selection and validation dispatch decisions to
json files from ``gh``.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
from dataclasses import dataclass
from json.decoder import scanstring
from pathlib import Path

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from render_sources import (  # noqa: E402
    MANIFEST_TYPE,
    anonymous_fetch,
    anonymous_fetch_with_headers,
    pinned_chart,
)

DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPOSITORY = "oci://ghcr.io/justin-hayes/mouseion/chart"
DEFAULT_WORK_BRANCH = "automation/mouseion"
DEFAULT_PR_REPOSITORY = "justin-hayes/alexandria-platform"
RELEASE_PATH = "workloads/mouseion/release.yaml"
APPLICATION_PATH = "clusters/homelab/applications/mouseion.yaml"
CATALOG_PATH = "validation/catalog.json"
MAIN_BUILD = re.compile(r"^0\.0\.0-main\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SHA256_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
COMMIT_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
ANNOTATION_COMMIT = "io.github.justin-hayes.mouseion/commit"
ANNOTATION_APP_MIGRATIONS = "io.github.justin-hayes.mouseion/app-migrations"
ANNOTATION_RIVER_VERSION = "io.github.justin-hayes.mouseion/river-version"


class UpdateError(Exception):
    """A failure that leaves the repository unchanged."""


@dataclass(frozen=True)
class Pins:
    follow: str
    version: str
    chart_digest: str
    web_digest: str
    nlp_digest: str


def _run_git(
    repo: Path,
    *args: str,
    check: bool = True,
    env: dict[str, str] | None = None,
    input: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(
        ["git", *args],
        cwd=repo,
        env=env,
        input=input,
        capture_output=True,
        check=False,
    )
    if check and result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise UpdateError(f"git {' '.join(args)} failed: {detail}")
    return result


def _resolve_commit(repo: Path, ref: str) -> str | None:
    result = _run_git(
        repo, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", check=False
    )
    if result.returncode != 0:
        return None
    commit = result.stdout.decode("utf-8", "replace").strip()
    return commit or None


def _main_commit(repo: Path) -> str:
    commit = _resolve_commit(repo, "refs/remotes/origin/main") or _resolve_commit(
        repo, "refs/heads/main"
    )
    if commit is None:
        raise UpdateError("main branch was not found in the repository")
    return commit


def _git_file(repo: Path, commit: str, path: str) -> str:
    result = _run_git(repo, "show", f"{commit}:{path}", check=False)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise UpdateError(f"cannot read {path} on main: {detail}")
    try:
        return result.stdout.decode("utf-8")
    except UnicodeDecodeError as error:
        raise UpdateError(f"{path} on main is not UTF-8: {error}") from error


def _read_release_pins(release_text: str) -> Pins | None:
    try:
        release = yaml.safe_load(release_text)
    except yaml.YAMLError as error:
        raise UpdateError(f"invalid release.yaml: {error}") from error
    if not isinstance(release, dict):
        raise UpdateError("release.yaml must be a mapping")
    follow = release.get("follow")
    if follow == "hold":
        return None
    if follow != "main":
        raise UpdateError("release.yaml follow must be main or hold")
    chart = release.get("chart")
    web = release.get("web")
    nlp = release.get("nlp")
    if not all(isinstance(value, dict) for value in (chart, web, nlp)):
        raise UpdateError("release.yaml must hold chart, web and nlp mappings")
    version = chart.get("version")
    chart_digest = chart.get("digest")
    web_digest = web.get("digest")
    nlp_digest = nlp.get("digest")
    if not isinstance(version, str) or not version:
        raise UpdateError("release.yaml chart.version is missing")
    for name, value in (
        ("chart.digest", chart_digest),
        ("web.digest", web_digest),
        ("nlp.digest", nlp_digest),
    ):
        if not isinstance(value, str) or not value:
            raise UpdateError(f"release.yaml {name} is missing")
    return Pins(
        follow=follow,
        version=version,
        chart_digest=chart_digest,
        web_digest=web_digest,
        nlp_digest=nlp_digest,
    )


def _repository_parts(repository: str) -> tuple[str, str]:
    raw = repository.removeprefix("oci://")
    host, separator, path = raw.partition("/")
    if not separator or not host or not path:
        raise UpdateError(f"invalid OCI chart repository {repository!r}")
    return host, path


def _make_fetchers(repository: str, registry_base: str | None):
    if not registry_base:
        return anonymous_fetch, anonymous_fetch_with_headers
    host, _ = _repository_parts(repository)
    origin = f"https://{host}"
    base = registry_base.rstrip("/")

    def rewrite(url: str) -> str:
        if url == origin or url.startswith(origin + "/"):
            return base + url[len(origin) :]
        return url

    def fetch(url: str, headers: dict) -> bytes:
        return anonymous_fetch(rewrite(url), headers)

    def fetch_headers(url: str, headers: dict) -> tuple[bytes, dict[str, str]]:
        return anonymous_fetch_with_headers(rewrite(url), headers)

    return fetch, fetch_headers


def _registry_token(host: str, path: str, fetch) -> str:
    response = fetch(f"https://{host}/token?scope=repository:{path}:pull", {})
    try:
        data = json.loads(response)
    except (ValueError, UnicodeDecodeError) as error:
        raise UpdateError(f"registry token response is invalid: {error}") from error
    token = data.get("token") if isinstance(data, dict) else None
    if not isinstance(token, str) or not token:
        raise UpdateError("registry token response has no token")
    return token


def _header_value(headers, name: str) -> str | None:
    if headers is None:
        return None
    try:
        value = headers.get(name)
    except AttributeError:
        value = None
    if isinstance(value, str):
        return value
    try:
        items = headers.items()
    except AttributeError:
        return None
    for key, candidate in items:
        if str(key).lower() == name.lower() and isinstance(candidate, str):
            return candidate
    return None


def _next_page(link: str | None, current_url: str) -> str | None:
    if not link:
        return None
    for match in re.finditer(r"<([^>]+)>\s*;\s*([^,]+)", link):
        target, parameters = match.groups()
        if re.search(r'(?:^|;)\s*rel\s*=\s*"?next"?', parameters):
            return urllib.parse.urljoin(current_url, target)
    return None


def _list_tags(repository: str, fetch, fetch_headers) -> list[str]:
    host, path = _repository_parts(repository)
    token = _registry_token(host, path, fetch)
    authorization = {"Authorization": f"Bearer {token}"}
    url = f"https://{host}/v2/{path}/tags/list?n=100"
    tags: list[str] = []
    seen: set[str] = set()
    while url:
        if url in seen:
            raise UpdateError("registry tag pagination repeated a page")
        seen.add(url)
        body, headers = fetch_headers(url, authorization)
        try:
            data = json.loads(body)
        except (ValueError, UnicodeDecodeError) as error:
            raise UpdateError(f"invalid tag list response: {error}") from error
        page = data.get("tags") if isinstance(data, dict) else None
        if page is None:
            page = []
        if not isinstance(page, list) or any(
            not isinstance(tag, str) for tag in page
        ):
            raise UpdateError("registry returned a malformed tag list")
        tags.extend(page)
        url = _next_page(_header_value(headers, "Link"), url)
    return tags


def _manifest_for(repository: str, version: str, fetch) -> bytes:
    host, path = _repository_parts(repository)
    token = _registry_token(host, path, fetch)
    return fetch(
        f"https://{host}/v2/{path}/manifests/{version}",
        {
            "Authorization": f"Bearer {token}",
            "Accept": MANIFEST_TYPE,
        },
    )


def _sha256_digest(content: bytes) -> str:
    return f"sha256:{hashlib.sha256(content).hexdigest()}"


def _parse_main_build(version: str) -> tuple[int, int] | None:
    match = MAIN_BUILD.fullmatch(version)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2))


def _highest_main_build(tags: list[str]) -> str | None:
    best: str | None = None
    best_key: tuple[int, int] | None = None
    for tag in tags:
        key = _parse_main_build(tag)
        if key is None:
            continue
        if best_key is None or key > best_key:
            best, best_key = tag, key
    return best


def _should_update(pinned_version: str, candidate: str) -> bool:
    pinned_key = _parse_main_build(pinned_version)
    if pinned_key is None:
        return True
    candidate_key = _parse_main_build(candidate)
    return candidate_key is not None and candidate_key > pinned_key


def _pull_chart(repository: str, version: str, digest: str, fetch) -> bytes:
    try:
        return pinned_chart(repository, version, digest, fetch)
    except (OSError, ValueError, KeyError) as error:
        raise UpdateError(f"cannot pull chart {version}: {error}") from error


def _chart_file(archive: bytes, name: str, version: str) -> bytes:
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as chart_tar:
            members = [
                member
                for member in chart_tar.getmembers()
                if member.isfile()
                and len(Path(member.name).parts) == 2
                and Path(member.name).name == name
            ]
            if len(members) != 1:
                raise UpdateError(
                    f"chart {version} must contain exactly one top-level {name}"
                )
            extracted = chart_tar.extractfile(members[0])
            if extracted is None:
                raise UpdateError(f"chart {version} {name} cannot be read")
            return extracted.read()
    except tarfile.TarError as error:
        raise UpdateError(f"chart {version} archive is invalid: {error}") from error


def _parse_chart(version: str, archive: bytes) -> tuple[dict, dict]:
    try:
        metadata = yaml.safe_load(_chart_file(archive, "Chart.yaml", version))
        values = yaml.safe_load(_chart_file(archive, "values.yaml", version))
    except (yaml.YAMLError, UnicodeDecodeError) as error:
        raise UpdateError(f"chart {version} metadata is invalid: {error}") from error
    if not isinstance(metadata, dict) or not isinstance(values, dict):
        raise UpdateError(f"chart {version} metadata or values are malformed")
    return metadata, values


def _chart_image_digest(values: dict, component: str) -> str:
    section = values.get(component)
    image = section.get("image") if isinstance(section, dict) else None
    digest = image.get("digest") if isinstance(image, dict) else None
    if not isinstance(digest, str) or not SHA256_DIGEST.fullmatch(digest):
        raise UpdateError(
            f"{component}.image.digest is missing or not a sha256 digest"
        )
    return digest


def _annotation(metadata: dict, key: str) -> str | None:
    annotations = metadata.get("annotations")
    if not isinstance(annotations, dict) or key not in annotations:
        return None
    value = annotations[key]
    if value is None:
        return None
    if not isinstance(value, str):
        return str(value)
    return value


def _mouseion_commit(metadata: dict) -> str:
    commit = _annotation(metadata, ANNOTATION_COMMIT)
    if commit is None or not COMMIT_SHA.fullmatch(commit):
        raise UpdateError(
            f"chart annotation {ANNOTATION_COMMIT} is missing or not a 40-hex commit"
        )
    return commit.lower()


def _migration_line(candidate: dict, pinned: dict) -> str:
    values = (
        _annotation(candidate, ANNOTATION_APP_MIGRATIONS),
        _annotation(candidate, ANNOTATION_RIVER_VERSION),
        _annotation(pinned, ANNOTATION_APP_MIGRATIONS),
        _annotation(pinned, ANNOTATION_RIVER_VERSION),
    )
    if any(value is None for value in values):
        return "unknown"
    candidate_app, candidate_river, pinned_app, pinned_river = values
    if candidate_app != pinned_app:
        return "adds migrations"
    if candidate_river != pinned_river:
        return "may add migrations"
    return "no migrations"


def _split_line(raw: str) -> tuple[str, str]:
    if raw.endswith("\r\n"):
        return raw[:-2], "\r\n"
    if raw.endswith("\n"):
        return raw[:-1], "\n"
    return raw, ""


def _rewrite_scalar_line(
    body: str, key: str, old_value: str, new_value: str
) -> str:
    match = re.match(
        r"^(\s*"
        + re.escape(key)
        + r":\s*)(['\"]?)([^'\"\s#]+)(['\"]?)(\s*(?:#.*)?)$",
        body,
    )
    if match is None:
        raise UpdateError(f"{key} line is malformed: {body!r}")
    prefix, open_quote, value, close_quote, suffix = match.groups()
    if open_quote != close_quote:
        raise UpdateError(f"{key} line has mismatched quotes: {body!r}")
    if value != old_value:
        raise UpdateError(
            f"{key} is {value!r}, expected {old_value!r}"
        )
    return f"{prefix}{open_quote}{new_value}{close_quote}{suffix}"


def _rewrite_release(
    text: str,
    pins: Pins,
    new_version: str,
    new_chart_digest: str,
    new_web_digest: str,
    new_nlp_digest: str,
) -> str:
    targets = {
        ("chart", "version"): (pins.version, new_version),
        ("chart", "digest"): (pins.chart_digest, new_chart_digest),
        ("web", "digest"): (pins.web_digest, new_web_digest),
        ("nlp", "digest"): (pins.nlp_digest, new_nlp_digest),
    }
    counts = {target: 0 for target in targets}
    section: str | None = None
    output: list[str] = []
    for raw in text.splitlines(keepends=True):
        body, ending = _split_line(raw)
        stripped = body.strip()
        if not stripped or stripped.startswith("#"):
            output.append(raw)
            continue
        if not body[0].isspace():
            top = re.match(r"^([A-Za-z0-9_]+):(.*)$", body)
            if top is None:
                section = None
            else:
                key, rest = top.groups()
                section = key if not rest.strip() or rest.strip().startswith("#") else None
            output.append(raw)
            continue
        if section is not None:
            field_match = re.match(r"^\s+([A-Za-z0-9_]+):", body)
            if field_match is not None:
                key = field_match.group(1)
                target = (section, key)
                if target in targets:
                    old_value, new_value = targets[target]
                    body = _rewrite_scalar_line(body, key, old_value, new_value)
                    counts[target] += 1
        output.append(body + ending)
    for target, count in counts.items():
        if count != 1:
            raise UpdateError(
                f"release.yaml {target[0]}.{target[1]} must appear exactly once "
                f"(found {count})"
            )
    return "".join(output)


def _yaml_mapping_fields(node, description: str) -> dict[str, yaml.Node]:
    if not isinstance(node, yaml.MappingNode):
        raise UpdateError(f"{description} must be a mapping")
    fields: dict[str, yaml.Node] = {}
    for key_node, value_node in node.value:
        if not isinstance(key_node, yaml.ScalarNode):
            raise UpdateError(f"{description} has a non-scalar key")
        if key_node.value in fields:
            raise UpdateError(f"{description} repeats key {key_node.value!r}")
        fields[key_node.value] = value_node
    return fields


def _replace_yaml_scalar(
    text: str,
    node: yaml.ScalarNode,
    label: str,
    old_value: str,
    new_value: str,
) -> str:
    start = node.start_mark.index
    end = node.end_mark.index
    if start < 0 or end > len(text) or start > end:
        raise UpdateError(f"{label} has invalid source positions")
    raw = text[start:end]
    if raw == old_value:
        replacement = new_value
    elif (
        node.style in ('"', "'")
        and len(raw) >= 2
        and raw[0] == raw[-1] == node.style
        and raw[1:-1] == old_value
    ):
        replacement = raw[0] + new_value + raw[-1]
    else:
        raise UpdateError(f"{label} is {node.value!r}, expected {old_value!r}")
    return text[:start] + replacement + text[end:]


def _rewrite_application(
    text: str,
    chart_repository: str,
    old_version: str,
    new_version: str,
) -> str:
    try:
        documents = [
            document
            for document in yaml.compose_all(text, Loader=yaml.SafeLoader)
            if document is not None
        ]
    except yaml.YAMLError as error:
        raise UpdateError(f"invalid Application YAML: {error}") from error
    if len(documents) != 1:
        raise UpdateError("Application must contain exactly one YAML document")
    root = _yaml_mapping_fields(documents[0], "Application")
    spec = root.get("spec")
    if spec is None:
        raise UpdateError("Application has no spec")
    sources = _yaml_mapping_fields(spec, "Application spec").get("sources")
    if not isinstance(sources, yaml.SequenceNode):
        raise UpdateError("Application sources must be a list")
    chart_revisions: list[yaml.Node] = []
    for source in sources.value:
        fields = _yaml_mapping_fields(source, "Application source")
        repository = fields.get("repoURL")
        if not isinstance(repository, yaml.ScalarNode):
            continue
        if repository.value != chart_repository:
            continue
        revision = fields.get("targetRevision")
        if revision is None:
            raise UpdateError("chart source targetRevision is missing")
        if not isinstance(revision, yaml.ScalarNode):
            raise UpdateError("chart source targetRevision must be a scalar")
        chart_revisions.append(revision)
    if len(chart_revisions) > 1:
        raise UpdateError("Application has more than one chart source")
    if not chart_revisions:
        raise UpdateError("Application chart source was not found")
    return _replace_yaml_scalar(
        text, chart_revisions[0], "targetRevision", old_version, new_version
    )


class _JsonLocator:
    """Find a JSON scalar's source span without reformatting the document."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.length = len(text)

    def _skip_ws(self, index: int) -> int:
        while index < self.length and self.text[index] in " \t\r\n":
            index += 1
        return index

    def _string(self, index: int) -> tuple[str, int]:
        if index >= self.length or self.text[index] != '"':
            raise UpdateError("validation/catalog.json is malformed")
        try:
            value, end = scanstring(self.text, index + 1)
        except ValueError as error:
            raise UpdateError("validation/catalog.json is malformed") from error
        return value, end

    def value(self, index: int):
        index = self._skip_ws(index)
        if index >= self.length:
            raise UpdateError("validation/catalog.json is malformed")
        char = self.text[index]
        if char == '"':
            value, end = self._string(index)
            return ("string", value, index, end), end
        if char == "{":
            return self._object(index)
        if char == "[":
            return self._array(index)
        match = re.match(
            r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null",
            self.text[index:],
        )
        if match is None:
            raise UpdateError("validation/catalog.json is malformed")
        end = index + match.end()
        return ("literal", match.group(0), index, end), end

    def _object(self, index: int):
        start = index
        if index >= self.length or self.text[index] != "{":
            raise UpdateError("validation/catalog.json is malformed")
        index = self._skip_ws(index + 1)
        entries = {}
        if index < self.length and self.text[index] == "}":
            return ("object", entries, start, index + 1), index + 1
        while True:
            index = self._skip_ws(index)
            key, index = self._string(index)
            index = self._skip_ws(index)
            if index >= self.length or self.text[index] != ":":
                raise UpdateError("validation/catalog.json is malformed")
            value, index = self.value(index + 1)
            if key in entries:
                raise UpdateError(
                    f"validation/catalog.json repeats key {key!r}"
                )
            entries[key] = value
            index = self._skip_ws(index)
            if index < self.length and self.text[index] == ",":
                index = self._skip_ws(index + 1)
                continue
            if index < self.length and self.text[index] == "}":
                return ("object", entries, start, index + 1), index + 1
            raise UpdateError("validation/catalog.json is malformed")

    def _array(self, index: int):
        start = index
        if index >= self.length or self.text[index] != "[":
            raise UpdateError("validation/catalog.json is malformed")
        index = self._skip_ws(index + 1)
        items = []
        if index < self.length and self.text[index] == "]":
            return ("array", items, start, index + 1), index + 1
        while True:
            value, index = self.value(index)
            items.append(value)
            index = self._skip_ws(index)
            if index < self.length and self.text[index] == ",":
                index = self._skip_ws(index + 1)
                continue
            if index < self.length and self.text[index] == "]":
                return ("array", items, start, index + 1), index + 1
            raise UpdateError("validation/catalog.json is malformed")

    def parse(self):
        value, end = self.value(0)
        if self._skip_ws(end) != self.length:
            raise UpdateError("validation/catalog.json has trailing data")
        return value


def _rewrite_catalog(text: str, old_version: str, new_version: str) -> str:
    try:
        expected = json.loads(text)
    except ValueError as error:
        raise UpdateError(f"invalid validation/catalog.json: {error}") from error
    root = _JsonLocator(text).parse()
    if root[0] != "object":
        raise UpdateError("validation/catalog.json must be a JSON object")
    applications = root[1].get("applications")
    if applications is None or applications[0] != "array":
        raise UpdateError("validation/catalog.json has no applications list")
    mouseion_entries = []
    for entry in applications[1]:
        if entry[0] != "object":
            continue
        name = entry[1].get("name")
        if name is not None and name[0] == "string" and name[1] == "mouseion":
            mouseion_entries.append(entry)
    if len(mouseion_entries) != 1:
        raise UpdateError("validation/catalog.json must name mouseion once")
    chart = mouseion_entries[0][1].get("chart")
    if chart is None or chart[0] != "object":
        raise UpdateError("mouseion entry in validation/catalog.json has no chart")
    version = chart[1].get("version")
    if version is None or version[0] != "string":
        raise UpdateError(
            "mouseion entry in validation/catalog.json has no chart version"
        )
    value, start, end = version[1], version[2], version[3]
    if value != old_version:
        raise UpdateError(
            f"catalog mouseion chart.version is {value!r}, "
            f"expected {old_version!r}"
        )
    updated_text = text[:start] + json.dumps(new_version) + text[end:]
    try:
        updated = json.loads(updated_text)
    except ValueError as error:
        raise UpdateError(
            f"rewritten validation/catalog.json is invalid: {error}"
        ) from error
    for application in expected.get("applications", []):
        if isinstance(application, dict) and application.get("name") == "mouseion":
            application.get("chart", {})["version"] = new_version
    if updated != expected:
        raise UpdateError(
            "catalog rewrite changed more than the mouseion chart version"
        )
    return updated_text


def _expected_tree(
    repo: Path,
    main_commit: str,
    desired: dict[str, str],
) -> str:
    with tempfile.TemporaryDirectory() as temp:
        env = {**os.environ, "GIT_INDEX_FILE": str(Path(temp) / "index")}
        _run_git(repo, "read-tree", main_commit, env=env)
        for path, content in desired.items():
            listing = _run_git(repo, "ls-tree", main_commit, "--", path)
            line = listing.stdout.decode("utf-8", "replace").strip()
            if not line:
                raise UpdateError(f"{path} is missing on main")
            mode = line.split(" ", 1)[0]
            blob = (
                _run_git(
                    repo,
                    "hash-object",
                    "-w",
                    "--stdin",
                    input=content.encode("utf-8"),
                )
                .stdout.decode()
                .strip()
            )
            _run_git(
                repo,
                "update-index",
                "--add",
                "--cacheinfo",
                f"{mode},{blob},{path}",
                env=env,
            )
        return _run_git(repo, "write-tree", env=env).stdout.decode().strip()


def _branch_matches(
    repo: Path,
    branch_commit: str,
    main_commit: str,
    expected_tree: str,
    commit_message: str,
) -> bool:
    tree = _run_git(
        repo, "rev-parse", f"{branch_commit}^{{tree}}", check=False
    )
    if tree.returncode != 0 or tree.stdout.decode().strip() != expected_tree:
        return False
    ancestor = _run_git(
        repo, "merge-base", "--is-ancestor", main_commit, branch_commit, check=False
    )
    if ancestor.returncode != 0:
        return False
    count = _run_git(
        repo,
        "rev-list",
        "--count",
        f"{main_commit}..{branch_commit}",
        check=False,
    )
    subject = _run_git(
        repo, "log", "-1", "--format=%s", branch_commit, check=False
    )
    return (
        count.returncode == 0
        and count.stdout.strip() == b"1"
        and subject.returncode == 0
        and subject.stdout.decode("utf-8", "replace").strip() == commit_message
    )


def _prepare_work_branch(
    repo: Path,
    work_branch: str,
    main_commit: str,
    desired: dict[str, str],
    commit_message: str,
) -> tuple[bool, str]:
    expected_tree = _expected_tree(repo, main_commit, desired)
    branch_commit = _resolve_commit(
        repo, f"refs/remotes/origin/{work_branch}"
    ) or _resolve_commit(repo, f"refs/heads/{work_branch}")
    if branch_commit is not None and _branch_matches(
        repo,
        branch_commit,
        main_commit,
        expected_tree,
        commit_message,
    ):
        return False, branch_commit
    status = _run_git(repo, "status", "--porcelain")
    if status.stdout.strip():
        raise UpdateError("working tree has uncommitted changes")
    _run_git(repo, "checkout", "-B", work_branch, main_commit)
    for path, content in desired.items():
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode("utf-8"))
    _run_git(repo, "add", "--", *desired)
    _run_git(repo, "commit", "-q", "-m", commit_message)
    commit = _run_git(repo, "rev-parse", "HEAD").stdout.decode().strip()
    return True, commit


def update(
    repo_root: Path,
    work_branch: str,
    repository: str,
    registry_base: str | None,
) -> dict | None:
    main_commit = _main_commit(repo_root)
    release_text = _git_file(repo_root, main_commit, RELEASE_PATH)
    pins = _read_release_pins(release_text)
    if pins is None:
        return None
    fetch, fetch_headers = _make_fetchers(repository, registry_base)
    tags = _list_tags(repository, fetch, fetch_headers)
    candidate = _highest_main_build(tags)
    if candidate is None or not _should_update(pins.version, candidate):
        return None
    manifest = _manifest_for(repository, candidate, fetch)
    candidate_digest = _sha256_digest(manifest)
    candidate_archive = _pull_chart(repository, candidate, candidate_digest, fetch)
    if not SHA256_DIGEST.fullmatch(pins.chart_digest):
        raise UpdateError("release.yaml chart.digest is missing or not a sha256 digest")
    pinned_archive = _pull_chart(
        repository, pins.version, pins.chart_digest, fetch
    )
    candidate_metadata, candidate_values = _parse_chart(candidate, candidate_archive)
    pinned_metadata, _ = _parse_chart(pins.version, pinned_archive)
    web_digest = _chart_image_digest(candidate_values, "web")
    nlp_digest = _chart_image_digest(candidate_values, "nlp")
    mouseion_commit = _mouseion_commit(candidate_metadata)
    migration = _migration_line(candidate_metadata, pinned_metadata)
    application_text = _git_file(repo_root, main_commit, APPLICATION_PATH)
    catalog_text = _git_file(repo_root, main_commit, CATALOG_PATH)
    desired = {
        APPLICATION_PATH: _rewrite_application(
            application_text, repository, pins.version, candidate
        ),
        CATALOG_PATH: _rewrite_catalog(catalog_text, pins.version, candidate),
        RELEASE_PATH: _rewrite_release(
            release_text,
            pins,
            candidate,
            candidate_digest,
            web_digest,
            nlp_digest,
        ),
    }
    title = f"build(mouseion): deploy {candidate}"
    branch_changed, branch_commit = _prepare_work_branch(
        repo_root, work_branch, main_commit, desired, title
    )
    body = (
        f"Deploys Mouseion main build {candidate}.\n\n"
        f"Mouseion commit: https://github.com/justin-hayes/mouseion/commit/{mouseion_commit}\n"
        f"Migrations: {migration}\n"
    )
    return {
        "version": candidate,
        "mouseion_commit": mouseion_commit,
        "migration": migration,
        "title": title,
        "body": body,
        "branch_changed": branch_changed,
        "branch_commit": branch_commit,
    }


def select_open_pr(
    pull_requests: list,
    repository_owner: str,
    repository_name: str,
    branch: str,
    head_sha: str,
) -> int | None:
    """The one matching open PR from the base repository and branch head."""
    if not isinstance(pull_requests, list):
        raise UpdateError("pull request list is malformed")
    own: list[dict] = []
    for pull_request in pull_requests:
        if not isinstance(pull_request, dict):
            raise UpdateError("pull request list is malformed")
        owner = pull_request.get("headRepositoryOwner")
        owner_login = owner.get("login") if isinstance(owner, dict) else None
        repository = pull_request.get("headRepository")
        repository_label = (
            repository.get("name") if isinstance(repository, dict) else None
        )
        if pull_request.get("headRefName") != branch:
            continue
        if owner_login != repository_owner or repository_label != repository_name:
            continue
        own.append(pull_request)
    if not own:
        return None
    if len(own) > 1:
        raise UpdateError(
            "more than one open pull request from the Mouseion automation branch"
        )
    pull_request = own[0]
    if pull_request.get("headRefOid") != head_sha:
        raise UpdateError(
            "open Mouseion update pull request head does not match the "
            "automation branch"
        )
    number = pull_request.get("number")
    if not isinstance(number, int) or isinstance(number, bool):
        raise UpdateError("open Mouseion update pull request has no number")
    return number


def validate_dispatch_needed(runs: list, head_sha: str) -> bool:
    """Whether no validate run exists yet for the branch head commit."""
    if not isinstance(runs, list):
        raise UpdateError("workflow run list is malformed")
    for run in runs:
        if isinstance(run, dict) and run.get("headSha") == head_sha:
            return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(os.environ.get("MOUSEION_REPO_ROOT", DEFAULT_REPO_ROOT)),
        help="git repository to update",
    )
    parser.add_argument(
        "--work-branch",
        default=os.environ.get("MOUSEION_WORK_BRANCH", DEFAULT_WORK_BRANCH),
        help="branch to prepare",
    )
    parser.add_argument(
        "--registry-repository",
        default=os.environ.get(
            "MOUSEION_REGISTRY_REPOSITORY", DEFAULT_REPOSITORY
        ),
        help="chart OCI repository",
    )
    parser.add_argument(
        "--registry-base",
        default=os.environ.get("MOUSEION_REGISTRY_BASE") or None,
        help="registry URL override for tests",
    )
    parser.add_argument(
        "--head-sha",
        help="branch head commit for --select-pr or --needs-dispatch",
    )
    parser.add_argument(
        "--pr-repository",
        default=DEFAULT_PR_REPOSITORY,
        help="base repository owner/name (default: %(default)s)",
    )
    parser.add_argument(
        "--select-pr",
        type=Path,
        metavar="PRS_JSON",
        help="filter a gh pr list JSON file and print the matching PR number",
    )
    parser.add_argument(
        "--needs-dispatch",
        type=Path,
        metavar="RUNS_JSON",
        help="print dispatch or skip from a gh run list JSON file",
    )
    args = parser.parse_args(argv)
    try:
        if args.select_pr is not None:
            if not args.head_sha:
                parser.error("--select-pr requires --head-sha")
            owner, separator, name = args.pr_repository.partition("/")
            if not separator or not owner or not name:
                raise UpdateError(
                    f"invalid PR repository {args.pr_repository!r}"
                )
            pull_requests = json.loads(
                args.select_pr.read_text(encoding="utf-8")
            )
            number = select_open_pr(
                pull_requests,
                owner,
                name,
                args.work_branch,
                args.head_sha,
            )
            if number is not None:
                print(number)
            return 0
        if args.needs_dispatch is not None:
            if not args.head_sha:
                parser.error("--needs-dispatch requires --head-sha")
            runs = json.loads(
                args.needs_dispatch.read_text(encoding="utf-8")
            )
            print(
                "dispatch"
                if validate_dispatch_needed(runs, args.head_sha)
                else "skip"
            )
            return 0
        metadata = update(
            args.repo_root.resolve(),
            args.work_branch,
            args.registry_repository,
            args.registry_base,
        )
    except (
        UpdateError,
        OSError,
        ValueError,
        KeyError,
        yaml.YAMLError,
        tarfile.TarError,
    ) as error:
        print(f"update_mouseion: {error}", file=sys.stderr)
        return 1
    if metadata is not None:
        print(json.dumps(metadata, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
