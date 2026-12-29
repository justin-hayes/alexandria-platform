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
object to stdout; otherwise it prints nothing and changes nothing.  A missing
or malformed digest fails the run before anything is changed.

Options and environment overrides (command-line options win):
  --repo-root            MOUSEION_REPO_ROOT            git repo to update
  --work-branch          MOUSEION_WORK_BRANCH          branch to prepare
  --registry-repository  MOUSEION_REGISTRY_REPOSITORY  chart OCI repository
  --registry-base        MOUSEION_REGISTRY_BASE        registry URL override

``--registry-base`` replaces the https origin of the chart repository and is
used by the local fake-registry tests.  ``--registry-repository`` defaults to
``oci://ghcr.io/justin-hayes/mouseion/chart`` and ``--work-branch`` to
``automation/mouseion``.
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
import urllib.parse
from dataclasses import dataclass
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
RELEASE_PATH = "workloads/mouseion/release.yaml"
APPLICATION_PATH = "clusters/homelab/applications/mouseion.yaml"
CATALOG_PATH = "validation/catalog.json"
MAIN_BUILD = re.compile(r"^0\.0\.0-main\.([0-9]+)\.([0-9]+)$")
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


def _run_git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, check=False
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


def _rewrite_application(
    text: str,
    chart_repository: str,
    old_version: str,
    new_version: str,
) -> str:
    lines = text.splitlines(keepends=True)
    output: list[str] = []
    in_chart_source = False
    source_indent = 0
    chart_sources = 0
    source_targets = 0
    replacement_count = 0
    for raw in lines:
        body, ending = _split_line(raw)
        stripped = body.strip()
        if not stripped or stripped.startswith("#"):
            output.append(raw)
            continue
        indent = len(body) - len(body.lstrip(" "))
        if in_chart_source:
            if indent <= source_indent:
                if source_targets != 1:
                    raise UpdateError(
                        "chart source targetRevision must appear exactly once"
                    )
                in_chart_source = False
                source_targets = 0
            else:
                if re.match(r"^\s*targetRevision:", body):
                    body = _rewrite_scalar_line(
                        body, "targetRevision", old_version, new_version
                    )
                    source_targets += 1
                    replacement_count += 1
                output.append(body + ending)
                continue
        source_match = re.match(
            r"^(\s*)-\s+repoURL:\s*(['\"]?)([^'\"\s#]+)\2(?:\s*(?:#.*)?)?$",
            body,
        )
        if source_match is not None:
            indent_text, _, repository = source_match.groups()
            if repository == chart_repository:
                chart_sources += 1
                if chart_sources > 1:
                    raise UpdateError("Application has more than one chart source")
                in_chart_source = True
                source_indent = len(indent_text)
                source_targets = 0
        output.append(body + ending)
    if in_chart_source:
        if source_targets != 1:
            raise UpdateError("chart source targetRevision must appear exactly once")
    if chart_sources != 1 or replacement_count != 1:
        raise UpdateError("Application chart source targetRevision was not rewritten")
    return "".join(output)


def _rewrite_catalog(text: str, old_version: str, new_version: str) -> str:
    try:
        catalog = json.loads(text)
    except ValueError as error:
        raise UpdateError(f"invalid validation/catalog.json: {error}") from error
    lines = text.splitlines(keepends=True)
    name_lines = [
        index
        for index, line in enumerate(lines)
        if re.search(r'"name"\s*:\s*"mouseion"', line)
    ]
    if len(name_lines) != 1:
        raise UpdateError("validation/catalog.json must name mouseion once")
    chart_line = None
    for index in range(name_lines[0] + 1, len(lines)):
        if re.search(r'"chart"\s*:\s*\{', lines[index]):
            chart_line = index
            break
    if chart_line is None:
        raise UpdateError("mouseion entry in validation/catalog.json has no chart")
    replaced = False
    for index in range(chart_line + 1, len(lines)):
        body, ending = _split_line(lines[index])
        match = re.match(
            r'^(\s*"version":\s*)"([^"]*)"(\s*,?\s*(?:#.*)?)$', body
        )
        if match is None:
            continue
        prefix, value, suffix = match.groups()
        if value != old_version:
            raise UpdateError(
                f"catalog mouseion chart.version is {value!r}, "
                f"expected {old_version!r}"
            )
        lines[index] = prefix + json.dumps(new_version) + suffix + ending
        replaced = True
        break
    if not replaced:
        raise UpdateError("catalog mouseion chart.version was not found")
    updated_text = "".join(lines)
    try:
        updated = json.loads(updated_text)
    except ValueError as error:
        raise UpdateError(f"rewritten validation/catalog.json is invalid: {error}") from error
    expected = json.loads(text)
    for application in expected.get("applications", []):
        if isinstance(application, dict) and application.get("name") == "mouseion":
            application.get("chart", {})["version"] = new_version
    if updated != expected:
        raise UpdateError("catalog rewrite changed more than the mouseion chart version")
    return updated_text


def _prepare_work_branch(
    repo: Path,
    work_branch: str,
    main_commit: str,
    desired: dict[str, str],
    commit_message: str,
) -> bool:
    branch_commit = _resolve_commit(
        repo, f"refs/remotes/origin/{work_branch}"
    ) or _resolve_commit(repo, f"refs/heads/{work_branch}")
    if branch_commit is not None:
        same_files = True
        for path, content in desired.items():
            shown = _run_git(repo, "show", f"{branch_commit}:{path}", check=False)
            if shown.returncode != 0 or shown.stdout != content.encode("utf-8"):
                same_files = False
                break
        if same_files:
            ancestor = _run_git(
                repo, "merge-base", "--is-ancestor", main_commit, branch_commit, check=False
            )
            if ancestor.returncode == 0:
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
                if (
                    count.returncode == 0
                    and count.stdout.strip() == b"1"
                    and subject.returncode == 0
                    and subject.stdout.decode("utf-8", "replace").strip()
                    == commit_message
                ):
                    return False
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
    return True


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
    prepared = _prepare_work_branch(
        repo_root, work_branch, main_commit, desired, title
    )
    if not prepared:
        return None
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
    }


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
        default=os.environ.get("MOUSEION_REGISTRY_REPOSITORY", DEFAULT_REPOSITORY),
        help="chart OCI repository",
    )
    parser.add_argument(
        "--registry-base",
        default=os.environ.get("MOUSEION_REGISTRY_BASE") or None,
        help="registry URL override for tests",
    )
    args = parser.parse_args(argv)
    try:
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
