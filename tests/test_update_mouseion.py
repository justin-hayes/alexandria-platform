import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/update_mouseion.py"
VALIDATOR = ROOT / "scripts/validate_repository.py"
WORKFLOW = ROOT / ".github/workflows/update-mouseion.yml"


def load_updater():
    spec = importlib.util.spec_from_file_location("update_mouseion", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module
RELEASE_PATH = "workloads/mouseion/release.yaml"
APPLICATION_PATH = "clusters/homelab/applications/mouseion.yaml"
CATALOG_PATH = "validation/catalog.json"
WEB_DEFAULT = "sha256:" + "a" * 64
NLP_DEFAULT = "sha256:" + "b" * 64
ANNOTATION_COMMIT = "io.github.justin-hayes.mouseion/commit"
ANNOTATION_APP_MIGRATIONS = "io.github.justin-hayes.mouseion/app-migrations"
ANNOTATION_RIVER_VERSION = "io.github.justin-hayes.mouseion/river-version"
MIGRATION_PHRASES = (
    "adds migrations",
    "may add migrations",
    "no migrations",
    "unknown",
)


def digest(char: str) -> str:
    return "sha256:" + char * 64


def main_annotations(
    commit: str,
    app_migrations: str | None = "1",
    river_version: str | None = "v0.51.3",
) -> dict:
    annotations = {ANNOTATION_COMMIT: commit}
    if app_migrations is not None:
        annotations[ANNOTATION_APP_MIGRATIONS] = app_migrations
    if river_version is not None:
        annotations[ANNOTATION_RIVER_VERSION] = river_version
    return annotations


@dataclass(frozen=True)
class Chart:
    version: str
    archive: bytes
    manifest: bytes
    layer_digest: str
    digest: str
    web_digest: str | None
    nlp_digest: str | None
    annotations: dict | None


def make_chart(
    version: str,
    *,
    web_digest: str | None = WEB_DEFAULT,
    nlp_digest: str | None = NLP_DEFAULT,
    annotations: dict | None = None,
) -> Chart:
    metadata = {
        "apiVersion": "v2",
        "name": "chart",
        "type": "application",
        "version": version,
        "appVersion": "0.0.0",
    }
    if annotations is not None:
        metadata["annotations"] = annotations
    values = {
        "web": {"image": {}},
        "nlp": {"image": {}},
    }
    if web_digest is not None:
        values["web"]["image"]["digest"] = web_digest
    if nlp_digest is not None:
        values["nlp"]["image"]["digest"] = nlp_digest
    chart_yaml = yaml.safe_dump(metadata, sort_keys=False).encode()
    values_yaml = yaml.safe_dump(values, sort_keys=False).encode()
    archive_buffer = io.BytesIO()
    with tarfile.open(fileobj=archive_buffer, mode="w:gz") as tar:
        for name, content in (
            ("chart/Chart.yaml", chart_yaml),
            ("chart/values.yaml", values_yaml),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mtime = 0
            tar.addfile(info, io.BytesIO(content))
    archive = archive_buffer.getvalue()
    layer_digest = "sha256:" + hashlib.sha256(archive).hexdigest()
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "layers": [
                {
                    "mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
                    "digest": layer_digest,
                    "size": len(archive),
                }
            ],
        }
    ).encode()
    return Chart(
        version=version,
        archive=archive,
        manifest=manifest,
        layer_digest=layer_digest,
        digest="sha256:" + hashlib.sha256(manifest).hexdigest(),
        web_digest=web_digest,
        nlp_digest=nlp_digest,
        annotations=annotations,
    )


class FakeRegistry:
    PREFIX = "/v2/justin-hayes/mouseion/chart"

    def __init__(self) -> None:
        self.entries: dict[str, Chart] = {}
        self.tags: list[str] = []
        self.page_size: int | None = None
        self.requests: list[tuple[str, str | None]] = []
        registry = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args) -> None:
                pass

            def do_GET(self) -> None:
                registry.handle(self)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def add(self, chart: Chart, *, tag: bool = True) -> None:
        self.entries[chart.version] = chart
        if tag:
            self.tags.append(chart.version)

    @staticmethod
    def send(
        handler: BaseHTTPRequestHandler,
        status: int,
        body: bytes,
        headers: dict[str, str],
    ) -> None:
        handler.send_response(status)
        for name, value in headers.items():
            handler.send_header(name, value)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def send_json(
        self, handler: BaseHTTPRequestHandler, status: int, body: object
    ) -> None:
        self.send(
            handler,
            status,
            json.dumps(body).encode(),
            {"Content-Type": "application/json"},
        )

    def handle(self, handler: BaseHTTPRequestHandler) -> None:
        parsed = urlsplit(handler.path)
        self.requests.append(
            (handler.path, handler.headers.get("Authorization"))
        )
        if parsed.path == "/token":
            self.send_json(handler, 200, {"token": "fake-token"})
            return
        if parsed.path.startswith("/v2/") and (
            handler.headers.get("Authorization") != "Bearer fake-token"
        ):
            self.send_json(handler, 401, {"errors": [{"code": "UNAUTHORIZED"}]})
            return
        if parsed.path == self.PREFIX + "/tags/list":
            query = parse_qs(parsed.query)
            last = query.get("last", [None])[0]
            start = 0
            if last is not None:
                if last not in self.tags:
                    self.send_json(handler, 404, {"errors": []})
                    return
                start = self.tags.index(last) + 1
            size = self.page_size or len(self.tags) or 1
            page = self.tags[start : start + size]
            headers = {"Content-Type": "application/json"}
            if start + size < len(self.tags):
                next_last = page[-1]
                next_url = (
                    "https://ghcr.io"
                    + self.PREFIX
                    + f"/tags/list?last={quote(next_last, safe='')}&n={size}"
                )
                headers["Link"] = f'<{next_url}>; rel="next"'
            self.send(
                handler,
                200,
                json.dumps(
                    {"name": "justin-hayes/mouseion/chart", "tags": page}
                ).encode(),
                headers,
            )
            return
        if parsed.path.startswith(self.PREFIX + "/manifests/"):
            version = parsed.path.rsplit("/", 1)[-1]
            chart = self.entries.get(version)
            if chart is None:
                self.send_json(handler, 404, {"errors": []})
                return
            self.send(
                handler,
                200,
                chart.manifest,
                {"Content-Type": "application/vnd.oci.image.manifest.v1+json"},
            )
            return
        if parsed.path.startswith(self.PREFIX + "/blobs/"):
            layer_digest = parsed.path.rsplit("/", 1)[-1]
            for chart in self.entries.values():
                if chart.layer_digest == layer_digest:
                    self.send(
                        handler,
                        200,
                        chart.archive,
                        {"Content-Type": "application/octet-stream"},
                    )
                    return
            self.send_json(handler, 404, {"errors": []})
            return
        self.send_json(handler, 404, {"errors": []})


class UpdateMouseionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.com",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.com",
        }
        self.repo_count = 0

    def registry(self) -> FakeRegistry:
        registry = FakeRegistry()
        self.addCleanup(registry.close)
        return registry

    def git(self, repo: Path, *args: str, check: bool = True):
        result = subprocess.run(
            ["git", *args],
            cwd=repo,
            env=self.env,
            capture_output=True,
            check=False,
        )
        if check and result.returncode != 0:
            self.fail(
                f"git {' '.join(args)} failed: "
                + result.stderr.decode("utf-8", "replace")
            )
        return result

    @staticmethod
    def replace_once(text: str, old: str, new: str) -> str:
        if text.count(old) != 1:
            raise AssertionError(f"expected {old!r} once, found {text.count(old)}")
        return text.replace(old, new, 1)

    def make_repo(
        self, pinned: Chart, *, follow: str = "main", name: str | None = None
    ) -> tuple[Path, str]:
        self.repo_count += 1
        repo = Path(self.temp.name) / (name or f"repo-{self.repo_count}")
        actual_release_text = (ROOT / RELEASE_PATH).read_text(encoding="utf-8")
        actual_release = yaml.safe_load(actual_release_text)
        actual_version = actual_release["chart"]["version"]
        release_text = self.replace_once(
            actual_release_text,
            f"follow: {actual_release['follow']}\n",
            f"follow: {follow}\n",
        )
        release_text = self.replace_once(
            release_text,
            f'  version: "{actual_version}"\n',
            f'  version: "{pinned.version}"\n',
        )
        release_text = self.replace_once(
            release_text,
            actual_release["chart"]["digest"],
            pinned.digest,
        )
        release_text = self.replace_once(
            release_text, actual_release["web"]["digest"], pinned.web_digest
        )
        release_text = self.replace_once(
            release_text, actual_release["nlp"]["digest"], pinned.nlp_digest
        )
        application_text = self.replace_once(
            (ROOT / APPLICATION_PATH).read_text(encoding="utf-8"),
            f'targetRevision: "{actual_version}"',
            f'targetRevision: "{pinned.version}"',
        )
        catalog_text = self.replace_once(
            (ROOT / CATALOG_PATH).read_text(encoding="utf-8"),
            f'"version": "{actual_version}"',
            f'"version": "{pinned.version}"',
        )
        for relative, content in (
            (RELEASE_PATH, release_text),
            (APPLICATION_PATH, application_text),
            (CATALOG_PATH, catalog_text),
        ):
            target = repo / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        self.git(repo, "init", "-q", "-b", "main")
        self.git(repo, "add", APPLICATION_PATH, CATALOG_PATH, RELEASE_PATH)
        self.git(repo, "commit", "-q", "-m", "base")
        main_sha = self.git(repo, "rev-parse", "HEAD").stdout.decode().strip()
        return repo, main_sha

    def run_updater(
        self, repo: Path, registry: FakeRegistry, *, expect: int = 0
    ):
        result = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--repo-root",
                str(repo),
                "--work-branch",
                "automation/mouseion",
                "--registry-base",
                registry.base,
            ],
            cwd=repo,
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if expect == 0:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
        metadata = json.loads(result.stdout) if result.stdout.strip() else None
        return result, metadata

    def head(self, repo: Path) -> str:
        return self.git(repo, "rev-parse", "HEAD").stdout.decode().strip()

    def branch_sha(self, repo: Path, name: str = "automation/mouseion") -> str | None:
        result = self.git(
            repo, "rev-parse", "--verify", "--quiet", f"refs/heads/{name}", check=False
        )
        if result.returncode != 0:
            return None
        return result.stdout.decode().strip()

    def assert_migration_contract(
        self, metadata: dict, version: str, commit: str, migration: str
    ) -> None:
        self.assertEqual(metadata["version"], version)
        self.assertEqual(metadata["mouseion_commit"], commit)
        self.assertEqual(metadata["migration"], migration)
        self.assertEqual(metadata["title"], f"build(mouseion): deploy {version}")
        body = metadata["body"]
        self.assertIn(version, body)
        self.assertIn(
            f"https://github.com/justin-hayes/mouseion/commit/{commit}", body
        )
        migration_lines = [
            line
            for line in body.splitlines()
            if any(phrase in line for phrase in MIGRATION_PHRASES)
        ]
        self.assertEqual(migration_lines, [f"Migrations: {migration}"])

    def test_newer_build_updates_the_six_pin_values_only(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.9.1",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        candidate = make_chart(
            "0.0.0-main.10.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("e" * 40, "2", "v0.51.3"),
        )
        registry.add(pinned)
        registry.add(candidate)
        repo, main_sha = self.make_repo(pinned)
        old_release = (repo / RELEASE_PATH).read_text(encoding="utf-8")
        old_application = (repo / APPLICATION_PATH).read_text(encoding="utf-8")
        old_catalog = (repo / CATALOG_PATH).read_text(encoding="utf-8")
        _, metadata = self.run_updater(repo, registry)
        self.assertIsNotNone(metadata)
        self.assert_migration_contract(
            metadata, candidate.version, "e" * 40, "adds migrations"
        )
        self.assertEqual(metadata["state"], "updating")
        self.assertTrue(metadata["branch_changed"])
        head = self.head(repo)
        self.assertEqual(metadata["branch_commit"], head)
        branch = self.git(repo, "branch", "--show-current").stdout.decode().strip()
        self.assertEqual(branch, "automation/mouseion")
        message = self.git(repo, "log", "-1", "--format=%s").stdout.decode().strip()
        self.assertEqual(message, metadata["title"])
        parent = self.git(repo, "rev-parse", "HEAD^").stdout.decode().strip()
        self.assertEqual(parent, main_sha)
        changed = (
            self.git(repo, "diff", "--name-only", "main", "HEAD")
            .stdout.decode()
            .splitlines()
        )
        self.assertEqual(
            sorted(changed), sorted([APPLICATION_PATH, CATALOG_PATH, RELEASE_PATH])
        )
        expected_release = old_release
        expected_release = self.replace_once(
            expected_release,
            f'  version: "{pinned.version}"',
            f'  version: "{candidate.version}"',
        )
        expected_release = self.replace_once(
            expected_release, pinned.digest, candidate.digest
        )
        expected_release = self.replace_once(
            expected_release, pinned.web_digest, candidate.web_digest
        )
        expected_release = self.replace_once(
            expected_release, pinned.nlp_digest, candidate.nlp_digest
        )
        self.assertEqual(
            (repo / RELEASE_PATH).read_text(encoding="utf-8"), expected_release
        )
        expected_application = self.replace_once(
            old_application,
            f'targetRevision: "{pinned.version}"',
            f'targetRevision: "{candidate.version}"',
        )
        self.assertEqual(
            (repo / APPLICATION_PATH).read_text(encoding="utf-8"),
            expected_application,
        )
        expected_catalog = self.replace_once(
            old_catalog,
            f'"version": "{pinned.version}"',
            f'"version": "{candidate.version}"',
        )
        self.assertEqual(
            (repo / CATALOG_PATH).read_text(encoding="utf-8"), expected_catalog
        )
        self.assertNotEqual(head, main_sha)

    def test_same_build_changes_nothing(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.10.2",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        registry.add(pinned)
        repo, main_sha = self.make_repo(pinned)
        _, metadata = self.run_updater(repo, registry)
        self.assertEqual(metadata, {"state": "current"})
        self.assertEqual(self.head(repo), main_sha)
        self.assertIsNone(self.branch_sha(repo))
        self.assertFalse(
            any("/manifests/" in path for path, _ in registry.requests)
        )

    def test_older_build_changes_nothing(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.10.2",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        older = make_chart(
            "0.0.0-main.10.1",
            annotations=main_annotations("2" * 40, "2", "v0.52.0"),
        )
        registry.add(pinned)
        registry.add(older)
        repo, main_sha = self.make_repo(pinned)
        _, metadata = self.run_updater(repo, registry)
        self.assertEqual(metadata, {"state": "current"})
        self.assertEqual(self.head(repo), main_sha)
        self.assertIsNone(self.branch_sha(repo))
        self.assertFalse(
            any("/manifests/" in path for path, _ in registry.requests)
        )

    def test_pin_newer_than_every_listed_build_is_not_current(self) -> None:
        registry = self.registry()
        pinned = make_chart("0.0.0-main.10.2", annotations=main_annotations("1" * 40))
        registry.add(make_chart("0.0.0-main.10.1", annotations=main_annotations("2" * 40)))
        repo, main_sha = self.make_repo(pinned)
        _, metadata = self.run_updater(repo, registry)
        self.assertEqual(metadata, {"state": "ahead"})
        self.assertEqual(self.head(repo), main_sha)

    def test_run_ten_sorts_after_run_nine(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.9.1",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        candidate = make_chart(
            "0.0.0-main.10.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(candidate)
        registry.add(pinned)
        repo, _ = self.make_repo(pinned)
        _, metadata = self.run_updater(repo, registry)
        self.assertIsNotNone(metadata)
        self.assertEqual(metadata["version"], candidate.version)
        self.assert_migration_contract(
            metadata, candidate.version, "2" * 40, "no migrations"
        )

    def test_attempt_two_sorts_after_attempt_one(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.10.1",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        candidate = make_chart(
            "0.0.0-main.10.2",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(candidate)
        registry.add(pinned)
        repo, _ = self.make_repo(pinned)
        _, metadata = self.run_updater(repo, registry)
        self.assertIsNotNone(metadata)
        self.assertEqual(metadata["version"], candidate.version)
        self.assert_migration_contract(
            metadata, candidate.version, "2" * 40, "no migrations"
        )

    def test_malformed_tags_are_ignored(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.9.1",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        candidate = make_chart(
            "0.0.0-main.10.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(pinned)
        registry.add(candidate)
        registry.tags.extend(
            [
                "0.0.0-main.11",
                "0.0.0-main.x.1",
                "0.0.0-main.11.1.1",
                "0.0.0-main.",
                "0.0.0-main.011.1",
                "0.0.0-main.1.01",
                "0.0.0-main.00.1",
            ]
        )
        repo, _ = self.make_repo(pinned)
        _, metadata = self.run_updater(repo, registry)
        self.assertIsNotNone(metadata)
        self.assertEqual(metadata["version"], candidate.version)

    def test_release_tags_are_ignored(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.9.1",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        candidate = make_chart(
            "0.0.0-main.10.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(pinned)
        registry.add(candidate)
        registry.tags.extend(["99.0.0", "v99.0.0", "0.0.0-main.10.1+build"])
        repo, _ = self.make_repo(pinned)
        _, metadata = self.run_updater(repo, registry)
        self.assertIsNotNone(metadata)
        self.assertEqual(metadata["version"], candidate.version)

    def test_second_page_of_tags_is_followed(self) -> None:
        registry = self.registry()
        registry.page_size = 2
        pinned = make_chart("2.1.1")
        candidate = make_chart(
            "0.0.0-main.10.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(pinned)
        registry.tags.extend(["0.0.0-main.1.1", "0.0.0-main.2.1"])
        registry.add(candidate)
        self.assertEqual(registry.tags[-1], candidate.version)
        self.assertGreater(
            registry.tags.index(candidate.version), registry.page_size - 1
        )
        self.assertEqual(
            len(registry.tags) // registry.page_size, 2
        )
        repo, _ = self.make_repo(pinned)
        _, metadata = self.run_updater(repo, registry)
        self.assertIsNotNone(metadata)
        self.assertEqual(metadata["version"], candidate.version)
        tag_requests = [
            path for path, _ in registry.requests if "/tags/list" in path
        ]
        self.assertEqual(len(tag_requests), 2)
        self.assertTrue(any("last=" in path for path in tag_requests))

    def test_missing_or_malformed_digest_fails_without_changes(self) -> None:
        for case, web_digest, nlp_digest in (
            ("missing-web", None, NLP_DEFAULT),
            ("malformed-nlp", WEB_DEFAULT, "sha256:not-a-digest"),
        ):
            with self.subTest(case=case):
                registry = self.registry()
                pinned = make_chart(
                    "0.0.0-main.9.1",
                    annotations=main_annotations("1" * 40, "1", "v0.51.3"),
                )
                candidate = make_chart(
                    "0.0.0-main.10.1",
                    web_digest=web_digest,
                    nlp_digest=nlp_digest,
                    annotations=main_annotations("2" * 40, "1", "v0.51.3"),
                )
                registry.add(pinned)
                registry.add(candidate)
                repo, main_sha = self.make_repo(pinned, name=f"repo-{case}")
                before = {
                    relative: (repo / relative).read_text(encoding="utf-8")
                    for relative in (APPLICATION_PATH, CATALOG_PATH, RELEASE_PATH)
                }
                result, metadata = self.run_updater(
                    repo, registry, expect=1
                )
                self.assertIsNone(metadata)
                self.assertIn("digest", result.stderr)
                self.assertEqual(self.head(repo), main_sha)
                self.assertIsNone(self.branch_sha(repo))
                for relative, content in before.items():
                    self.assertEqual(
                        (repo / relative).read_text(encoding="utf-8"), content
                    )
                self.assertEqual(
                    self.git(repo, "status", "--porcelain").stdout.strip(), b""
                )

    def test_hold_does_nothing(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.9.1",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        candidate = make_chart(
            "0.0.0-main.10.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(pinned)
        registry.add(candidate)
        repo, main_sha = self.make_repo(pinned, follow="hold")
        before = (repo / RELEASE_PATH).read_text(encoding="utf-8")
        _, metadata = self.run_updater(repo, registry)
        self.assertEqual(metadata, {"state": "hold"})
        self.assertEqual(self.head(repo), main_sha)
        self.assertIsNone(self.branch_sha(repo))
        self.assertEqual((repo / RELEASE_PATH).read_text(encoding="utf-8"), before)
        self.assertEqual(registry.requests, [])

    def test_release_pin_is_replaced_by_any_main_build(self) -> None:
        registry = self.registry()
        pinned = make_chart("2.1.1")
        candidate = make_chart(
            "0.0.0-main.1.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(pinned)
        registry.add(candidate)
        repo, _ = self.make_repo(pinned)
        _, metadata = self.run_updater(repo, registry)
        self.assertIsNotNone(metadata)
        self.assert_migration_contract(
            metadata, candidate.version, "2" * 40, "unknown"
        )
        release = yaml.safe_load(
            (repo / RELEASE_PATH).read_text(encoding="utf-8")
        )
        self.assertEqual(release["chart"]["version"], candidate.version)
        self.assertEqual(release["chart"]["digest"], candidate.digest)
        self.assertEqual(release["web"]["digest"], candidate.web_digest)
        self.assertEqual(release["nlp"]["digest"], candidate.nlp_digest)

    def test_migration_line_compares_chart_annotations(self) -> None:
        cases = [
            (
                "adds",
                main_annotations("1" * 40, "1", "v0.51.3"),
                main_annotations("2" * 40, "2", "v0.51.3"),
                "adds migrations",
            ),
            (
                "adds-both",
                main_annotations("1" * 40, "1", "v0.51.3"),
                main_annotations("2" * 40, "2", "v0.52.0"),
                "adds migrations",
            ),
            (
                "may-add",
                main_annotations("1" * 40, "1", "v0.51.3"),
                main_annotations("2" * 40, "1", "v0.52.0"),
                "may add migrations",
            ),
            (
                "no",
                main_annotations("1" * 40, "1", "v0.51.3"),
                main_annotations("2" * 40, "1", "v0.51.3"),
                "no migrations",
            ),
            (
                "unknown-candidate-lacks",
                main_annotations("1" * 40, "1", "v0.51.3"),
                main_annotations("2" * 40, None, None),
                "unknown",
            ),
            (
                "unknown-pinned-lacks",
                {ANNOTATION_COMMIT: "1" * 40},
                main_annotations("2" * 40, "1", "v0.51.3"),
                "unknown",
            ),
        ]
        for case, pinned_annotations, candidate_annotations, expected in cases:
            with self.subTest(case=case):
                registry = self.registry()
                pinned = make_chart(
                    "0.0.0-main.1.1", annotations=pinned_annotations
                )
                candidate = make_chart(
                    "0.0.0-main.2.1",
                    web_digest=digest("c"),
                    nlp_digest=digest("d"),
                    annotations=candidate_annotations,
                )
                registry.add(pinned)
                registry.add(candidate)
                repo, _ = self.make_repo(pinned, name=f"repo-{case}")
                _, metadata = self.run_updater(repo, registry)
                self.assertIsNotNone(metadata)
                self.assert_migration_contract(
                    metadata, candidate.version, "2" * 40, expected
                )

    def test_branch_behind_main_is_rebuilt_from_main(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.1.1",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        candidate = make_chart(
            "0.0.0-main.2.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(pinned)
        registry.add(candidate)
        repo, main_one = self.make_repo(pinned)
        _, first = self.run_updater(repo, registry)
        self.assertIsNotNone(first)
        first_branch = self.head(repo)
        self.assertEqual(self.branch_sha(repo), first_branch)
        self.assertEqual(
            self.git(repo, "rev-parse", "HEAD^").stdout.decode().strip(), main_one
        )
        self.git(repo, "checkout", "-q", "main")
        notes = repo / "docs" / "notes.md"
        notes.parent.mkdir(parents=True, exist_ok=True)
        notes.write_text("unrelated main change\n", encoding="utf-8")
        self.git(repo, "add", "docs/notes.md")
        self.git(repo, "commit", "-q", "-m", "docs: unrelated change")
        main_two = self.head(repo)
        _, second = self.run_updater(repo, registry)
        self.assertIsNotNone(second)
        self.assert_migration_contract(
            second, candidate.version, "2" * 40, "no migrations"
        )
        rebuilt = self.head(repo)
        self.assertNotEqual(rebuilt, first_branch)
        self.assertEqual(
            self.git(repo, "rev-parse", "HEAD^").stdout.decode().strip(), main_two
        )
        self.assertEqual(
            self.git(repo, "merge-base", "--is-ancestor", "main", "HEAD", check=False).returncode,
            0,
        )
        self.assertTrue((repo / "docs" / "notes.md").is_file())
        self.assertEqual(
            self.git(repo, "branch", "--show-current").stdout.decode().strip(),
            "automation/mouseion",
        )
        _, third = self.run_updater(repo, registry)
        self.assertIsNotNone(third)
        self.assertFalse(third["branch_changed"])
        self.assertEqual(third["branch_commit"], rebuilt)
        self.assertEqual(self.head(repo), rebuilt)

    def test_branch_with_a_foreign_commit_is_rebuilt(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.1.1",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        candidate = make_chart(
            "0.0.0-main.2.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(pinned)
        registry.add(candidate)
        repo, main_sha = self.make_repo(pinned)
        _, first = self.run_updater(repo, registry)
        self.assertIsNotNone(first)
        self.git(repo, "commit", "--amend", "-q", "-m", "chore: foreign commit")
        foreign = self.head(repo)
        _, second = self.run_updater(repo, registry)
        self.assertIsNotNone(second)
        self.assertTrue(second["branch_changed"])
        self.assertEqual(second["branch_commit"], self.head(repo))
        self.assertNotEqual(self.head(repo), foreign)
        message = self.git(repo, "log", "-1", "--format=%s").stdout.decode().strip()
        self.assertEqual(message, second["title"])
        self.assertEqual(
            self.git(repo, "rev-parse", "HEAD^").stdout.decode().strip(), main_sha
        )

    def test_branch_with_an_extra_file_is_rebuilt(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.1.1",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        candidate = make_chart(
            "0.0.0-main.2.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(pinned)
        registry.add(candidate)
        repo, main_sha = self.make_repo(pinned)
        _, first = self.run_updater(repo, registry)
        self.assertIsNotNone(first)
        extra = repo / "docs" / "extra.md"
        extra.parent.mkdir(parents=True, exist_ok=True)
        extra.write_text("not a pin file\n", encoding="utf-8")
        self.git(repo, "add", "docs/extra.md")
        self.git(repo, "commit", "--amend", "-q", "--no-edit")
        foreign = self.head(repo)
        _, second = self.run_updater(repo, registry)
        self.assertIsNotNone(second)
        self.assertTrue(second["branch_changed"])
        self.assertNotEqual(self.head(repo), foreign)
        self.assertFalse(extra.exists())
        self.assertNotEqual(
            self.git(
                repo,
                "cat-file",
                "-e",
                f"{self.head(repo)}:docs/extra.md",
                check=False,
            ).returncode,
            0,
        )
        self.assertEqual(
            self.git(repo, "rev-parse", "HEAD^").stdout.decode().strip(), main_sha
        )
        self.assertEqual(
            self.git(repo, "log", "-1", "--format=%s").stdout.decode().strip(),
            second["title"],
        )

    def test_branch_with_a_changed_workflow_is_rebuilt(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.1.1",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        candidate = make_chart(
            "0.0.0-main.2.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(pinned)
        registry.add(candidate)
        repo, _ = self.make_repo(pinned)
        workflow_path = ".github/workflows/validate.yml"
        workflow = repo / workflow_path
        workflow.parent.mkdir(parents=True, exist_ok=True)
        workflow.write_text("name: Validate platform desired state\non: push\n", encoding="utf-8")
        self.git(repo, "add", workflow_path)
        self.git(repo, "commit", "-q", "-m", "ci: add validate workflow")
        main_sha = self.head(repo)
        _, first = self.run_updater(repo, registry)
        self.assertIsNotNone(first)
        self.git(repo, "checkout", "-q", "automation/mouseion")
        workflow.write_text("name: Tampered\non: push\n", encoding="utf-8")
        self.git(repo, "add", workflow_path)
        self.git(repo, "commit", "--amend", "-q", "--no-edit")
        foreign = self.head(repo)
        _, second = self.run_updater(repo, registry)
        self.assertIsNotNone(second)
        self.assertTrue(second["branch_changed"])
        self.assertNotEqual(self.head(repo), foreign)
        expected_workflow = self.git(
            repo, "show", f"{main_sha}:{workflow_path}"
        ).stdout.decode()
        self.assertEqual(workflow.read_text(encoding="utf-8"), expected_workflow)
        self.assertEqual(
            self.git(repo, "rev-parse", "HEAD^").stdout.decode().strip(), main_sha
        )

    def test_branch_already_prepared_reports_no_branch_change(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.1.1",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        candidate = make_chart(
            "0.0.0-main.2.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(pinned)
        registry.add(candidate)
        repo, _ = self.make_repo(pinned)
        _, first = self.run_updater(repo, registry)
        self.assertIsNotNone(first)
        branch_commit = self.head(repo)
        _, second = self.run_updater(repo, registry)
        self.assertIsNotNone(second)
        self.assertFalse(second["branch_changed"])
        self.assertEqual(second["branch_commit"], branch_commit)
        self.assertEqual(self.head(repo), branch_commit)
        self.assertEqual(second["title"], first["title"])
        self.assertEqual(second["body"], first["body"])
        self.assert_migration_contract(
            second, candidate.version, "2" * 40, "no migrations"
        )

    def test_reordered_application_and_catalog_keys_keep_other_bytes(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.1.1",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        candidate = make_chart(
            "0.0.0-main.2.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(pinned)
        registry.add(candidate)
        repo, _ = self.make_repo(pinned)
        application_text = f"""# Chart source keys may be in any order.
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: mouseion
  namespace: argocd
  annotations:
    argocd.argoproj.io/sync-options: Prune=confirm
spec:
  sources:
    - ref: values
      path: workloads/mouseion
      targetRevision: main
      repoURL: https://github.com/justin-hayes/alexandria-platform.git
      # The local source stays untouched.
    - path: .
      targetRevision: "{pinned.version}"
      repoURL: oci://ghcr.io/justin-hayes/mouseion/chart
      helm:
        valueFiles:
          - $values/workloads/mouseion/values.yaml
        releaseName: mouseion
  destination:
    server: https://kubernetes.default.svc
    namespace: mouseion
"""
        catalog = json.loads((repo / CATALOG_PATH).read_text(encoding="utf-8"))
        applications = catalog["applications"]
        index = next(
            index
            for index, entry in enumerate(applications)
            if entry.get("name") == "mouseion"
        )
        entry = applications.pop(index)
        chart = entry.pop("chart")
        reordered = {"chart": {"version": chart["version"], "path": chart["path"], "repoURL": chart["repoURL"]}}
        for key in reversed(list(entry)):
            reordered[key] = entry[key]
        reordered["name"] = "mouseion"
        applications.append(reordered)
        catalog_text = json.dumps(catalog, indent="\t") + "\n"
        (repo / APPLICATION_PATH).write_text(application_text, encoding="utf-8")
        (repo / CATALOG_PATH).write_text(catalog_text, encoding="utf-8")
        self.git(repo, "add", APPLICATION_PATH, CATALOG_PATH)
        self.git(repo, "commit", "-q", "-m", "chore: reorder configuration keys")
        main_sha = self.head(repo)
        _, metadata = self.run_updater(repo, registry)
        self.assertIsNotNone(metadata)
        self.assertEqual(metadata["version"], candidate.version)
        expected_application = self.replace_once(
            application_text,
            f'targetRevision: "{pinned.version}"',
            f'targetRevision: "{candidate.version}"',
        )
        self.assertEqual(
            (repo / APPLICATION_PATH).read_text(encoding="utf-8"),
            expected_application,
        )
        expected_catalog = self.replace_once(
            catalog_text,
            f'"version": "{pinned.version}"',
            f'"version": "{candidate.version}"',
        )
        self.assertEqual(
            (repo / CATALOG_PATH).read_text(encoding="utf-8"), expected_catalog
        )
        self.assertIn(
            "targetRevision: main",
            (repo / APPLICATION_PATH).read_text(encoding="utf-8"),
        )
        self.assertEqual(
            self.git(repo, "rev-parse", "HEAD^").stdout.decode().strip(), main_sha
        )
        result = subprocess.run(
            [sys.executable, str(VALIDATOR), "updater-diff", "main"],
            cwd=repo,
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")

    def test_updater_diff_accepts_the_script_output(self) -> None:
        registry = self.registry()
        pinned = make_chart(
            "0.0.0-main.1.1",
            annotations=main_annotations("1" * 40, "1", "v0.51.3"),
        )
        candidate = make_chart(
            "0.0.0-main.2.1",
            web_digest=digest("c"),
            nlp_digest=digest("d"),
            annotations=main_annotations("2" * 40, "1", "v0.51.3"),
        )
        registry.add(pinned)
        registry.add(candidate)
        repo, _ = self.make_repo(pinned)
        _, metadata = self.run_updater(repo, registry)
        self.assertIsNotNone(metadata)
        result = subprocess.run(
            [sys.executable, str(VALIDATOR), "updater-diff", "main"],
            cwd=repo,
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")


class SelectionDecisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.updater = load_updater()

    @staticmethod
    def pull_request(
        number: int,
        *,
        owner: str = "justin-hayes",
        repository: str = "alexandria-platform",
        branch: str = "automation/mouseion",
        sha: str = "a" * 40,
    ) -> dict:
        return {
            "number": number,
            "headRefName": branch,
            "headRefOid": sha,
            "headRepositoryOwner": {"login": owner},
            "headRepository": {"name": repository},
        }

    def select(self, pull_requests, sha: str = "a" * 40) -> int | None:
        return self.updater.select_open_pr(
            pull_requests,
            "justin-hayes",
            "alexandria-platform",
            "automation/mouseion",
            sha,
        )

    def test_selects_the_one_matching_repository_branch_and_head(self) -> None:
        sha = "a" * 40
        own = self.pull_request(12, sha=sha)
        self.assertEqual(
            self.select(
                [
                    self.pull_request(13, owner="someone", sha=sha),
                    self.pull_request(14, branch="feature", sha=sha),
                    self.pull_request(15, sha=sha, owner="someone"),
                    own,
                ],
                sha,
            ),
            12,
        )

    def test_same_named_fork_pr_is_ignored(self) -> None:
        self.assertIsNone(
            self.select([self.pull_request(13, owner="someone")])
        )
        self.assertIsNone(
            self.select(
                [self.pull_request(14, repository="alexandria-platform-mirror")]
            )
        )
        self.assertIsNone(self.select([]))

    def test_own_pr_with_a_stale_head_fails_safely(self) -> None:
        with self.assertRaises(self.updater.UpdateError):
            self.select([self.pull_request(12, sha="b" * 40)])

    def test_multiple_matching_own_prs_fail_safely(self) -> None:
        with self.assertRaises(self.updater.UpdateError):
            self.select([self.pull_request(12), self.pull_request(13)])

    def test_cli_selection_mode(self) -> None:
        sha = "a" * 40
        with tempfile.TemporaryDirectory() as temp:
            prs = Path(temp) / "prs.json"
            prs.write_text(
                json.dumps(
                    [
                        self.pull_request(13, owner="someone", sha=sha),
                        self.pull_request(12, sha=sha),
                    ]
                ),
                encoding="utf-8",
            )
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--select-pr",
                    str(prs),
                    "--work-branch",
                    "automation/mouseion",
                    "--head-sha",
                    sha,
                    "--pr-repository",
                    "justin-hayes/alexandria-platform",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "12\n")
            prs.write_text(
                json.dumps([self.pull_request(13, owner="someone", sha=sha)]),
                encoding="utf-8",
            )
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--select-pr",
                    str(prs),
                    "--head-sha",
                    sha,
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            prs.write_text(
                json.dumps([self.pull_request(12, sha="b" * 40)]),
                encoding="utf-8",
            )
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--select-pr",
                    str(prs),
                    "--head-sha",
                    sha,
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(result.returncode, 0)


def workflow_problems(text: str) -> list[str]:
    """Ways an updater workflow breaks alexandria-infra ADR 0017 §2."""
    workflow = yaml.safe_load(text)
    problems = []
    if "permissions" not in workflow:
        problems.append("GITHUB_TOKEN permissions are not set")
    for scope in (workflow, *workflow["jobs"].values()):
        permissions = scope.get("permissions", {})
        if permissions == "write-all" or (
            isinstance(permissions, dict) and "write" in permissions.values()
        ):
            problems.append("GITHUB_TOKEN has a write permission")
    if re.search(
        r"\bworkflow[\s\\]+run\b|/dispatches|createWorkflowDispatch", text
    ):
        problems.append("dispatches a workflow")
    for job in workflow["jobs"].values():
        environment = job.get("environment")
        if isinstance(environment, dict):
            environment = environment.get("name")
        if environment != "mouseion-updater":
            problems.append("runs outside the environment mouseion-updater")
    return problems


def success_signal_states(steps: list[dict]) -> set[str]:
    """The updater states for which the workflow signals success."""
    (signal,) = [
        step
        for step in steps
        if "MOUSEION_UPDATER_HEALTHCHECKS_URL" in str(step.get("env", {}))
    ]
    # A status function such as always() would signal after a failed step.
    condition = signal["if"]
    terms = [term.strip() for term in condition.split("||")]
    matches = [
        re.fullmatch(r"steps\.update\.outputs\.state == '([a-z-]+)'", term)
        for term in terms
    ]
    if not all(matches):
        raise AssertionError(f"unexpected success condition {condition!r}")
    return {match.group(1) for match in matches}


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = WORKFLOW.read_text(encoding="utf-8")
        cls.steps = yaml.safe_load(cls.text)["jobs"]["update"]["steps"]

    def test_workflow_keeps_the_updater_limits(self) -> None:
        self.assertEqual(workflow_problems(self.text), [])

    def test_each_broken_limit_is_reported(self) -> None:
        permissions = "permissions:\n  contents: read\n"
        job = "    runs-on: ubuntu-latest\n"
        for old, new, problem in (
            (permissions, "", "GITHUB_TOKEN permissions are not set"),
            (
                permissions,
                permissions + "  actions: write\n",
                "GITHUB_TOKEN has a write permission",
            ),
            (
                permissions,
                "permissions: write-all\n",
                "GITHUB_TOKEN has a write permission",
            ),
            (
                job,
                job + "    permissions:\n      contents: write\n",
                "GITHUB_TOKEN has a write permission",
            ),
            (
                "gh auth setup-git\n",
                "gh workflow run validate.yml\n",
                "dispatches a workflow",
            ),
            (
                "gh auth setup-git\n",
                "gh workflow \\\n            run validate.yml\n",
                "dispatches a workflow",
            ),
            (
                "name: mouseion-updater\n",
                "name: other\n",
                "runs outside the environment mouseion-updater",
            ),
        ):
            with self.subTest(new=new):
                self.assertEqual(self.text.count(old), 1)
                self.assertEqual(
                    workflow_problems(self.text.replace(old, new)), [problem]
                )

    def test_runs_on_push_to_main_by_hand_and_on_the_schedule(self) -> None:
        # PyYAML reads the key ``on`` as the boolean True.
        triggers = yaml.safe_load(self.text)[True]
        self.assertEqual(set(triggers), {"push", "schedule", "workflow_dispatch"})
        self.assertEqual(triggers["push"], {"branches": ["main"]})
        self.assertEqual(triggers["schedule"], [{"cron": "*/10 * * * *"}])

    def test_success_is_signalled_only_for_current_or_held_pins(self) -> None:
        self.assertEqual(success_signal_states(self.steps), {"current", "hold"})
        (signal,) = [s for s in self.steps if "HEALTHCHECKS_URL" in str(s.get("env"))]
        # Healthchecks.io answers 200 to a ping it ignores; only "OK" counts.
        self.assertRegex(
            signal["run"], r'^test "\$\(curl [^)]*"\$HEALTHCHECKS_URL"\)" = OK$'
        )

    def test_only_the_app_token_writes(self) -> None:
        checkout, app_token = (
            next(s for s in self.steps if s.get("uses", "").startswith(action))
            for action in ("actions/checkout@", "actions/create-github-app-token@")
        )
        self.assertIs(checkout["with"]["persist-credentials"], False)
        self.assertEqual(
            {
                key: value
                for key, value in app_token["with"].items()
                if key.startswith("permission-")
            },
            {
                "permission-contents": "write",
                "permission-pull-requests": "write",
            },
        )
        writers = [
            step
            for step in self.steps
            if re.search(r"git push|gh pr ", step.get("run", ""))
        ]
        self.assertEqual(len(writers), 2)
        for step in writers:
            self.assertEqual(
                step["env"]["GH_TOKEN"],
                "${{ steps.app-token.outputs.token }}",
            )
        self.assertNotIn("secrets.GITHUB_TOKEN", self.text)
        self.assertNotIn("github.token", self.text)


if __name__ == "__main__":
    unittest.main()
