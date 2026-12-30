#!/usr/bin/env python3
"""Credential-free policy checks for the Alexandria platform repository."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
from decimal import Decimal
from pathlib import Path
from typing import Callable, Iterable
from urllib.parse import parse_qs, urlsplit

import yaml


ROOT = Path(__file__).resolve().parents[1]
PLATFORM_REPO_URL = "https://github.com/justin-hayes/alexandria-platform.git"
EXACT_CHART_VERSION = re.compile(
    r"^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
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
TAILNET_NAME = re.compile(
    r"(?i)(?<![A-Za-z0-9])tail[0-9a-f]{4,}\.ts\.net\b",
)
IPV4_TOKEN = re.compile(
    r"(?<!\d)(?<!\d\.)(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)"
)
TAILNET_IPV4_NETWORK = ipaddress.ip_network("100.64.0.0/10")
IPV4_TEST_NETWORK = ipaddress.ip_network("100.64.0.0/24")
TAILSCALE_DNS_IPV4 = ipaddress.ip_address("100.100.100.100")
TAILNET_IPV6_TOKEN = re.compile(
    r"(?i)(?<![0-9a-f:])fd7a:115c:a1e0:(?:[0-9a-f:.]*[0-9a-f])?"
)
TAILNET_IPV6_ALLOWED = re.compile(
    r"^fd7a:115c:a1e0::[0-9a-f]{1,4}$", re.IGNORECASE
)
EMAIL_TOKEN = re.compile(
    r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]{2,}"
)
ALLOWED_EMAIL_DOMAINS = ("justinhayes.me", "example.com")
ALLOWED_EMAIL_ADDRESSES = frozenset({"git@github.com"})
KNOWN_SYSTEMD_UNITS = frozenset({"postgresql@19-main.service"})
KNOWN_BAD_SECRET_FIXTURES = frozenset(
    {
        "tests/fixtures/policies/committed-token.yaml",
        "tests/fixtures/policies/tailscale-oauth-secret.yaml",
    }
)
PINNED_ACTION = re.compile(r"uses:\s*[^\s@]+@([0-9a-f]{40})\b")
DNS_LABEL = re.compile(r"^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$")
REMOTE_KEY_PART = re.compile(r"^[A-Za-z0-9_-]+$")
MOUSEION_APPLICATION_NAME = "mouseion"
# Argo CD v3.6.7 checks IsOCI() before IsHelm(); an OCI source at this exact
# chart artifact URL extracts the published chart and renders it with Helm, so
# the AppProject sourceRepos matches the exact chart rather than the whole
# registry repository. The Application pins the path, version, release name
# and values file, and the static checks below lock all of them.
MOUSEION_CHART_REPO = "ghcr.io/justin-hayes/mouseion"
MOUSEION_CHART_NAME = "chart"
MOUSEION_CHART_URL = f"oci://{MOUSEION_CHART_REPO}/{MOUSEION_CHART_NAME}"
MOUSEION_RELEASE_NAME = "mouseion"
MOUSEION_VALUES_FILE = "$values/workloads/mouseion/values.yaml"
MOUSEION_WORKLOAD_PATH = "workloads/mouseion"
MOUSEION_ROUTE_NAME = "mouseion"
MOUSEION_ROUTE_HOST = "mouseion.apps.justinhayes.me"
MOUSEION_WEB_SERVICE = "mouseion-web"
MOUSEION_IMAGE_REPOSITORY = "ghcr.io/justin-hayes/mouseion"
SHA256_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
MOUSEION_FOLLOW_VALUES = frozenset({"main", "hold"})
MOUSEION_RELEASE_FIELDS = {
    "follow": set(),
    "chart": {"version", "digest"},
    "web": {"digest"},
    "nlp": {"digest"},
    "dictionary": {"version", "digest"},
}
UPDATER_PIN_PATHS = frozenset(
    {
        "clusters/homelab/applications/mouseion.yaml",
        "validation/catalog.json",
        "workloads/mouseion/release.yaml",
    }
)
# The memory the NLP service (serving and model download) may use; a Node
# offers about 7.2 GiB (spec #4455, ADR 0209 measures a 2.5-3.1 GB peak).
MOUSEION_NLP_MEMORY_REQUEST = "3Gi"
MOUSEION_NLP_MEMORY_LIMIT = "5Gi"
# What the chart values must name: the inputs the boundary provides (ticket #16),
# the chart's ServiceAccount, and LLM features on with the boundary's key
# (ticket #63).
MOUSEION_VALUE_REFERENCES = {
    "serviceAccountName": "mouseion",
    "nlp.stanzaClaimName": "mouseion-stanza",
    "nlp.huggingfaceClaimName": "mouseion-huggingface",
    "web.database.host": "postgres.infra.justinhayes.me",
    "web.database.passwordSecretName": "mouseion-database",
    "web.database.passwordSecretKey": "password",
    "web.objectStore.endpoint": "https://s3.infra.justinhayes.me",
    "web.objectStore.secretAccessKeySecretName": "mouseion-object-store",
    "web.objectStore.secretAccessKeySecretKey": "secret-access-key",
    "web.llm.enabled": True,
    "web.llm.apiKeySecretName": "mouseion-llm",
    "web.llm.apiKeySecretKey": "api-key",
}
# Volume types the restricted Pod Security profile admits.
RESTRICTED_VOLUME_TYPES = {
    "configMap",
    "csi",
    "downwardAPI",
    "emptyDir",
    "ephemeral",
    "image",
    "persistentVolumeClaim",
    "projected",
    "secret",
}
# The Pod Security Standards also admit Localhost; ADR 0210 section 2 fixes
# RuntimeDefault for Mouseion.
MOUSEION_SECCOMP_TYPE = "RuntimeDefault"
# Projected sources that carry no credential of the Pod's own.
PROJECTED_SOURCE_TYPES = {"configMap", "downwardAPI", "secret"}
# Pod Security Standards, Kubernetes 1.36.
SAFE_SYSCTLS = {
    "kernel.shm_rmid_forced",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.ip_local_reserved_ports",
    "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.ping_group_range",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.tcp_wmem",
}
SELINUX_TYPES = {
    None,
    "",
    "container_t",
    "container_init_t",
    "container_kvm_t",
    "container_engine_t",
}
APPARMOR_ANNOTATION = "container.apparmor.security.beta.kubernetes.io/"
QUANTITY = re.compile(r"([0-9]+(?:\.[0-9]+)?)(m|k|M|G|T|Ki|Mi|Gi|Ti)?")
QUANTITY_SCALE = {
    None: Decimal(1),
    "m": Decimal("0.001"),
    "k": Decimal(1000),
    "M": Decimal(1000) ** 2,
    "G": Decimal(1000) ** 3,
    "T": Decimal(1000) ** 4,
    "Ki": Decimal(1024),
    "Mi": Decimal(1024) ** 2,
    "Gi": Decimal(1024) ** 3,
    "Ti": Decimal(1024) ** 4,
}
# The Mouseion AppProject permits only the platform repository and the exact
# public Mouseion OCI chart artifact URL; the chart path, version, release name
# and values file are locked by static checks and reviewed Git.
MOUSEION_PROJECT_SOURCES = {PLATFORM_REPO_URL, MOUSEION_CHART_URL}
MOUSEION_PROJECT_DESTINATIONS = [
    {"namespace": "mouseion", "server": "https://kubernetes.default.svc"}
]
# WORKLOAD-04: what the restricted Mouseion Workload Application may own.
MOUSEION_PROJECT_KINDS = {
    ("", "Service"),
    ("apps", "Deployment"),
    ("gateway.networking.k8s.io", "HTTPRoute"),
    ("external-secrets.io", "ExternalSecret"),
}
# Helm values and release metadata for the chart: not Kubernetes resources. The
# secret and identifier scans still read them.
CHART_INPUT_DIRECTORIES = ("workloads/mouseion",)
CHART_INPUT_FILES = frozenset({"values.yaml", "release.yaml"})


MOUSEION_DISPOSABLE_LABEL = "alexandria.io/disposable"


def _mouseion_claim(name: str, size: str) -> dict:
    return {
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": name,
            "namespace": "mouseion",
            "annotations": {"argocd.argoproj.io/ignore-healthcheck": "true"},
            "labels": {MOUSEION_DISPOSABLE_LABEL: "true"},
        },
        "spec": {
            "accessModes": ["ReadWriteOnce"],
            "storageClassName": "local-path",
            "resources": {"requests": {"storage": size}},
        },
    }


def _mouseion_external_secret(name: str, secret_key: str, remote_key: str) -> dict:
    return {
        "apiVersion": "external-secrets.io/v1",
        "kind": "ExternalSecret",
        "metadata": {"name": name, "namespace": "mouseion"},
        "spec": {
            "refreshInterval": "1h0m0s",
            "refreshPolicy": "Periodic",
            "secretStoreRef": {
                "name": "bitwarden-mouseion",
                "kind": "ClusterSecretStore",
            },
            "target": {
                "name": name,
                "creationPolicy": "Owner",
                "deletionPolicy": "Retain",
            },
            "data": [{"secretKey": secret_key, "remoteRef": {"key": remote_key}}],
        },
    }


# The only storage and secrets Mouseion's namespace declares. Any other claim,
# ExternalSecret or raw Secret there is refused.
MOUSEION_INPUTS = {
    (document["kind"], document["metadata"]["name"]): document
    for document in (
        _mouseion_claim("mouseion-stanza", "10Gi"),
        _mouseion_claim("mouseion-huggingface", "5Gi"),
        _mouseion_external_secret(
            "mouseion-database", "password", "mouseion.database.password"
        ),
        _mouseion_external_secret(
            "mouseion-object-store",
            "secret-access-key",
            "mouseion.object-store.secret-access-key",
        ),
        _mouseion_external_secret(
            "mouseion-llm",
            "api-key",
            "mouseion.llm.api-key",
        ),
    )
}
MOUSEION_INPUT_KINDS = {"PersistentVolumeClaim", "ExternalSecret", "Secret"}


def _mouseion_pods(component: str) -> dict:
    return {
        "matchLabels": {
            "app.kubernetes.io/name": "mouseion",
            "app.kubernetes.io/component": component,
        }
    }


def _tcp(port: str) -> list[dict]:
    return [{"ports": [{"port": port, "protocol": "TCP"}]}]


def _mouseion_dns_egress(*hosts: str) -> list[dict]:
    return [
        {
            "toEndpoints": [
                {
                    "matchLabels": {
                        "k8s:io.kubernetes.pod.namespace": "kube-system",
                        "k8s-app": "kube-dns",
                    }
                }
            ],
            "toPorts": [
                {
                    "ports": [
                        {"port": "53", "protocol": "UDP"},
                        {"port": "53", "protocol": "TCP"},
                    ],
                    "rules": {
                        "dns": [{"matchName": host} for host in hosts]
                        + [{"matchPattern": "**.cluster.local"}]
                    },
                }
            ],
        }
    ]


def _mouseion_fqdn_egress(*hosts: str) -> list[dict]:
    return [{"toFQDNs": [{"matchName": host} for host in hosts], "toPorts": _tcp("443")}]


MOUSEION_WEB_HOSTS = ("raw.githubusercontent.com", "zenodo.org", "api.openai.com")
MOUSEION_NLP_HOSTS = (
    "raw.githubusercontent.com",
    "huggingface.co",
    "cas-server.xethub.hf.co",
    "us.aws.cdn.hf.co",
)
# Every connection Mouseion may make or accept (ADR 0210 section 3). Cilium
# selects Pods, so each process's internet hosts go to its Pod.
MOUSEION_POLICIES = {
    "default-deny": {"endpointSelector": {}, "ingress": [{}], "egress": [{}]},
    "allow-gateway-to-web": {
        "endpointSelector": _mouseion_pods("web"),
        "ingress": [{"fromEntities": ["ingress"], "toPorts": _tcp("8080")}],
    },
    "allow-web-egress-to-nlp": {
        "endpointSelector": _mouseion_pods("web"),
        "egress": [{"toEndpoints": [_mouseion_pods("nlp")], "toPorts": _tcp("50051")}],
    },
    "allow-nlp-ingress-from-web": {
        "endpointSelector": _mouseion_pods("nlp"),
        "ingress": [
            {"fromEndpoints": [_mouseion_pods("web")], "toPorts": _tcp("50051")}
        ],
    },
    "allow-web-egress-to-data-services": {
        "endpointSelector": _mouseion_pods("web"),
        "egress": [
            {"toCIDR": ["192.168.0.15/32"], "toPorts": _tcp("5432")},
            {"toCIDR": ["192.168.0.16/32"], "toPorts": _tcp("443")},
        ],
    },
    "allow-web-dns-egress": {
        "endpointSelector": _mouseion_pods("web"),
        "egress": _mouseion_dns_egress(*MOUSEION_WEB_HOSTS),
    },
    "allow-nlp-dns-egress": {
        "endpointSelector": _mouseion_pods("nlp"),
        "egress": _mouseion_dns_egress(*MOUSEION_NLP_HOSTS),
    },
    "allow-web-egress-to-classical-hosts": {
        "endpointSelector": _mouseion_pods("web"),
        "egress": _mouseion_fqdn_egress(*MOUSEION_WEB_HOSTS),
    },
    "allow-nlp-egress-to-model-hosts": {
        "endpointSelector": _mouseion_pods("nlp"),
        "egress": _mouseion_fqdn_egress(*MOUSEION_NLP_HOSTS),
    },
}
MOUSEION_HOST_ALIASES = [
    {"ip": "192.168.0.15", "hostnames": ["postgres.infra.justinhayes.me"]},
    {"ip": "192.168.0.16", "hostnames": ["s3.infra.justinhayes.me"]},
]
MOUSEION_CA_CONFIG_MAP = "alexandria-ca"
MOUSEION_CA_DIRECTORY = "/etc/mouseion/ca"
# ADR 0210 section 2: the chart supplies only Deployments and Services.
MOUSEION_CHART_KINDS = {("", "Service"), ("apps", "Deployment")}
GATEWAY_ADDRESS = "192.168.0.240"
GATEWAY_HOSTNAME = "*.apps.justinhayes.me"
GATEWAY_CERTIFICATE_SECRET = "wildcard-apps-tls"
GATEWAY_ACCESS_LABEL = {"alexandria.io/gateway-access": "true"}
CONNECTOR_ALLOWED_ROUTE = f"{GATEWAY_ADDRESS}/32"
SMOKE_NAMESPACE = "platform-smoke"
SMOKE_NAMESPACE_LABELS = {
    "alexandria.io/tenancy": "platform",
    "alexandria.io/workload": "platform-smoke",
    "alexandria.io/lifecycle": "active",
    "alexandria.io/gateway-access": "true",
    "pod-security.kubernetes.io/enforce": "restricted",
    "pod-security.kubernetes.io/enforce-version": "v1.36",
    "pod-security.kubernetes.io/audit": "restricted",
    "pod-security.kubernetes.io/audit-version": "v1.36",
    "pod-security.kubernetes.io/warn": "restricted",
    "pod-security.kubernetes.io/warn-version": "v1.36",
}
SMOKE_RESOURCE_QUOTA = {
    "pods": "3",
    "services": "2",
    "persistentvolumeclaims": "0",
    "requests.cpu": "250m",
    "requests.memory": "256Mi",
    "limits.cpu": "500m",
    "limits.memory": "512Mi",
}
SMOKE_LIMIT_RANGE = {
    "type": "Container",
    "defaultRequest": {"cpu": "125m", "memory": "128Mi"},
    "default": {"cpu": "250m", "memory": "256Mi"},
    "max": {"cpu": "250m", "memory": "256Mi"},
}
SMOKE_HOST = "smoke.apps.justinhayes.me"
SMOKE_SERVICE_ACCOUNT = "platform-smoke"
PINNED_IMAGE_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
SYNC_OPTIONS_ANNOTATION = "argocd.argoproj.io/sync-options"
SYNC_WAVE_ANNOTATION = "argocd.argoproj.io/sync-wave"
PRUNE_CONFIRM = "Prune=confirm"
APPLICATION_FINALIZER = "resources-finalizer.argocd.argoproj.io"
HIGH_BLAST_RESOURCE_KINDS = {
    "Namespace",
    "Gateway",
    "Certificate",
    "ClusterSecretStore",
}
READONLY_ROLE_NAME = "alexandria-readonly"
REVOCABLE_APPLICATION = "readonly-access"
MANIFEST_PATHS_ANNOTATION = "argocd.argoproj.io/manifest-generate-paths"
READONLY_VERBS = {"get", "list", "watch"}
# (apiGroup, resource) pairs the read-only role must never name (ACCESS-07).
READONLY_EXCLUDED_RESOURCES = {
    ("", "secrets"),
    ("", "serviceaccounts/token"),
    ("", "pods/exec"),
    ("", "pods/attach"),
    ("", "pods/portforward"),
    ("", "pods/proxy"),
    ("", "services/proxy"),
    ("", "nodes/proxy"),
    ("cert-manager.io", "certificaterequests"),
}
READONLY_EXCLUDED_GROUPS = {"rbac.authorization.k8s.io", "certificates.k8s.io"}
KUBELET_SERVING_SIGNER = "kubernetes.io/kubelet-serving"
DEFAULT_STORAGE_CLASS_ANNOTATIONS = (
    "storageclass.kubernetes.io/is-default-class",
    "storageclass.beta.kubernetes.io/is-default-class",
)
DEFAULT_STORAGE_CLASS_NAME = "local-path"
DEFAULT_STORAGE_CLASS_PROVISIONER = "rancher.io/local-path"
PROTECTED_SECRET_NAMES = {
    "desec-io-token",
    "wildcard-apps-tls",
    "letsencrypt-production-account-key",
    "operator-oauth",
    "bitwarden-platform-token",
    "bitwarden-mouseion-token",
}
SMOKE_L7_HTTP_PATHS = {
    "allow-gateway-to-front": {r"^/dial(\?[^#]*)?$"},
    "allow-front-egress-to-back": {"^/hostname$"},
    "allow-back-ingress-from-front": {"^/hostname$"},
}
LOCAL_ONLY_APPLICATIONS = {
    "private-dns",
    "gateway",
    "tailnet-route",
    "platform-smoke-boundary",
    "platform-smoke",
    "readonly-access",
    "access",
    "kubelet-serving-cert-approver",
    "local-path-storage",
    "metrics-server",
    "mouseion-boundary",
}
SUPPORTED_HELM_OPTIONS = {"releaseName", "values", "valuesObject"}
UNSUPPORTED_SOURCE_OPTIONS = ("kustomize", "directory", "plugin", "ref")
PROXYCLASS_EXPECTATIONS = {
    "private-dns": ("private-dns", "proxygroup"),
    "gateway-route": ("gateway-route", "connector"),
}


def report(path: Path, message: str, root: Path = ROOT) -> str:
    try:
        display = path.relative_to(root)
    except ValueError:
        display = path
    return f"{display}: {message}"


def files(root: Path = ROOT) -> Iterable[Path]:
    yield from sorted(
        path
        for path in root.rglob("*")
        if ".git" not in path.relative_to(root).parts and path.is_file()
    )


def yaml_files(root: Path = ROOT) -> Iterable[Path]:
    for path in files(root):
        if (
            path.suffix in {".yaml", ".yml"}
            and "tests" not in path.parts
            and ".github/workflows" not in path.as_posix()
        ):
            yield path


def _is_chart_input(path: Path, root: Path) -> bool:
    return (
        path.relative_to(root).parent.as_posix() in CHART_INPUT_DIRECTORIES
        and path.name in CHART_INPUT_FILES
    )


def load_documents(path: Path) -> list[dict]:
    try:
        documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError) as error:
        raise ValueError(str(error)) from error
    return [document for document in documents if document is not None]


def document_resources(document: object) -> list[dict]:
    """Return resource mappings, expanding Kubernetes List items recursively."""
    if not isinstance(document, dict):
        return []
    if document.get("kind") != "List":
        return [document]
    resources: list[dict] = []
    items = document.get("items")
    if isinstance(items, list):
        for item in items:
            resources.extend(document_resources(item))
    return resources


def _local_document_policy_failures(
    root: Path, document_failures: Callable[[dict], list[str]]
) -> list[str]:
    failures: list[str] = []
    for path in yaml_files(root):
        if path.name == "kustomization.yaml":
            continue
        for document in load_documents(path):
            if not isinstance(document, dict):
                continue
            for message in document_failures(document):
                failures.append(report(path, message, root))
    return failures


def resource_identity(document: dict) -> str:
    metadata = document.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    return (
        f"{document.get('apiVersion')}/{document.get('kind')}/"
        f"{metadata.get('namespace') or ''}/{metadata.get('name')}"
    )


def _kustomization_reachable_files(directory: Path, seen: set[Path]) -> set[Path]:
    kustomization = directory / "kustomization.yaml"
    if not kustomization.is_file():
        return set()
    resolved_kustomization = kustomization.resolve()
    if resolved_kustomization in seen:
        return set()
    seen.add(resolved_kustomization)
    try:
        document = yaml.safe_load(kustomization.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return set()
    if not isinstance(document, dict):
        return set()
    files = {resolved_kustomization}
    for field in ("resources", "components"):
        entries = document.get(field)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, str) or entry.startswith("http"):
                continue
            target = (directory / entry).resolve()
            if target.is_dir():
                files |= _kustomization_reachable_files(target, seen)
            elif target.is_file():
                files.add(target)
    return files


def reachable_yaml_files(root: Path, catalog: dict) -> set[Path]:
    reachable: set[Path] = set()
    seen: set[Path] = set()
    for relative in catalog.get("roots", []):
        if not isinstance(relative, str):
            continue
        reachable |= _kustomization_reachable_files(root / relative, seen)
    return reachable


def is_chart_source(source: object, application_name: object) -> bool:
    """A chart source: a chart field, or Mouseion's OCI chart source."""
    if not isinstance(source, dict):
        return False
    if "chart" in source:
        return True
    return application_name == MOUSEION_APPLICATION_NAME and "helm" in source


def source_option_failures(
    source: dict, application_name: str, *, chart: bool
) -> list[str]:
    failures: list[str] = []
    mouseion = application_name == MOUSEION_APPLICATION_NAME
    for key in UNSUPPORTED_SOURCE_OPTIONS:
        if key == "ref":
            if chart or not mouseion:
                if key in source:
                    failures.append(
                        f"{application_name} source option {key} is not supported by the renderer"
                    )
            continue
        if key in source:
            failures.append(
                f"{application_name} source option {key} is not supported by the renderer"
            )
    if not chart and mouseion and source.get("ref") != "values":
        failures.append(
            f"{application_name} local Git source must set ref: values"
        )
    if chart:
        helm = source.get("helm")
        if helm is not None and not isinstance(helm, dict):
            failures.append(f"{application_name} helm options must be a mapping")
        helm = helm if isinstance(helm, dict) else {}
        allowed = set(SUPPORTED_HELM_OPTIONS)
        if mouseion:
            allowed.add("valueFiles")
        for key in sorted(set(helm) - allowed):
            failures.append(
                f"{application_name} Helm option {key} is not supported by the renderer"
            )
        if helm.get("values") is not None and not isinstance(
            helm.get("values"), str
        ):
            failures.append(f"{application_name} helm.values must be a string")
        if helm.get("valuesObject") is not None and not isinstance(
            helm.get("valuesObject"), dict
        ):
            failures.append(
                f"{application_name} helm.valuesObject must be a mapping"
            )
        if (
            helm.get("values") is not None
            and helm.get("valuesObject") is not None
        ):
            failures.append(
                f"{application_name} sets both values and valuesObject"
            )
        if mouseion:
            if helm.get("releaseName") != MOUSEION_RELEASE_NAME:
                failures.append(
                    f"{application_name} helm.releaseName must be "
                    f"{MOUSEION_RELEASE_NAME}"
                )
            if helm.get("valueFiles") != [MOUSEION_VALUES_FILE]:
                failures.append(
                    f"{application_name} helm.valueFiles must be exactly "
                    f"[{MOUSEION_VALUES_FILE}]"
                )
            for key in ("values", "valuesObject"):
                if helm.get(key) is not None:
                    failures.append(
                        f"{application_name} must not set helm.{key}; its "
                        "values live in the separate values file"
                    )
    elif source.get("helm") is not None:
        failures.append(
            f"{application_name} local Git source must not declare helm options"
        )
    return failures


def _skipped_repository_path(
    path: Path, root: Path, *, skip_known_bad_secret_fixtures: bool = False
) -> bool:
    if path.suffix == ".pyc":
        return True
    relative = path.relative_to(root) if path.is_relative_to(root) else path
    if relative.as_posix() == "scripts/validate_repository.py":
        return True
    if (
        skip_known_bad_secret_fixtures
        and relative.as_posix() in KNOWN_BAD_SECRET_FIXTURES
    ):
        return True
    return False


def check_secrets(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    for path in files(root):
        if _skipped_repository_path(
            path, root, skip_known_bad_secret_fixtures=True
        ):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if any(pattern.search(text) for pattern in SECRET_PATTERNS):
            failures.append(report(path, "secret-like material is committed", root))
    return failures


def email_address_allowed(address: str) -> bool:
    if address in KNOWN_SYSTEMD_UNITS:
        return True
    if address.lower() in ALLOWED_EMAIL_ADDRESSES:
        return True
    domain = address.rsplit("@", 1)[-1].lower()
    if domain.endswith(".invalid"):
        return True
    return any(
        domain == allowed or domain.endswith(f".{allowed}")
        for allowed in ALLOWED_EMAIL_DOMAINS
    )


def identifier_violation_kinds(text: str) -> Iterable[str]:
    for _ in TAILNET_NAME.finditer(text):
        yield "tailnet name"
    for match in IPV4_TOKEN.finditer(text):
        try:
            address = ipaddress.ip_address(match.group(0))
        except ValueError:
            continue
        if (
            address in TAILNET_IPV4_NETWORK
            and address not in IPV4_TEST_NETWORK
            and address != TAILSCALE_DNS_IPV4
        ):
            yield "tailnet IPv4 address"
    for match in TAILNET_IPV6_TOKEN.finditer(text):
        if not TAILNET_IPV6_ALLOWED.fullmatch(match.group(0)):
            yield "tailnet IPv6 address"
    for match in EMAIL_TOKEN.finditer(text):
        if not email_address_allowed(match.group(0)):
            yield "email address"


def text_violation_kinds(text: str) -> list[str]:
    kinds: list[str] = []
    if any(pattern.search(text) for pattern in SECRET_PATTERNS):
        kinds.append("secret-like material")
    for kind in identifier_violation_kinds(text):
        if kind not in kinds:
            kinds.append(kind)
    return kinds


def check_identifiers(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    for path in files(root):
        if _skipped_repository_path(path, root):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for line_number, line in enumerate(text.splitlines(), 1):
            for kind in identifier_violation_kinds(line):
                failures.append(
                    report(
                        path,
                        f"line {line_number}: {kind} is not allowed",
                        root,
                    )
                )
    return failures


EVENT_TEXT_OBJECT_FIELDS = {
    "issue": ("title", "body"),
    "pull_request": ("title", "body"),
    "comment": ("body",),
    "review": ("body",),
}


def _event_causing_object(event: dict) -> tuple[str, object] | None:
    for name in ("comment", "review", "issue", "pull_request"):
        if name in event:
            return name, event[name]
    return None


def event_text_fields(event: object) -> Iterable[tuple[str, str]]:
    if not isinstance(event, dict):
        return
    causing = _event_causing_object(event)
    if causing is None:
        return
    name, value = causing
    if not isinstance(value, dict):
        return
    for field in EVENT_TEXT_OBJECT_FIELDS[name]:
        item = value.get(field)
        if isinstance(item, str):
            yield f"{name}.{field}", item


def event_owner_login(event: object) -> str | None:
    if isinstance(event, dict):
        repository = event.get("repository")
        if isinstance(repository, dict):
            owner = repository.get("owner")
            if isinstance(owner, dict):
                login = owner.get("login")
                if isinstance(login, str) and login:
                    return login
    owner = os.environ.get("GITHUB_REPOSITORY_OWNER")
    return owner or None


def event_author_allowed(value: object, owner_login: str | None) -> bool:
    if not owner_login or not isinstance(value, dict):
        return True
    user = value.get("user")
    author_login = user.get("login") if isinstance(user, dict) else None
    if not isinstance(author_login, str) or not author_login:
        return True
    return author_login.lower() == owner_login.lower()


def check_event_text(event_path: Path) -> list[str]:
    try:
        event = json.loads(event_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return [report(event_path, f"invalid event JSON: {error}")]
    failures: list[str] = []
    causing = _event_causing_object(event) if isinstance(event, dict) else None
    if causing is not None and not event_author_allowed(
        causing[1], event_owner_login(event)
    ):
        return failures
    for field_path, text in event_text_fields(event):
        for kind in text_violation_kinds(text):
            failures.append(
                report(event_path, f"{field_path}: {kind} is not allowed")
            )
    return failures


def check_immutable_references(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    workflow_paths = [
        path for path in files(root) if ".github/workflows" in path.as_posix()
    ]
    for path in workflow_paths:
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "uses:" in line and not PINNED_ACTION.search(line):
                failures.append(
                    report(path, f"line {line_number} uses an unpinned action", root)
                )
    for path in yaml_files(root):
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if MUTABLE_REFERENCE.search(line):
                failures.append(
                    report(path, f"line {line_number} uses a mutable reference", root)
                )
    return failures


def check_yaml_documents(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    for path in yaml_files(root):
        try:
            documents = load_documents(path)
        except ValueError as error:
            failures.append(report(path, f"invalid YAML: {error}", root))
            continue
        if path.name == "kustomization.yaml" or _is_chart_input(path, root):
            continue
        for document in documents:
            if not isinstance(document, dict):
                failures.append(report(path, "document must be a mapping", root))
                continue
            if not document.get("apiVersion") or not document.get("kind"):
                failures.append(
                    report(path, "resource must declare apiVersion and kind", root)
                )
            metadata = document.get("metadata")
            if not isinstance(metadata, dict) or not metadata.get("name"):
                failures.append(
                    report(path, "resource must declare metadata.name", root)
                )
    return failures


def nested_value(document: dict, dotted_path: str) -> object:
    value: object = document
    for part in dotted_path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def check_schema_policy(root: Path = ROOT) -> list[str]:
    policy_path = root / "validation/schema-policy.json"
    failures: list[str] = []
    try:
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return [report(policy_path, f"invalid schema policy: {error}", root)]
    schemas = policy.get("schemas", {})
    for path in yaml_files(root):
        if path.name == "kustomization.yaml" or _is_chart_input(path, root):
            continue
        for document in load_documents(path):
            if not isinstance(document, dict):
                continue
            schema_key = f"{document.get('apiVersion')}/{document.get('kind')}"
            required = schemas.get(schema_key)
            if required is None:
                failures.append(
                    report(path, f"no pinned schema policy for {schema_key}", root)
                )
                continue
            for field in required:
                if nested_value(document, field) is None:
                    failures.append(report(path, f"schema requires {field}", root))
    return failures


def _non_empty_string(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _valid_remote_key(key: str) -> bool:
    parts = key.split(".")
    if len(parts) < 3 or any(not part for part in parts):
        return False
    if not DNS_LABEL.match(parts[0]):
        return False
    return all(REMOTE_KEY_PART.match(part) for part in parts[1:])


def _check_cluster_secret_store(document: dict) -> list[str]:
    failures: list[str] = []
    spec = document.get("spec")
    spec = spec if isinstance(spec, dict) else {}
    conditions = spec.get("conditions")
    if not isinstance(conditions, list) or not conditions:
        failures.append(
            "ClusterSecretStore requires explicit namespace allowlist conditions"
        )
    else:
        for condition in conditions:
            if not isinstance(condition, dict):
                failures.append("ClusterSecretStore condition must be a mapping")
                continue
            if "namespaceRegexes" in condition:
                failures.append(
                    "ClusterSecretStore namespace regex allowlist is forbidden"
                )
                continue
            if "namespaceSelector" in condition:
                failures.append(
                    "ClusterSecretStore namespace selector allowlist is forbidden"
                )
                continue
            if any(key != "namespaces" for key in condition):
                failures.append(
                    "ClusterSecretStore condition must list namespaces by name only"
                )
                continue
            namespaces = condition.get("namespaces")
            if not isinstance(namespaces, list) or not namespaces:
                failures.append(
                    "ClusterSecretStore condition requires explicit namespace names"
                )
                continue
            for namespace in namespaces:
                if not isinstance(namespace, str) or not DNS_LABEL.match(namespace):
                    failures.append(
                        f"ClusterSecretStore namespace allowlist entry must be an explicit name, got {namespace!r}"
                    )
    provider = spec.get("provider")
    provider = provider if isinstance(provider, dict) else {}
    bitwarden = provider.get("bitwardensecretsmanager")
    if isinstance(bitwarden, dict) and "caBundle" in bitwarden:
        failures.append(
            "ClusterSecretStore inline caBundle is forbidden; reference caProvider"
        )
    return failures


def _check_external_secret(document: dict) -> list[str]:
    failures: list[str] = []
    spec = document.get("spec")
    spec = spec if isinstance(spec, dict) else {}
    data_from = spec.get("dataFrom")
    if isinstance(data_from, list) and any(
        isinstance(item, dict) and "find" in item for item in data_from
    ):
        failures.append("ExternalSecret dataFrom.find is forbidden")
    data = spec.get("data")
    if not isinstance(data, list) or not data:
        failures.append("ExternalSecret requires explicit spec.data")
    else:
        for item in data:
            if not isinstance(item, dict):
                failures.append("ExternalSecret spec.data entry must be a mapping")
                continue
            if not _non_empty_string(item.get("secretKey")):
                failures.append("ExternalSecret spec.data secretKey must be set")
            remote_ref = item.get("remoteRef")
            key = remote_ref.get("key") if isinstance(remote_ref, dict) else None
            if not _non_empty_string(key):
                failures.append("ExternalSecret spec.data remoteRef.key must be set")
            elif not _valid_remote_key(key):
                failures.append(
                    f"ExternalSecret remote key must be <scope>.<secret>.<key>, got {key!r}"
                )
    if spec.get("refreshInterval") != "1h0m0s":
        failures.append("ExternalSecret refreshInterval must be 1h0m0s")
    if spec.get("refreshPolicy") != "Periodic":
        failures.append("ExternalSecret refreshPolicy must be Periodic")
    target = spec.get("target")
    target = target if isinstance(target, dict) else {}
    if target.get("creationPolicy") != "Owner":
        failures.append("ExternalSecret must set target creationPolicy: Owner")
    if target.get("deletionPolicy") != "Retain":
        failures.append("ExternalSecret must set target deletionPolicy: Retain")
    store_ref = spec.get("secretStoreRef")
    store_ref = store_ref if isinstance(store_ref, dict) else {}
    if store_ref.get("kind") != "ClusterSecretStore":
        failures.append("ExternalSecret must reference a ClusterSecretStore")
    if not _non_empty_string(store_ref.get("name")):
        failures.append("ExternalSecret secretStoreRef.name must be set")
    return failures


def secret_rbac_failures(document: dict) -> list[str]:
    failures: list[str] = []
    if document.get("kind") != "Role":
        return failures
    metadata = document.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    namespace = metadata.get("namespace")
    rules = document.get("rules")
    if not isinstance(rules, list):
        return failures
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        resources = rule.get("resources")
        if not isinstance(resources, list) or "secrets" not in resources:
            continue
        verbs = rule.get("verbs")
        verbs = verbs if isinstance(verbs, list) else []
        resource_names = rule.get("resourceNames")
        if not isinstance(resource_names, list) or not resource_names:
            read_verbs = {
                "get",
                "list",
                "watch",
                "update",
                "patch",
                "delete",
                "*",
            }
            # The pinned Tailscale Operator chart grants its operator Role
            # read access to Secrets in its own namespace for operator-oauth.
            if namespace != "tailscale" and any(
                verb in read_verbs for verb in verbs
            ):
                failures.append(
                    "Role reading secrets must name explicit resourceNames"
                )
            continue
        if any(
            not isinstance(name, str) or not name.strip() for name in resource_names
        ):
            failures.append(
                "Role secret resourceNames must be non-empty strings"
            )
            continue
        if namespace != "platform-gateway":
            protected = sorted(set(resource_names) & PROTECTED_SECRET_NAMES)
            if protected:
                failures.append(
                    f"Role outside platform-gateway must not grant access to platform Secret {protected[0]}"
                )
    return failures


def _readonly_role_failures(document: dict) -> list[str]:
    prefix = f"ClusterRole {READONLY_ROLE_NAME}"
    failures: list[str] = []
    if "aggregationRule" in document:
        failures.append(f"{prefix} must not use aggregationRule")
    rules = document.get("rules")
    if not isinstance(rules, list):
        return failures + [f"{prefix} must list its rules"]
    for rule in rules:
        if not isinstance(rule, dict):
            failures.append(f"{prefix} has a malformed rule")
            continue
        if "nonResourceURLs" in rule:
            failures.append(f"{prefix} must not grant nonResourceURLs")
        values: dict[str, list[str]] = {}
        for key in ("apiGroups", "resources", "verbs"):
            entries = rule.get(key)
            if not isinstance(entries, list) or not all(
                isinstance(entry, str) for entry in entries
            ):
                failures.append(f"{prefix} rule must list {key}")
                entries = []
            if any("*" in entry for entry in entries):
                failures.append(f"{prefix} must not use a wildcard in {key}")
            values[key] = entries
        for verb in values["verbs"]:
            if verb not in READONLY_VERBS and verb != "*":
                failures.append(f"{prefix} must not grant the verb {verb}")
        for group in values["apiGroups"]:
            if group in READONLY_EXCLUDED_GROUPS:
                failures.append(f"{prefix} must not grant the API group {group}")
            for resource in values["resources"]:
                if (group, resource) in READONLY_EXCLUDED_RESOURCES:
                    failures.append(f"{prefix} must not grant {resource}")
                if resource == "pods/log" and set(values["verbs"]) - {"get"}:
                    failures.append(f"{prefix} may only get pods/log")
    return failures


def readonly_access_document_failures(document: dict) -> list[str]:
    kind = document.get("kind")
    metadata = document.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    if kind == "ClusterRole":
        if metadata.get("name") == READONLY_ROLE_NAME:
            return _readonly_role_failures(document)
        return []
    if kind not in {"ClusterRoleBinding", "RoleBinding"}:
        return []
    role_ref = document.get("roleRef")
    role_ref = role_ref if isinstance(role_ref, dict) else {}
    if role_ref.get("kind") != "ClusterRole" or role_ref.get("name") != READONLY_ROLE_NAME:
        return []
    subjects = document.get("subjects")
    if (
        not isinstance(subjects, list)
        or len(subjects) != 1
        or not isinstance(subjects[0], dict)
        or subjects[0].get("apiGroup") != "rbac.authorization.k8s.io"
        or subjects[0].get("kind") != "User"
        or subjects[0].get("name") != READONLY_ROLE_NAME
    ):
        return [
            f"{kind} of ClusterRole {READONLY_ROLE_NAME} must have exactly one "
            f"subject, User {READONLY_ROLE_NAME}"
        ]
    return []


def check_readonly_access(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    for path in yaml_files(root):
        if path.name == "kustomization.yaml":
            continue
        for document in load_documents(path):
            if not isinstance(document, dict):
                continue
            for message in readonly_access_document_failures(document):
                failures.append(report(path, message, root))
    return failures


def secret_policy_document_failures(document: dict) -> list[str]:
    kind = document.get("kind")
    if kind == "PushSecret":
        return ["PushSecret is forbidden"]
    if kind == "ClusterSecretStore":
        return _check_cluster_secret_store(document)
    if kind == "ExternalSecret":
        return _check_external_secret(document)
    if kind == "Role":
        return secret_rbac_failures(document)
    return []


def check_secret_policy(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    for path in yaml_files(root):
        if path.name == "kustomization.yaml":
            continue
        for document in load_documents(path):
            if not isinstance(document, dict):
                continue
            for message in secret_policy_document_failures(document):
                failures.append(report(path, message, root))
    return failures


def certificate_policy_document_failures(document: dict) -> list[str]:
    failures: list[str] = []
    kind = document.get("kind")
    if kind == "ClusterIssuer":
        failures.append("ClusterIssuer is forbidden; use a namespaced Issuer")
    if kind not in {"Issuer", "ClusterIssuer"}:
        return failures
    spec = document.get("spec")
    spec = spec if isinstance(spec, dict) else {}
    acme = spec.get("acme")
    acme = acme if isinstance(acme, dict) else {}
    solvers = acme.get("solvers")
    if not isinstance(solvers, list):
        return failures
    for solver in solvers:
        if isinstance(solver, dict) and "http01" in solver:
            failures.append("HTTP-01 solver is forbidden; use DNS-01")
    return failures


def check_certificate_policy(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    for path in yaml_files(root):
        if path.name == "kustomization.yaml":
            continue
        for document in load_documents(path):
            if not isinstance(document, dict):
                continue
            for message in certificate_policy_document_failures(document):
                failures.append(report(path, message, root))
    return failures


def _signer_approval_resource_failures(document: dict) -> list[str]:
    kind = document.get("kind")
    if kind not in {"Role", "ClusterRole"}:
        return []
    metadata = document.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    name = metadata.get("name") or kind
    prefix = f"{kind} {name}"
    rules = document.get("rules")
    if not isinstance(rules, list):
        return []
    failures: list[str] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue

        def entries(key: str) -> set[str]:
            value = rule.get(key)
            if not isinstance(value, list):
                return set()
            return {entry for entry in value if isinstance(entry, str)}

        if not entries("apiGroups") & {"certificates.k8s.io", "*"}:
            continue
        if not entries("resources") & {"signers", "*"}:
            continue
        if not entries("verbs") & {"approve", "*"}:
            continue
        resource_names = rule.get("resourceNames")
        if (
            not isinstance(resource_names, list)
            or resource_names != [KUBELET_SERVING_SIGNER]
        ):
            failures.append(
                f"{prefix} rule that may approve signers must name resourceNames "
                f"exactly {KUBELET_SERVING_SIGNER}"
            )
    return failures


def signer_approval_document_failures(document: dict) -> list[str]:
    failures: list[str] = []
    for resource in document_resources(document):
        failures.extend(_signer_approval_resource_failures(resource))
    return failures


def check_signer_approval(root: Path = ROOT) -> list[str]:
    return _local_document_policy_failures(root, signer_approval_document_failures)


KUBELET_INSECURE_TLS_OPTIONS = (
    "--kubelet-insecure-tls",
    "--deprecated-kubelet-completely-insecure",
)


def _document_pod_specs(document: dict) -> list[dict]:
    spec = document.get("spec")
    spec = spec if isinstance(spec, dict) else {}
    if document.get("kind") == "Pod":
        return [spec]
    specs: list[dict] = []
    template = spec.get("template")
    if isinstance(template, dict):
        template_spec = template.get("spec")
        if isinstance(template_spec, dict):
            specs.append(template_spec)
    job_template = spec.get("jobTemplate")
    if isinstance(job_template, dict):
        job_spec = job_template.get("spec")
        job_spec = job_spec if isinstance(job_spec, dict) else {}
        cron_template = job_spec.get("template")
        if isinstance(cron_template, dict):
            cron_spec = cron_template.get("spec")
            if isinstance(cron_spec, dict):
                specs.append(cron_spec)
    return specs


def _kubelet_tls_resource_failures(document: dict) -> list[str]:
    failures: list[str] = []
    metadata = document.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    workload = (
        f"{document.get('kind', 'resource')} {metadata.get('name', '<unnamed>')}"
    )
    for pod_spec in _document_pod_specs(document):
        for field in ("containers", "initContainers", "ephemeralContainers"):
            containers = pod_spec.get(field)
            if not isinstance(containers, list):
                continue
            for container in containers:
                if not isinstance(container, dict):
                    continue
                name = container.get("name", "<unnamed>")
                for key in ("args", "command"):
                    tokens = container.get(key)
                    if not isinstance(tokens, list):
                        continue
                    for token in tokens:
                        if not isinstance(token, str):
                            continue
                        if any(
                            token == option or token.startswith(f"{option}=")
                            for option in KUBELET_INSECURE_TLS_OPTIONS
                        ):
                            failures.append(
                                f"{workload} container {name} must not pass {token}"
                            )
    return failures


def kubelet_tls_document_failures(document: dict) -> list[str]:
    failures: list[str] = []
    for resource in document_resources(document):
        failures.extend(_kubelet_tls_resource_failures(resource))
    return failures


def check_kubelet_tls_policy(root: Path = ROOT) -> list[str]:
    return _local_document_policy_failures(root, kubelet_tls_document_failures)




def _is_default_storage_class(document: dict) -> bool:
    if document.get("kind") != "StorageClass":
        return False
    metadata = document.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    annotations = metadata.get("annotations")
    annotations = annotations if isinstance(annotations, dict) else {}
    return any(
        annotations.get(key) in ("true", True)
        for key in DEFAULT_STORAGE_CLASS_ANNOTATIONS
    )


def default_storage_class_failures(documents: Iterable[object]) -> list[str]:
    """Judge one configuration as a whole: at most one default, and only local-path."""
    failures: list[str] = []
    names: list[str] = []
    for document in documents:
        for resource in document_resources(document):
            if not _is_default_storage_class(resource):
                continue
            name = str(resource["metadata"].get("name"))
            names.append(name)
            if (
                name != DEFAULT_STORAGE_CLASS_NAME
                or resource.get("provisioner") != DEFAULT_STORAGE_CLASS_PROVISIONER
            ):
                failures.append(
                    f"default StorageClass {name} must be {DEFAULT_STORAGE_CLASS_NAME} "
                    f"with provisioner {DEFAULT_STORAGE_CLASS_PROVISIONER}"
                )
    if len(names) > 1:
        failures.append(
            "only one default StorageClass is permitted, found "
            + ", ".join(sorted(names))
        )
    return failures


def check_default_storage_class(root: Path = ROOT) -> list[str]:
    documents = [
        document
        for path in yaml_files(root)
        if path.name != "kustomization.yaml"
        for document in load_documents(path)
    ]
    return [
        f"storage: {message}" for message in default_storage_class_failures(documents)
    ]


def _check_connector_routes(spec: dict) -> list[str]:
    failures: list[str] = []
    subnet_router = spec.get("subnetRouter")
    subnet_router = subnet_router if isinstance(subnet_router, dict) else {}
    routes = subnet_router.get("advertiseRoutes")
    if (
        not isinstance(routes, list)
        or not all(isinstance(route, str) for route in routes)
        or routes != [CONNECTOR_ALLOWED_ROUTE]
        or spec.get("appConnector") is not None
    ):
        failures.append(
            f"Tailscale Connector must advertise only {CONNECTOR_ALLOWED_ROUTE}"
        )
    if spec.get("exitNode") is True:
        failures.append("Tailscale Connector must not configure an exit node")
    return failures


def tailscale_document_failures(document: dict) -> list[str]:
    failures: list[str] = []
    kind = document.get("kind")
    metadata = document.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    if kind == "Connector":
        spec = document.get("spec")
        spec = spec if isinstance(spec, dict) else {}
        failures.extend(_check_connector_routes(spec))
    if kind == "ProxyGroup":
        name = metadata.get("name")
        spec = document.get("spec")
        spec = spec if isinstance(spec, dict) else {}
        if name == "private-dns":
            if (
                spec.get("type") != "ingress"
                or spec.get("replicas") != 2
                or spec.get("tags") != ["tag:alexandria-platform"]
                or spec.get("proxyClass") != "private-dns"
            ):
                failures.append(
                    "Tailscale ProxyGroup private-dns must be a two-replica ingress group tagged tag:alexandria-platform using ProxyClass private-dns"
                )
    if kind == "ProxyClass":
        name = metadata.get("name")
        spec = document.get("spec")
        spec = spec if isinstance(spec, dict) else {}
        stateful_set = spec.get("statefulSet")
        pod = stateful_set.get("pod") if isinstance(stateful_set, dict) else None
        affinity = pod.get("affinity") if isinstance(pod, dict) else None
        anti_affinity = (
            affinity.get("podAntiAffinity") if isinstance(affinity, dict) else None
        )
        required = (
            anti_affinity.get("requiredDuringSchedulingIgnoredDuringExecution")
            if isinstance(anti_affinity, dict)
            else None
        )
        expected = PROXYCLASS_EXPECTATIONS.get(name)
        spreads = False
        if isinstance(required, list):
            for term in required:
                if not isinstance(term, dict):
                    continue
                selector = term.get("labelSelector")
                labels = (
                    selector.get("matchLabels")
                    if isinstance(selector, dict)
                    else {}
                )
                if not isinstance(labels, dict):
                    continue
                if term.get("topologyKey") != "kubernetes.io/hostname":
                    continue
                if expected is None:
                    if (
                        "tailscale.com/parent-resource" in labels
                        and "tailscale.com/parent-resource-type" in labels
                    ):
                        spreads = True
                elif (
                    labels.get("tailscale.com/parent-resource") == expected[0]
                    and labels.get("tailscale.com/parent-resource-type") == expected[1]
                ):
                    spreads = True
        if not spreads:
            failures.append(
                f"Tailscale ProxyClass {name} must require parent Pods spread across Nodes"
            )
    if kind == "Ingress":
        spec = document.get("spec")
        spec = spec if isinstance(spec, dict) else {}
        annotations = metadata.get("annotations")
        annotations = annotations if isinstance(annotations, dict) else {}
        labels = metadata.get("labels")
        labels = labels if isinstance(labels, dict) else {}
        tailscale_annotations = [
            key
            for key in list(annotations) + list(labels)
            if isinstance(key, str) and key.startswith("tailscale.com/")
        ]
        if (
            spec.get("ingressClassName") == "tailscale"
            or annotations.get("kubernetes.io/ingress.class") == "tailscale"
            or tailscale_annotations
        ):
            failures.append("Tailscale Ingress is forbidden")
    if kind == "Secret":
        keys: set[str] = set()
        for field in ("data", "stringData"):
            value = document.get(field)
            if isinstance(value, dict):
                keys.update(str(key) for key in value)
        if metadata.get("name") == "operator-oauth" or keys & {
            "client_id",
            "client_secret",
        }:
            failures.append(
                "Tailscale OAuth Secret or values must not be rendered"
            )
    return failures


def service_policy_document_failures(document: dict) -> list[str]:
    failures: list[str] = []
    if document.get("kind") != "Service":
        return failures
    metadata = document.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    spec = document.get("spec")
    spec = spec if isinstance(spec, dict) else {}
    if spec.get("loadBalancerClass") == "tailscale" and spec.get(
        "allocateLoadBalancerNodePorts"
    ) is not False:
        failures.append(
            "Tailscale LoadBalancer Service must set allocateLoadBalancerNodePorts: false"
        )
    if metadata.get("namespace") == "platform-dns" and metadata.get("name") == "private-dns":
        annotations = metadata.get("annotations")
        annotations = annotations if isinstance(annotations, dict) else {}
        if spec.get("type") != "LoadBalancer":
            failures.append("private-dns Service must be type LoadBalancer")
        if spec.get("loadBalancerClass") != "tailscale":
            failures.append("private-dns Service must use loadBalancerClass tailscale")
        if annotations.get("tailscale.com/hostname") != "private-dns":
            failures.append("private-dns Service must set tailscale.com/hostname private-dns")
        if annotations.get("tailscale.com/proxy-group") != "private-dns":
            failures.append(
                "private-dns Service must set tailscale.com/proxy-group private-dns"
            )
        if annotations.get("tailscale.com/tags") != "tag:alexandria-platform":
            failures.append(
                "private-dns Service must set tailscale.com/tags tag:alexandria-platform"
            )
        ports = spec.get("ports")
        port_set = {
            (port.get("port"), port.get("protocol"))
            for port in ports
            if isinstance(port, dict)
        } if isinstance(ports, list) else set()
        if port_set != {(53, "UDP"), (53, "TCP")}:
            failures.append("private-dns Service must expose only DNS TCP and UDP port 53")
    return failures


def gateway_document_failures(document: dict) -> list[str]:
    failures: list[str] = []
    if document.get("kind") != "Gateway":
        return failures
    metadata = document.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    if metadata.get("name") != "shared" or metadata.get("namespace") != "platform-gateway":
        failures.append("Gateway must be platform-gateway/shared")
    spec = document.get("spec")
    spec = spec if isinstance(spec, dict) else {}
    if spec.get("gatewayClassName") != "cilium":
        failures.append("Gateway must use gatewayClassName cilium")
    addresses = spec.get("addresses")
    expected_address = {"type": "IPAddress", "value": GATEWAY_ADDRESS}
    if (
        not isinstance(addresses, list)
        or len(addresses) != 1
        or addresses[0] != expected_address
    ):
        failures.append(
            f"Gateway must request only address {GATEWAY_ADDRESS} with type IPAddress"
        )
    listeners = spec.get("listeners")
    if not isinstance(listeners, list) or len(listeners) != 1:
        failures.append(
            "Gateway must have exactly one HTTPS listener on port 443 and no other listeners"
        )
    else:
        listener = listeners[0]
        if not isinstance(listener, dict):
            failures.append("Gateway listener must be a mapping")
        else:
            if listener.get("protocol") != "HTTPS" or listener.get("port") != 443:
                failures.append(
                    "Gateway listener must use HTTPS on port 443; port 80 and HTTP are forbidden"
                )
            if listener.get("hostname") != GATEWAY_HOSTNAME:
                failures.append(
                    f"Gateway listener hostname must be {GATEWAY_HOSTNAME}"
                )
            tls = listener.get("tls")
            tls = tls if isinstance(tls, dict) else {}
            if tls.get("mode") != "Terminate":
                failures.append("Gateway listener must terminate TLS")
            refs = tls.get("certificateRefs")
            if not isinstance(refs, list) or len(refs) != 1 or not isinstance(refs[0], dict):
                failures.append(
                    f"Gateway listener must reference certificate Secret {GATEWAY_CERTIFICATE_SECRET}"
                )
            else:
                ref = refs[0]
                if (
                    ref.get("name") != GATEWAY_CERTIFICATE_SECRET
                    or ref.get("kind", "Secret") != "Secret"
                    or ref.get("group", "") != ""
                    or ref.get("namespace", "platform-gateway") != "platform-gateway"
                ):
                    failures.append(
                        f"Gateway listener must reference certificate Secret {GATEWAY_CERTIFICATE_SECRET} in platform-gateway"
                    )
            allowed = listener.get("allowedRoutes")
            allowed = allowed if isinstance(allowed, dict) else {}
            namespaces = allowed.get("namespaces")
            namespaces = namespaces if isinstance(namespaces, dict) else {}
            selector = namespaces.get("selector")
            selector = selector if isinstance(selector, dict) else {}
            if (
                namespaces.get("from") != "Selector"
                or selector.get("matchLabels") != GATEWAY_ACCESS_LABEL
                or selector.get("matchExpressions") not in (None, [])
            ):
                failures.append(
                    "Gateway must allow routes only from namespaces with label alexandria.io/gateway-access=true"
                )
    return failures


def _automated_sync_failures(
    name: object, metadata: dict, automated: dict
) -> list[str]:
    # Deleting a ClusterRoleBinding must by itself revoke the read-only
    # credential, so that one Application must not restore what was deleted.
    revocable = name == REVOCABLE_APPLICATION
    failures: list[str] = []
    if (
        automated.get("allowEmpty") is not False
        or not automated.get("prune")
        or automated.get("selfHeal") is not (not revocable)
    ):
        failures.append(
            f"{name} must enable automated sync without selfHeal"
            if revocable
            else f"{name} must enable safe automated sync"
        )
    annotations = metadata.get("annotations")
    annotations = annotations if isinstance(annotations, dict) else {}
    if revocable and annotations.get(MANIFEST_PATHS_ANNOTATION) != ".":
        failures.append(f'{name} must set {MANIFEST_PATHS_ANNOTATION} to "."')
    return failures


def application_policy_document_failures(document: dict) -> list[str]:
    if document.get("kind") != "Application":
        return []
    failures: list[str] = []
    metadata = document.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    spec = document.get("spec")
    spec = spec if isinstance(spec, dict) else {}
    name = metadata.get("name")
    sync_policy = spec.get("syncPolicy")
    sync_policy = sync_policy if isinstance(sync_policy, dict) else {}
    automated = sync_policy.get("automated")
    automated = automated if isinstance(automated, dict) else {}
    failures.extend(_automated_sync_failures(name, metadata, automated))
    annotations = metadata.get("annotations")
    annotations = annotations if isinstance(annotations, dict) else {}
    if annotations.get(SYNC_OPTIONS_ANNOTATION) != PRUNE_CONFIRM:
        failures.append(f"{name} must require prune confirmation")
    sync_options = sync_policy.get("syncOptions")
    if not isinstance(sync_options, list) or PRUNE_CONFIRM not in sync_options:
        failures.append(
            f"{name} must set {PRUNE_CONFIRM} in spec.syncPolicy.syncOptions"
        )
    finalizers = metadata.get("finalizers")
    if not isinstance(finalizers, list) or APPLICATION_FINALIZER not in finalizers:
        failures.append(
            f"{name} must declare the {APPLICATION_FINALIZER} finalizer"
        )
    return failures


def prune_confirmation_document_failures(document: dict) -> list[str]:
    kind = document.get("kind")
    if kind not in HIGH_BLAST_RESOURCE_KINDS:
        return []
    metadata = document.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    annotations = metadata.get("annotations")
    annotations = annotations if isinstance(annotations, dict) else {}
    if annotations.get(SYNC_OPTIONS_ANNOTATION) != PRUNE_CONFIRM:
        name = metadata.get("name")
        return [
            f"high-blast resource {kind} {name} must set annotation "
            f"{SYNC_OPTIONS_ANNOTATION}: {PRUNE_CONFIRM}"
        ]
    return []


def _mouseion_input_message(document: dict) -> str | None:
    kind = document.get("kind")
    metadata = _workload_metadata(document)
    key = (kind, metadata.get("name"))
    label = f"{kind} mouseion/{metadata.get('name')}"
    if key not in MOUSEION_INPUTS:
        return f"{label} is not allowed"
    if metadata.get("namespace") != "mouseion":
        return f"{label} must set namespace: mouseion"
    if kind == "PersistentVolumeClaim":
        labels = metadata.get("labels")
        if (
            not isinstance(labels, dict)
            or labels.get(MOUSEION_DISPOSABLE_LABEL) != "true"
        ):
            return f'{label} must carry the label {MOUSEION_DISPOSABLE_LABEL}: "true"'
    if document != MOUSEION_INPUTS[key]:
        return f"{label} differs from the allowed definition"
    return None


def _missing_mouseion_inputs(documents: list[dict]) -> list[str]:
    found = [
        (document.get("kind"), _workload_metadata(document).get("name"))
        for document in documents
    ]
    return [
        f"{kind} mouseion/{name} must be declared exactly once"
        for kind, name in MOUSEION_INPUTS
        if found.count((kind, name)) != 1
    ]


def mouseion_inputs_failures(documents: Iterable[object]) -> list[str]:
    """Judge rendered output.

    All inputs are required once it holds the namespace or any of them.
    """
    resources = [
        resource
        for document in documents
        for resource in document_resources(document)
    ]
    inputs = [
        resource
        for resource in resources
        if resource.get("kind") in MOUSEION_INPUT_KINDS
        and _workload_metadata(resource).get("namespace") == "mouseion"
    ]
    failures = [
        message
        for resource in inputs
        if (message := _mouseion_input_message(resource)) is not None
    ]
    if inputs or any(
        resource.get("kind") == "Namespace"
        and _workload_metadata(resource).get("name") == "mouseion"
        for resource in resources
    ):
        failures.extend(_missing_mouseion_inputs(inputs))
    return failures


def check_rendered_documents(
    documents: Iterable[object],
    source: str = "rendered",
    *,
    require_prune: bool = True,
) -> list[str]:
    failures: list[str] = []
    for document in documents:
        if not isinstance(document, dict):
            continue
        messages: list[str] = []
        messages.extend(tailscale_document_failures(document))
        messages.extend(gateway_document_failures(document))
        messages.extend(service_policy_document_failures(document))
        messages.extend(secret_policy_document_failures(document))
        messages.extend(readonly_access_document_failures(document))
        messages.extend(certificate_policy_document_failures(document))
        messages.extend(signer_approval_document_failures(document))
        messages.extend(kubelet_tls_document_failures(document))
        messages.extend(application_policy_document_failures(document))
        if require_prune:
            messages.extend(prune_confirmation_document_failures(document))
        messages.extend(workload_document_failures(document))
        messages.extend(mouseion_route_document_failures(document))
        for message in messages:
            failures.append(f"{source}: {message}")
    return failures


def check_rendered_set(
    documents: Iterable[object],
    source: str = "rendered",
    *,
    require_prune: bool = True,
    require_gateway: bool = False,
) -> list[str]:
    document_list = [document for document in documents if isinstance(document, dict)]
    failures = check_rendered_documents(
        document_list, source, require_prune=require_prune
    )
    seen: dict[str, int] = {}
    gateways = 0
    for document in document_list:
        if document.get("kind") == "Kustomization":
            continue
        identity = resource_identity(document)
        seen[identity] = seen.get(identity, 0) + 1
        if seen[identity] == 2:
            failures.append(f"{source}: duplicate resource identity {identity}")
        if document.get("kind") == "Gateway":
            gateways += 1
    if gateways > 1:
        failures.append(f"{source}: only one shared Gateway is permitted")
    if require_gateway and gateways == 0:
        failures.append(f"{source}: shared Gateway is missing")
    failures.extend(
        f"{source}: {message}"
        for message in default_storage_class_failures(document_list)
    )
    failures.extend(
        f"{source}: {message}"
        for message in mouseion_inputs_failures(document_list)
    )
    failures.extend(
        _workload_cross_document_failures(
            [(Path(source), document) for document in document_list], ROOT
        )
    )
    failures.extend(
        f"{source}: {message}"
        for message in mouseion_route_backend_failures(document_list)
    )
    return failures


def mouseion_route_backend_failures(documents: Iterable[object]) -> list[str]:
    """Each Mouseion route backend Service must be rendered alongside it."""
    document_list = [
        document for document in documents if isinstance(document, dict)
    ]
    services = {
        _workload_metadata(document).get("name")
        for document in document_list
        if document.get("kind") == "Service"
        and _workload_metadata(document).get("namespace") in (None, "mouseion")
    }
    failures: list[str] = []
    for document in document_list:
        if document.get("kind") != "HTTPRoute":
            continue
        metadata = _workload_metadata(document)
        if metadata.get("namespace") != "mouseion":
            continue
        rules = _workload_spec(document).get("rules")
        for rule in rules if isinstance(rules, list) else []:
            refs = rule.get("backendRefs") if isinstance(rule, dict) else None
            for ref in refs if isinstance(refs, list) else []:
                if not isinstance(ref, dict) or ref.get("kind") != "Service":
                    continue
                name = ref.get("name")
                if name not in services:
                    failures.append(
                        f"HTTPRoute {metadata.get('name')} backend Service {name} "
                        "is not among the rendered Services"
                    )
    return failures


def check_rendered_ownership(
    documents: Iterable[object], root: Path = ROOT
) -> list[str]:
    policy_path = root / "validation/ownership.json"
    try:
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return [report(policy_path, f"invalid ownership policy: {error}", root)]
    rendered = {
        resource_identity(document)
        for document in documents
        if isinstance(document, dict) and document.get("kind") != "Kustomization"
    }
    claims = policy.get("resource_claims", {})
    claimed = set(claims.get("bootstrap", [])) | set(claims.get("reconciled", []))
    return [
        report(policy_path, f"claimed resource is not rendered: {resource}", root)
        for resource in sorted(claimed - rendered)
    ]


def check_prune_confirmation(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    for path in yaml_files(root):
        if path.name == "kustomization.yaml":
            continue
        for document in load_documents(path):
            if not isinstance(document, dict):
                continue
            for message in prune_confirmation_document_failures(document):
                failures.append(report(path, message, root))
    return failures


def check_tailscale_policy(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    for path in yaml_files(root):
        if path.name == "kustomization.yaml":
            continue
        for document in load_documents(path):
            if not isinstance(document, dict):
                continue
            for message in tailscale_document_failures(document):
                failures.append(report(path, message, root))
    return failures


def check_service_policy(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    for path in yaml_files(root):
        if path.name == "kustomization.yaml":
            continue
        for document in load_documents(path):
            if not isinstance(document, dict):
                continue
            for message in service_policy_document_failures(document):
                failures.append(report(path, message, root))
    return failures


def check_gateway_policy(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    gateway_paths: list[Path] = []
    for path in yaml_files(root):
        if path.name == "kustomization.yaml":
            continue
        for document in load_documents(path):
            if not isinstance(document, dict) or document.get("kind") != "Gateway":
                continue
            gateway_paths.append(path)
            for message in gateway_document_failures(document):
                failures.append(report(path, message, root))
    if len(gateway_paths) > 1:
        failures.append(
            report(gateway_paths[1], "only one shared Gateway is permitted", root)
        )
    return failures


def _workload_metadata(document: dict) -> dict:
    metadata = document.get("metadata")
    return metadata if isinstance(metadata, dict) else {}


def _workload_spec(document: dict) -> dict:
    spec = document.get("spec")
    return spec if isinstance(spec, dict) else {}


def _workload_pod_spec(document: dict) -> dict | None:
    kind = document.get("kind")
    spec = _workload_spec(document)
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job_template = spec.get("jobTemplate")
        job = job_template.get("spec") if isinstance(job_template, dict) else None
        template = job.get("template") if isinstance(job, dict) else None
    elif kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}:
        template = spec.get("template")
    else:
        return None
    if not isinstance(template, dict):
        return {}
    pod_spec = template.get("spec")
    return pod_spec if isinstance(pod_spec, dict) else {}


def _check_smoke_deployment(
    document: dict, path: Path, root: Path, failures: list[str]
) -> None:
    name = _workload_metadata(document).get("name")
    spec = _workload_spec(document)
    if spec.get("replicas") != 1:
        failures.append(
            report(path, f"Deployment {name} must run exactly one replica", root)
        )
    if spec.get("strategy") != {"type": "Recreate"}:
        failures.append(
            report(path, f"Deployment {name} must use strategy type Recreate", root)
        )
    pod_spec = _workload_pod_spec(document)
    if pod_spec is None:
        failures.append(report(path, f"Deployment {name} has no Pod template", root))
        return
    if pod_spec.get("serviceAccountName") != SMOKE_SERVICE_ACCOUNT:
        failures.append(
            report(
                path,
                f"Deployment {name} must use ServiceAccount {SMOKE_SERVICE_ACCOUNT}",
                root,
            )
        )
    if pod_spec.get("automountServiceAccountToken") is not False:
        failures.append(
            report(
                path,
                f"Deployment {name} must disable service account token automount",
                root,
            )
        )
    for field in ("hostNetwork", "hostPID", "hostIPC"):
        if pod_spec.get(field) is True:
            failures.append(
                report(path, f"Deployment {name} must not set {field}", root)
            )
    pod_security = pod_spec.get("securityContext")
    pod_security = pod_security if isinstance(pod_security, dict) else {}
    if pod_security.get("runAsNonRoot") is not True:
        failures.append(
            report(
                path,
                f"Deployment {name} must set runAsNonRoot: true",
                root,
            )
        )
    seccomp = pod_security.get("seccompProfile")
    seccomp_type = seccomp.get("type") if isinstance(seccomp, dict) else None
    if seccomp_type not in {"RuntimeDefault", "Localhost"}:
        failures.append(
            report(
                path,
                f"Deployment {name} must set a restricted seccompProfile",
                root,
            )
        )
    affinity = pod_spec.get("affinity")
    anti_affinity = (
        affinity.get("podAntiAffinity") if isinstance(affinity, dict) else None
    )
    required = (
        anti_affinity.get("requiredDuringSchedulingIgnoredDuringExecution")
        if isinstance(anti_affinity, dict)
        else None
    )
    spreads = False
    if isinstance(required, list):
        for term in required:
            if not isinstance(term, dict):
                continue
            selector = term.get("labelSelector")
            labels = (
                selector.get("matchLabels")
                if isinstance(selector, dict)
                else {}
            )
            if (
                term.get("topologyKey") == "kubernetes.io/hostname"
                and isinstance(labels, dict)
                and labels.get("alexandria.io/workload") == SMOKE_NAMESPACE
            ):
                spreads = True
    if not spreads:
        failures.append(
            report(
                path,
                f"Deployment {name} must require the pods spread across Nodes",
                root,
            )
        )
    containers = pod_spec.get("containers")
    if not isinstance(containers, list) or not containers:
        failures.append(
            report(path, f"Deployment {name} must declare a container", root)
        )
        return
    for container in containers:
        if not isinstance(container, dict):
            failures.append(
                report(path, f"Deployment {name} has a malformed container", root)
            )
            continue
        image = container.get("image")
        if not isinstance(image, str) or not PINNED_IMAGE_DIGEST.search(image):
            failures.append(
                report(
                    path,
                    f"Deployment {name} container image must be pinned by digest",
                    root,
                )
            )
        container_name = container.get("name", "unnamed")
        security = container.get("securityContext")
        security = security if isinstance(security, dict) else {}
        if security.get("privileged") is True:
            failures.append(
                report(
                    path,
                    f"Deployment {name} container {container_name} must not run privileged",
                    root,
                )
            )
        if security.get("allowPrivilegeEscalation") is not False:
            failures.append(
                report(
                    path,
                    f"Deployment {name} container {container_name} must disable privilege escalation",
                    root,
                )
            )
        capabilities = security.get("capabilities")
        capabilities = capabilities if isinstance(capabilities, dict) else {}
        drop = capabilities.get("drop")
        add = capabilities.get("add")
        if not isinstance(drop, list) or "ALL" not in drop:
            failures.append(
                report(
                    path,
                    f"Deployment {name} container {container_name} must drop ALL capabilities",
                    root,
                )
            )
        if add not in (None, []):
            failures.append(
                report(
                    path,
                    f"Deployment {name} container {container_name} must not add capabilities",
                    root,
                )
            )
        ports = container.get("ports")
        if isinstance(ports, list):
            for port in ports:
                if not isinstance(port, dict) or port.get("hostPort") not in (None, 0):
                    failures.append(
                        report(
                            path,
                            f"Deployment {name} container {container_name} must not bind host ports",
                            root,
                        )
                    )
                    break


def _check_cilium_policy_rules(
    rules: object,
    *,
    policy_name: object,
    direction: str,
    path: Path,
    root: Path,
    failures: list[str],
) -> None:
    if not isinstance(rules, list):
        failures.append(
            report(
                path,
                f"CiliumNetworkPolicy {policy_name} {direction} must be a list",
                root,
            )
        )
        return
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        for field in ("fromCIDR", "toCIDR", "fromCIDRSet", "toCIDRSet"):
            if rule.get(field):
                failures.append(
                    report(
                        path,
                        f"CiliumNetworkPolicy {policy_name} must not use CIDR rules",
                        root,
                    )
                )
        from_entities = rule.get("fromEntities")
        if from_entities is not None and (
            not isinstance(from_entities, list)
            or any(entity != "ingress" for entity in from_entities)
        ):
            failures.append(
                report(
                    path,
                    f"CiliumNetworkPolicy {policy_name} may allow only the ingress entity",
                    root,
                )
            )
        if rule.get("toEntities"):
            failures.append(
                report(
                    path,
                    f"CiliumNetworkPolicy {policy_name} must not allow any outbound entity",
                    root,
                )
            )
        allowed_endpoint_namespaces = {
            "fromEndpoints": {SMOKE_NAMESPACE},
            "toEndpoints": {SMOKE_NAMESPACE, "kube-system"},
        }
        for endpoint_field, allowed_namespaces in allowed_endpoint_namespaces.items():
            endpoints = rule.get(endpoint_field)
            if not isinstance(endpoints, list):
                continue
            for endpoint in endpoints:
                if not isinstance(endpoint, dict):
                    continue
                match_labels = endpoint.get("matchLabels")
                if not isinstance(match_labels, dict):
                    continue
                namespace = match_labels.get("k8s:io.kubernetes.pod.namespace")
                if namespace is None:
                    namespace = match_labels.get("io.kubernetes.pod.namespace")
                if namespace is not None and namespace not in allowed_namespaces:
                    failures.append(
                        report(
                            path,
                            f"CiliumNetworkPolicy {policy_name} {endpoint_field} may select only "
                            + ", ".join(sorted(allowed_namespaces))
                            + " pods",
                            root,
                        )
                    )
                if endpoint_field == "toEndpoints" and namespace == "kube-system":
                    if (
                        match_labels.get("k8s-app") != "kube-dns"
                        and match_labels.get("k8s:k8s-app") != "kube-dns"
                    ):
                        failures.append(
                            report(
                                path,
                                f"CiliumNetworkPolicy {policy_name} may target only kube-dns in kube-system",
                                root,
                            )
                        )


def _check_smoke_policy(
    document: dict, path: Path, root: Path, failures: list[str]
) -> None:
    name = _workload_metadata(document).get("name")
    spec = _workload_spec(document)
    for direction in ("ingress", "egress", "ingressDeny", "egressDeny"):
        if direction in spec:
            _check_cilium_policy_rules(
                spec.get(direction),
                policy_name=name,
                direction=direction,
                path=path,
                root=root,
                failures=failures,
            )
    expected_paths = SMOKE_L7_HTTP_PATHS.get(name)
    if expected_paths is None:
        return
    found_http_rule = False
    for direction in ("ingress", "egress"):
        rules = spec.get(direction)
        if not isinstance(rules, list):
            continue
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            to_ports = rule.get("toPorts")
            if not isinstance(to_ports, list):
                continue
            for port_rule in to_ports:
                if not isinstance(port_rule, dict):
                    continue
                ports = port_rule.get("ports")
                selects_8080 = isinstance(ports, list) and any(
                    isinstance(port, dict)
                    and str(port.get("port")) == "8080"
                    and port.get("protocol") == "TCP"
                    for port in ports
                )
                if not selects_8080:
                    continue
                found_http_rule = True
                rules_field = port_rule.get("rules")
                http = (
                    rules_field.get("http")
                    if isinstance(rules_field, dict)
                    else None
                )
                if not isinstance(http, list) or len(http) != 1 or not isinstance(http[0], dict):
                    failures.append(
                        report(
                            path,
                            f"CiliumNetworkPolicy {name} must restrict port 8080 to one exact HTTP rule",
                            root,
                        )
                    )
                    continue
                http_rule = http[0]
                if (
                    http_rule.get("method") not in {"GET", "^GET$"}
                    or http_rule.get("path") not in expected_paths
                    or set(http_rule) - {"method", "path"}
                ):
                    failures.append(
                        report(
                            path,
                            f"CiliumNetworkPolicy {name} may allow only the exact proof HTTP rule",
                            root,
                        )
                    )
    if not found_http_rule:
        failures.append(
            report(
                path,
                f"CiliumNetworkPolicy {name} must allow port 8080 only with an HTTP rule",
                root,
            )
        )


def _check_smoke_route(
    document: dict, path: Path, root: Path, failures: list[str]
) -> None:
    spec = _workload_spec(document)
    if spec.get("hostnames") != [SMOKE_HOST]:
        failures.append(
            report(
                path,
                f"HTTPRoute must serve only {SMOKE_HOST}",
                root,
            )
        )
    parent_refs = spec.get("parentRefs")
    expected_parent = {
        "group": "gateway.networking.k8s.io",
        "kind": "Gateway",
        "name": "shared",
        "namespace": "platform-gateway",
    }
    if (
        not isinstance(parent_refs, list)
        or len(parent_refs) != 1
        or parent_refs[0] != expected_parent
    ):
        failures.append(
            report(
                path,
                "HTTPRoute must reference Gateway platform-gateway/shared only",
                root,
            )
        )
    rules = spec.get("rules")
    backends: list[object] = []
    matches: list[object] = []
    if isinstance(rules, list):
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            if isinstance(rule.get("backendRefs"), list):
                backends.extend(rule["backendRefs"])
            if isinstance(rule.get("matches"), list):
                matches.extend(rule["matches"])
    if backends != [
        {"group": "", "kind": "Service", "name": "front", "port": 8080}
    ]:
        failures.append(
            report(
                path,
                "HTTPRoute must route only to Service platform-smoke/front port 8080",
                root,
            )
        )
    expected_matches = [
        {
            "method": "GET",
            "path": {"type": "Exact", "value": "/dial"},
        }
    ]
    if (
        not isinstance(rules, list)
        or len(rules) != 1
        or matches != expected_matches
    ):
        failures.append(
            report(
                path,
                "HTTPRoute must match only GET /dial exactly",
                root,
            )
        )


def _smoke_relevant(document: dict) -> bool:
    return _workload_metadata(document).get("namespace") == SMOKE_NAMESPACE or (
        document.get("kind") == "Namespace"
        and _workload_metadata(document).get("name") == SMOKE_NAMESPACE
    )


def _raw_report_messages(callback) -> list[str]:
    collected: list[str] = []
    callback(collected)
    return [
        message[3:] if message.startswith(".: ") else message
        for message in collected
    ]


def workload_document_failures(document: dict) -> list[str]:
    if not _smoke_relevant(document):
        return []
    kind = document.get("kind")
    name = _workload_metadata(document).get("name")
    if kind == "PersistentVolumeClaim":
        return [f"PersistentVolumeClaims are forbidden in {SMOKE_NAMESPACE}"]
    if kind in {
        "Pod",
        "Deployment",
        "StatefulSet",
        "DaemonSet",
        "ReplicaSet",
        "Job",
        "CronJob",
    } and kind != "Deployment":
        return [f"{kind} workloads are forbidden in {SMOKE_NAMESPACE}"]
    if kind == "Deployment":
        return _raw_report_messages(
            lambda failures: _check_smoke_deployment(
                document, Path("."), Path("."), failures
            )
        )
    if kind == "CiliumNetworkPolicy":
        return _raw_report_messages(
            lambda failures: _check_smoke_policy(
                document, Path("."), Path("."), failures
            )
        )
    if kind == "HTTPRoute":
        return _raw_report_messages(
            lambda failures: _check_smoke_route(
                document, Path("."), Path("."), failures
            )
        )
    return []


def _workload_cross_document_failures(
    documents: list[tuple[Path, dict]], root: Path = ROOT
) -> list[str]:
    failures: list[str] = []
    relevant = [
        (path, document)
        for path, document in documents
        if _smoke_relevant(document)
    ]
    if not relevant:
        return failures
    namespaces = [
        (path, document)
        for path, document in relevant
        if document.get("kind") == "Namespace"
    ]
    if len(namespaces) != 1:
        failures.append(
            report(
                namespaces[1][0] if len(namespaces) > 1 else root,
                f"Namespace {SMOKE_NAMESPACE} must be declared exactly once",
                root,
            )
        )
    else:
        path, document = namespaces[0]
        if _workload_metadata(document).get("labels") != SMOKE_NAMESPACE_LABELS:
            failures.append(
                report(
                    path,
                    f"Namespace {SMOKE_NAMESPACE} labels must match WORKLOAD-02 exactly",
                    root,
                )
            )
    quota = [
        (path, document)
        for path, document in relevant
        if document.get("kind") == "ResourceQuota"
        and _workload_metadata(document).get("name") == SMOKE_NAMESPACE
    ]
    if len(quota) != 1:
        failures.append(
            report(root, f"ResourceQuota {SMOKE_NAMESPACE} must be declared once", root)
        )
    else:
        path, document = quota[0]
        hard = _workload_spec(document).get("hard")
        hard = hard if isinstance(hard, dict) else {}
        mismatched = sorted(
            key
            for key, value in SMOKE_RESOURCE_QUOTA.items()
            if hard.get(key) != value
        )
        extra = sorted(set(hard) - set(SMOKE_RESOURCE_QUOTA))
        if mismatched or extra:
            keys = ", ".join(mismatched + extra)
            failures.append(
                report(
                    path,
                    f"ResourceQuota {SMOKE_NAMESPACE} hard limits differ: {keys}",
                    root,
                )
            )
    limit_ranges = [
        (path, document)
        for path, document in relevant
        if document.get("kind") == "LimitRange"
        and _workload_metadata(document).get("name") == SMOKE_NAMESPACE
    ]
    if len(limit_ranges) != 1:
        failures.append(
            report(root, f"LimitRange {SMOKE_NAMESPACE} must be declared once", root)
        )
    else:
        path, document = limit_ranges[0]
        limits = _workload_spec(document).get("limits")
        container_limit = None
        if isinstance(limits, list):
            container_limit = next(
                (
                    item
                    for item in limits
                    if isinstance(item, dict) and item.get("type") == "Container"
                ),
                None,
            )
        if container_limit != SMOKE_LIMIT_RANGE:
            failures.append(
                report(
                    path,
                    f"LimitRange {SMOKE_NAMESPACE} container defaults and maxima are inconsistent",
                    root,
                )
            )
    service_accounts = [
        (path, document)
        for path, document in relevant
        if document.get("kind") == "ServiceAccount"
        and _workload_metadata(document).get("name") == SMOKE_SERVICE_ACCOUNT
    ]
    if len(service_accounts) != 1:
        failures.append(
            report(
                root,
                f"ServiceAccount {SMOKE_SERVICE_ACCOUNT} must be declared once",
                root,
            )
        )
    else:
        path, document = service_accounts[0]
        if document.get("automountServiceAccountToken") is not False:
            failures.append(
                report(
                    path,
                    f"ServiceAccount {SMOKE_SERVICE_ACCOUNT} must disable token automount",
                    root,
                )
            )
    deployments = {
        _workload_metadata(document).get("name"): (path, document)
        for path, document in relevant
        if document.get("kind") == "Deployment"
    }
    for required in ("front", "back"):
        if required not in deployments:
            failures.append(
                report(root, f"Deployment {SMOKE_NAMESPACE}/{required} missing", root)
            )
    if set(deployments) - {"front", "back"}:
        failures.append(
            report(root, f"Deployment set in {SMOKE_NAMESPACE} must be front and back", root)
        )
    services = {
        _workload_metadata(document).get("name")
        for path, document in relevant
        if document.get("kind") == "Service"
    }
    if services != {"front", "back"}:
        failures.append(
            report(root, f"Services in {SMOKE_NAMESPACE} must be front and back", root)
        )
    http_routes = [
        (path, document)
        for path, document in relevant
        if document.get("kind") == "HTTPRoute"
    ]
    if len(http_routes) != 1:
        failures.append(
            report(root, f"HTTPRoute in {SMOKE_NAMESPACE} must be declared once", root)
        )
    default_deny = [
        (path, document)
        for path, document in relevant
        if document.get("kind") == "CiliumNetworkPolicy"
        and _workload_metadata(document).get("name") == "default-deny"
    ]
    if len(default_deny) != 1:
        failures.append(
            report(
                root,
                f"CiliumNetworkPolicy {SMOKE_NAMESPACE}/default-deny must be declared once",
                root,
            )
        )
    else:
        path, document = default_deny[0]
        spec = _workload_spec(document)
        if (
            spec.get("endpointSelector") != {}
            or spec.get("ingress") != [{}]
            or spec.get("egress") != [{}]
        ):
            failures.append(
                report(
                    path,
                    f"CiliumNetworkPolicy {SMOKE_NAMESPACE}/default-deny must deny ingress and egress by default",
                    root,
                )
            )
    return failures


def check_workload_policy(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    documents: list[tuple[Path, dict]] = []
    for path in yaml_files(root):
        if path.name == "kustomization.yaml":
            continue
        try:
            loaded = load_documents(path)
        except ValueError as error:
            failures.append(report(path, f"invalid YAML: {error}", root))
            continue
        for document in loaded:
            if isinstance(document, dict):
                documents.append((path, document))
    for path, document in documents:
        for message in workload_document_failures(document):
            failures.append(report(path, message, root))
    failures.extend(_workload_cross_document_failures(documents, root))
    return failures


def check_catalog_paths(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    catalog_path = root / "validation/catalog.json"
    try:
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return [report(catalog_path, f"invalid catalog policy: {error}", root)]
    for relative in catalog["roots"] + catalog["workload_bindings"]:
        path = root / relative
        if not path.is_dir() or not (path / "kustomization.yaml").is_file():
            failures.append(
                report(catalog_path, f"catalog path is incomplete: {relative}", root)
            )
    for unit in catalog["lifecycle_units"]:
        path = root / "components" / unit
        if not path.is_dir() or not (path / "kustomization.yaml").is_file():
            failures.append(
                report(catalog_path, f"lifecycle unit is incomplete: {unit}", root)
            )
    for application in catalog.get("applications", []):
        relative = application.get("path") if isinstance(application, dict) else None
        name = application.get("name") if isinstance(application, dict) else None
        allowed = (
            relative == MOUSEION_WORKLOAD_PATH
            if name == MOUSEION_APPLICATION_NAME
            else isinstance(relative, str) and relative.startswith("components/")
        )
        if not isinstance(relative, str) or not allowed:
            failures.append(
                report(
                    catalog_path,
                    f"catalog application path must be under components/: {relative!r}",
                    root,
                )
            )
            continue
        path = root / relative
        if not path.is_dir() or not (path / "kustomization.yaml").is_file():
            failures.append(
                report(catalog_path, f"catalog application path is incomplete: {relative}", root)
            )
    return failures


def check_ownership(root: Path = ROOT) -> list[str]:
    policy_path = root / "validation/ownership.json"
    try:
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return [report(policy_path, f"invalid ownership policy: {error}", root)]
    failures: list[str] = []
    for domain in ("bootstrap", "reconciled"):
        values = policy.get(domain, [])
        if not isinstance(values, list):
            failures.append(
                report(policy_path, f"{domain} ownership domain must be a list", root)
            )
            continue
        seen: set[object] = set()
        for value in values:
            if value in seen:
                failures.append(
                    report(
                        policy_path,
                        f"duplicate {domain} ownership entry: {value}",
                        root,
                    )
                )
            seen.add(value)
    bootstrap = set(policy.get("bootstrap", []))
    reconciled = set(policy.get("reconciled", []))
    failures.extend(
        report(policy_path, f"ownership overlaps for {resource}", root)
        for resource in sorted(bootstrap & reconciled)
    )
    if not bootstrap:
        failures.append(
            report(
                policy_path,
                "bootstrap ownership domain must be non-empty",
                root,
            )
        )
    claims = policy.get("resource_claims", {})
    if not isinstance(claims, dict):
        claims = {}
    for domain in ("bootstrap", "reconciled"):
        values = claims.get(domain, [])
        if not isinstance(values, list):
            failures.append(
                report(policy_path, f"{domain} resource claims must be a list", root)
            )
            continue
        seen_claims: set[object] = set()
        for value in values:
            if value in seen_claims:
                failures.append(
                    report(
                        policy_path,
                        f"duplicate {domain} resource claim: {value}",
                        root,
                    )
                )
            seen_claims.add(value)
    bootstrap_claims = set(claims.get("bootstrap", []))
    reconciled_claims = set(claims.get("reconciled", []))
    for resource in sorted(bootstrap_claims & reconciled_claims):
        failures.append(
            report(policy_path, f"resource claims overlap for {resource}", root)
        )
    actual_resources = set()
    for path in yaml_files(root):
        for document in load_documents(path):
            if not isinstance(document, dict) or document.get("kind") == "Kustomization":
                continue
            actual_resources.add(resource_identity(document))
    for resource in sorted((bootstrap_claims | reconciled_claims) - actual_resources):
        failures.append(
            report(policy_path, f"claimed resource is not declared: {resource}", root)
        )
    return failures


def check_kustomizations(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    for path in root.rglob("kustomization.yaml"):
        try:
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as error:
            failures.append(report(path, f"invalid Kustomization: {error}", root))
            continue
        if not isinstance(document, dict) or document.get("kind") != "Kustomization":
            failures.append(report(path, "must be a Kustomization", root))
            continue
        if document.get("generators") or document.get("configMapGenerator") or document.get("secretGenerator"):
            failures.append(report(path, "generators are forbidden", root))
        for resource in document.get("resources", []):
            if not isinstance(resource, str) or resource.startswith("http"):
                failures.append(
                    report(path, "resources must be explicit local paths", root)
                )
                continue
            target = path.parent / resource
            if not target.exists():
                failures.append(
                    report(path, f"resource does not exist: {resource}", root)
                )
    return failures


def _check_local_source(
    source: object,
    *,
    application_name: str,
    expected_path: object,
    root: Path,
    failures: list[str],
    path: Path,
) -> None:
    if not isinstance(source, dict):
        failures.append(
            report(path, f"{application_name} local Git source is malformed", root)
        )
        return
    for message in source_option_failures(source, application_name, chart=False):
        failures.append(report(path, message, root))
    if source.get("repoURL") != PLATFORM_REPO_URL:
        failures.append(
            report(path, f"{application_name} has an unexpected source", root)
        )
    if source.get("targetRevision") != "main":
        failures.append(
            report(
                path,
                f"{application_name} must use protected main and an explicit path",
                root,
            )
        )
    if source.get("chart"):
        failures.append(
            report(
                path,
                f"{application_name} local Git source must not declare a chart",
                root,
            )
        )
    local_path = source.get("path")
    if local_path != expected_path:
        failures.append(
            report(
                path,
                f"{application_name} must use an explicit path",
                root,
            )
        )
    mouseion = application_name == MOUSEION_APPLICATION_NAME
    if mouseion:
        allowed_path = isinstance(local_path, str) and local_path == MOUSEION_WORKLOAD_PATH
    else:
        allowed_path = isinstance(local_path, str) and local_path.startswith("components/")
    if not allowed_path:
        failures.append(
            report(
                path,
                (
                    f"{application_name} local Git source path must be {MOUSEION_WORKLOAD_PATH}"
                    if mouseion
                    else f"{application_name} local Git source path must be under components/"
                ),
                root,
            )
        )
        return
    target = root / local_path
    if not target.is_dir() or not (target / "kustomization.yaml").is_file():
        failures.append(
            report(
                path,
                f"{application_name} local Git source path is incomplete: {local_path}",
                root,
            )
        )


def _check_chart_source(
    source: object,
    *,
    application_name: str,
    expected_chart: object,
    root: Path,
    failures: list[str],
    path: Path,
) -> None:
    if not isinstance(source, dict):
        failures.append(
            report(path, f"{application_name} chart source is malformed", root)
        )
        return
    for message in source_option_failures(source, application_name, chart=True):
        failures.append(report(path, message, root))
    repo_url = source.get("repoURL")
    chart = source.get("chart")
    revision = source.get("targetRevision")
    mouseion = application_name == MOUSEION_APPLICATION_NAME
    if mouseion:
        if source.get("path") != ".":
            failures.append(
                report(
                    path,
                    f"{application_name} chart source must set path '.'",
                    root,
                )
            )
    elif source.get("path") is not None:
        failures.append(
            report(
                path,
                f"{application_name} chart source must not declare a path",
                root,
            )
        )
    if not isinstance(repo_url, str) or not repo_url:
        failures.append(
            report(path, f"{application_name} chart source requires repoURL", root)
        )
    if not mouseion and (not isinstance(chart, str) or not chart):
        failures.append(
            report(path, f"{application_name} chart source requires chart", root)
        )
    if not isinstance(revision, str) or not EXACT_CHART_VERSION.match(revision):
        failures.append(
            report(
                path,
                f"{application_name} chart version must be exact, got {revision!r}",
                root,
            )
        )
    if not isinstance(expected_chart, dict):
        failures.append(
            report(
                path,
                f"{application_name} catalog entry has no chart metadata",
                root,
            )
        )
        return
    expected_version = expected_chart.get("version")
    if not isinstance(expected_version, str) or not EXACT_CHART_VERSION.match(
        expected_version
    ):
        failures.append(
            report(
                path,
                f"catalog chart version for {application_name} must be exact, got {expected_version!r}",
                root,
            )
        )
    if expected_chart.get("repoURL") != repo_url:
        failures.append(
            report(
                path,
                f"{application_name} chart repoURL does not match the catalog",
                root,
            )
        )
    if mouseion:
        if expected_chart.get("path") != source.get("path"):
            failures.append(
                report(
                    path,
                    f"{application_name} chart path does not match the catalog",
                    root,
                )
            )
    elif expected_chart.get("chart") != chart:
        failures.append(
            report(
                path,
                f"{application_name} chart name does not match the catalog",
                root,
            )
        )
    if expected_chart.get("version") != revision:
        failures.append(
            report(
                path,
                f"{application_name} chart version does not match the catalog",
                root,
            )
        )
    if mouseion:
        if repo_url != MOUSEION_CHART_URL:
            failures.append(
                report(
                    path,
                    f"{application_name} chart source must use {MOUSEION_CHART_URL}",
                    root,
                )
            )
        release, release_failures = load_mouseion_release(root)
        for message in release_failures:
            failures.append(report(path, message, root))
        if release:
            pinned = _mapping(release.get("chart")).get("version")
            if revision != pinned:
                failures.append(
                    report(
                        path,
                        f"{application_name} chart version must equal the release pin {pinned}",
                        root,
                    )
                )
            if expected_version != pinned:
                failures.append(
                    report(
                        path,
                        f"catalog chart version for {application_name} must equal the release pin {pinned}",
                        root,
                    )
                )


def check_argo_graph(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    catalog_path = root / "validation/catalog.json"
    try:
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return [report(catalog_path, f"invalid catalog policy: {error}", root)]
    expected = {item["name"]: item for item in catalog["applications"]}
    for name, entry in expected.items():
        if not isinstance(entry, dict):
            continue
        if entry.get("chart") is None and name not in LOCAL_ONLY_APPLICATIONS:
            failures.append(
                report(
                    catalog_path,
                    f"catalog application {name} is not a declared local-only unit; chart-backed packages require two sources",
                    root,
                )
            )
        if entry.get("chart") is not None and name in LOCAL_ONLY_APPLICATIONS:
            failures.append(
                report(
                    catalog_path,
                    f"catalog local-only unit {name} must not declare a chart",
                    root,
                )
            )
    reachable = reachable_yaml_files(root, catalog)
    applications = []
    for path in yaml_files(root):
        resolved = path.resolve()
        for document in load_documents(path):
            if not isinstance(document, dict) or document.get("kind") != "Application":
                continue
            if resolved in reachable:
                applications.append((path, document))
            else:
                metadata = document.get("metadata")
                metadata = metadata if isinstance(metadata, dict) else {}
                failures.append(
                    report(
                        path,
                        f"Application {metadata.get('name')} is not reachable from the root Kustomization",
                        root,
                    )
                )
    actual_names = {
        (
            document.get("metadata", {}).get("name")
            if isinstance(document.get("metadata"), dict)
            else None
        )
        for _, document in applications
    }
    if actual_names != set(expected):
        failures.append(
            report(
                catalog_path,
                "catalog: explicit Applications do not match validation/catalog.json",
                root,
            )
        )
    for name in sorted(set(expected) - actual_names):
        failures.append(
            report(
                catalog_path,
                f"catalog Application {name} is not reachable from the root Kustomization",
                root,
            )
        )
    waves: dict[object, int] = {}
    for path, application in applications:
        metadata = application.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
        spec = application.get("spec")
        if not isinstance(spec, dict):
            spec = {}
        name = metadata.get("name")
        expected_application = expected.get(name)
        if expected_application is None:
            continue
        if spec.get("project") != expected_application.get("project"):
            failures.append(
                report(path, f"{name} has an unexpected AppProject", root)
            )
        if spec.get("project") == "default":
            failures.append(
                report(path, f"{name} may not use the default AppProject", root)
            )
        destination = spec.get("destination")
        if not isinstance(destination, dict):
            destination = {}
        if destination.get("namespace") != expected_application.get("namespace"):
            failures.append(
                report(
                    path,
                    f"{name} has an unexpected destination namespace",
                    root,
                )
            )
        expected_chart = expected_application.get("chart")
        has_source = "source" in spec
        has_sources = "sources" in spec
        if expected_chart is None and name not in LOCAL_ONLY_APPLICATIONS:
            failures.append(
                report(
                    path,
                    f"{name} is not a declared local-only catalog unit; chart-backed packages require two sources",
                    root,
                )
            )
        if expected_chart is not None and name in LOCAL_ONLY_APPLICATIONS:
            failures.append(
                report(
                    path,
                    f"{name} is a local-only catalog unit and must not declare a chart",
                    root,
                )
            )
        if expected_chart is None:
            if not has_source or has_sources:
                failures.append(
                    report(
                        path,
                        f"{name} is a local-only catalog unit and must use a single local Git source without a chart source",
                        root,
                    )
                )
            else:
                source = spec.get("source")
                _check_local_source(
                    source,
                    application_name=name,
                    expected_path=expected_application.get("path"),
                    root=root,
                    failures=failures,
                    path=path,
                )
        else:
            if has_source or not has_sources:
                failures.append(
                    report(
                        path,
                        f"{name} must use spec.sources with one chart and one local source",
                        root,
                    )
                )
            else:
                sources = spec.get("sources")
                if not isinstance(sources, list) or len(sources) != 2:
                    failures.append(
                        report(
                            path,
                            f"{name} must declare exactly two sources",
                            root,
                        )
                    )
                else:
                    chart_sources = [
                        item
                        for item in sources
                        if is_chart_source(item, name)
                    ]
                    local_sources = [
                        item
                        for item in sources
                        if isinstance(item, dict)
                        and not is_chart_source(item, name)
                    ]
                    valid_entries = all(isinstance(item, dict) for item in sources)
                    if (
                        not valid_entries
                        or len(chart_sources) != 1
                        or len(local_sources) != 1
                    ):
                        failures.append(
                            report(
                                path,
                                f"{name} must declare exactly one chart source and one local Git source",
                                root,
                            )
                        )
                    else:
                        chart_source = chart_sources[0]
                        local_source = local_sources[0]
                        _check_chart_source(
                            chart_source,
                            application_name=name,
                            expected_chart=expected_chart,
                            root=root,
                            failures=failures,
                            path=path,
                        )
                        _check_local_source(
                            local_source,
                            application_name=name,
                            expected_path=expected_application.get("path"),
                            root=root,
                            failures=failures,
                            path=path,
                        )
        sync_policy = spec.get("syncPolicy")
        if not isinstance(sync_policy, dict):
            sync_policy = {}
        automated = sync_policy.get("automated")
        if not isinstance(automated, dict):
            automated = {}
        failures.extend(
            report(path, message, root)
            for message in _automated_sync_failures(name, metadata, automated)
        )
        annotations = metadata.get("annotations")
        if not isinstance(annotations, dict):
            annotations = {}
        if annotations.get(SYNC_OPTIONS_ANNOTATION) != PRUNE_CONFIRM:
            failures.append(
                report(path, f"{name} must require prune confirmation", root)
            )
        sync_options = sync_policy.get("syncOptions")
        if (
            not isinstance(sync_options, list)
            or PRUNE_CONFIRM not in sync_options
        ):
            failures.append(
                report(
                    path,
                    f"{name} must set {PRUNE_CONFIRM} in spec.syncPolicy.syncOptions",
                    root,
                )
            )
        finalizers = metadata.get("finalizers")
        if (
            not isinstance(finalizers, list)
            or APPLICATION_FINALIZER not in finalizers
        ):
            failures.append(
                report(
                    path,
                    f"{name} must declare the {APPLICATION_FINALIZER} finalizer",
                    root,
                )
            )
        try:
            wave = int(annotations.get(SYNC_WAVE_ANNOTATION, "-1"))
            waves[name] = wave
            if wave != expected_application.get("wave"):
                failures.append(
                    report(path, f"{name} has an unexpected sync wave", root)
                )
        except (TypeError, ValueError):
            failures.append(report(path, f"{name} has an invalid sync wave", root))
        if expected_chart is not None:
            local_path = expected_application.get("path")
            if isinstance(local_path, str):
                local_directory = root / local_path
                if local_directory.is_dir():
                    for resource_path in yaml_files(local_directory):
                        if resource_path.name == "kustomization.yaml" or _is_chart_input(
                            resource_path, root
                        ):
                            continue
                        for resource in load_documents(resource_path):
                            if not isinstance(resource, dict):
                                continue
                            resource_metadata = resource.get("metadata")
                            resource_metadata = (
                                resource_metadata
                                if isinstance(resource_metadata, dict)
                                else {}
                            )
                            resource_annotations = resource_metadata.get("annotations")
                            resource_annotations = (
                                resource_annotations
                                if isinstance(resource_annotations, dict)
                                else {}
                            )
                            resource_wave = resource_annotations.get(
                                SYNC_WAVE_ANNOTATION
                            )
                            try:
                                parsed_resource_wave = int(resource_wave)
                            except (TypeError, ValueError):
                                failures.append(
                                    report(
                                        resource_path,
                                        f"{name} local resource {resource.get('kind')} "
                                        f"{resource_metadata.get('name')} must declare an integer resource sync-wave",
                                        root,
                                    )
                                )
                                continue
                            if parsed_resource_wave == 0 and name != MOUSEION_APPLICATION_NAME:
                                failures.append(
                                    report(
                                        resource_path,
                                        f"{name} local resource {resource.get('kind')} "
                                        f"{resource_metadata.get('name')} sync-wave must not be 0 so it orders against chart resources",
                                        root,
                                    )
                                )
                            # Parent #4453: the web server is ready before NLP's
                            # model download finishes, so Mouseion's route applies
                            # in wave 0 with the chart instead of waiting behind
                            # NLP's health in a later wave.
                            if parsed_resource_wave != 0 and name == MOUSEION_APPLICATION_NAME:
                                failures.append(
                                    report(
                                        resource_path,
                                        f"{name} local resource {resource.get('kind')} "
                                        f"{resource_metadata.get('name')} sync-wave must be 0 "
                                        "so it applies with the chart and does not wait for NLP",
                                        root,
                                    )
                                )
    ordered_waves = [
        waves[item["name"]]
        for item in catalog["applications"]
        if isinstance(item, dict) and item.get("name") in waves
    ]
    if ordered_waves != sorted(ordered_waves) or len(set(waves.values())) != len(waves):
        failures.append(
            report(
                catalog_path,
                "catalog: lifecycle Application sync waves must be unique and ordered",
                root,
            )
        )
    projects = {
        document["metadata"]["name"]: document
        for path in yaml_files(root)
        for document in load_documents(path)
        if isinstance(document, dict)
        and document.get("kind") == "AppProject"
        and isinstance(document.get("metadata"), dict)
    }
    for path, application in applications:
        metadata = application.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
        spec = application.get("spec")
        if not isinstance(spec, dict):
            spec = {}
        name = metadata.get("name")
        expected_application = expected.get(name)
        if expected_application is None:
            continue
        project = projects.get(spec.get("project"))
        project_spec = project.get("spec", {}) if isinstance(project, dict) else {}
        if not isinstance(project_spec, dict):
            project_spec = {}
        destination = spec.get("destination")
        if not isinstance(destination, dict):
            destination = {}
        destinations = project_spec.get("destinations", [])
        if not isinstance(destinations, list):
            destinations = []
        if not any(
            isinstance(item, dict)
            and item.get("server") == destination.get("server")
            and item.get("namespace") == destination.get("namespace")
            for item in destinations
        ):
            failures.append(
                report(
                    path,
                    f"catalog: {name} targets a namespace outside its AppProject",
                    root,
                )
            )
        source_repos = project_spec.get("sourceRepos", [])
        if not isinstance(source_repos, list):
            source_repos = []
        source_urls: list[object] = []
        if "sources" in spec and isinstance(spec.get("sources"), list):
            source_urls.extend(
                item.get("repoURL")
                for item in spec["sources"]
                if isinstance(item, dict)
            )
        elif isinstance(spec.get("source"), dict):
            source_urls.append(spec["source"].get("repoURL"))
        for repo_url in source_urls:
            if repo_url not in source_repos:
                failures.append(
                    report(
                        path,
                        f"catalog: {name} uses a source outside its AppProject: {repo_url}",
                        root,
                    )
                )
    return failures


def _mouseion_project_failures(spec: dict) -> list[str]:
    failures: list[str] = []
    sources = spec.get("sourceRepos")
    if (
        not isinstance(sources, list)
        or len(sources) != len(MOUSEION_PROJECT_SOURCES)
        or not all(source in sources for source in MOUSEION_PROJECT_SOURCES)
    ):
        failures.append(
            "AppProject mouseion sourceRepos must be exactly the platform "
            "repository and the public Mouseion Helm repository"
        )
    if spec.get("destinations") != MOUSEION_PROJECT_DESTINATIONS:
        failures.append(
            "AppProject mouseion destinations must be exactly the in-cluster "
            "mouseion namespace"
        )
    allowed: dict[str, set[tuple[object, object]]] = {}
    for field in ("clusterResourceWhitelist", "namespaceResourceWhitelist"):
        entries = spec.get(field)
        allowed[field] = set()
        for item in entries if isinstance(entries, list) else []:
            if (
                isinstance(item, dict)
                and isinstance(item.get("group"), str)
                and isinstance(item.get("kind"), str)
            ):
                allowed[field].add((item["group"], item["kind"]))
            else:
                failures.append(f"AppProject mouseion {field} has a malformed entry")
    for field, permitted in (
        ("clusterResourceWhitelist", set()),
        ("namespaceResourceWhitelist", MOUSEION_PROJECT_KINDS),
    ):
        for group, kind in sorted(allowed[field] - permitted):
            failures.append(
                f"AppProject mouseion {field} must not allow {group}/{kind}"
            )
    if MOUSEION_PROJECT_KINDS - allowed["namespaceResourceWhitelist"]:
        failures.append(
            "AppProject mouseion namespaceResourceWhitelist must list exactly "
            "Service, Deployment, HTTPRoute and ExternalSecret"
        )
    return failures


def mouseion_project_failures(documents: Iterable[object]) -> list[str]:
    """Judge the `mouseion` AppProject among documents, as written or rendered."""
    projects = [
        document
        for document in documents
        if isinstance(document, dict)
        and document.get("kind") == "AppProject"
        and _workload_metadata(document).get("name") == "mouseion"
    ]
    if len(projects) != 1:
        return ["AppProject mouseion is not declared exactly once"]
    spec = projects[0].get("spec")
    return _mouseion_project_failures(spec if isinstance(spec, dict) else {})


def check_mouseion_project(root: Path = ROOT) -> list[str]:
    path = root / "clusters/homelab/bootstrap/projects.yaml"
    try:
        documents = load_documents(path)
    except ValueError as error:
        return [report(path, f"invalid YAML: {error}", root)]
    return [
        report(path, message, root)
        for message in mouseion_project_failures(documents)
    ]


def _mouseion_resources(root: Path) -> tuple[list[tuple[Path, dict]], list[str]]:
    """Every object in the Mouseion namespace or boundary, and unreadable files."""
    boundary = root / "components/mouseion-boundary"
    resources: list[tuple[Path, dict]] = []
    failures: list[str] = []
    for path in yaml_files(root):
        if path.name == "kustomization.yaml":
            continue
        try:
            documents = load_documents(path)
        except ValueError as error:
            failures.append(report(path, f"invalid YAML: {error}", root))
            continue
        resources.extend(
            (path, resource)
            for document in documents
            for resource in document_resources(document)
            # An object without a namespace lands in the Application's.
            if _workload_metadata(resource).get("namespace") == "mouseion"
            or boundary in path.parents
        )
    return resources, failures


def mouseion_route_document_failures(document: dict) -> list[str]:
    """The one Mouseion HTTPRoute: host, shared Gateway and web Service."""
    if document.get("kind") != "HTTPRoute":
        return []
    metadata = _workload_metadata(document)
    if metadata.get("namespace") != "mouseion":
        return []
    failures: list[str] = []
    if metadata.get("name") != MOUSEION_ROUTE_NAME:
        failures.append(
            f"HTTPRoute mouseion must be named {MOUSEION_ROUTE_NAME}"
        )
    if document.get("apiVersion") != "gateway.networking.k8s.io/v1":
        failures.append(
            "HTTPRoute mouseion must use gateway.networking.k8s.io/v1"
        )
    spec = _workload_spec(document)
    if spec.get("hostnames") != [MOUSEION_ROUTE_HOST]:
        failures.append(
            f"HTTPRoute mouseion must serve only {MOUSEION_ROUTE_HOST}"
        )
    expected_parent = {
        "group": "gateway.networking.k8s.io",
        "kind": "Gateway",
        "name": "shared",
        "namespace": "platform-gateway",
    }
    if spec.get("parentRefs") != [expected_parent]:
        failures.append(
            "HTTPRoute mouseion must reference Gateway platform-gateway/shared only"
        )
    expected_rules = [
        {
            "backendRefs": [
                {
                    "group": "",
                    "kind": "Service",
                    "name": MOUSEION_WEB_SERVICE,
                    "port": 8080,
                }
            ]
        }
    ]
    if spec.get("rules") != expected_rules:
        failures.append(
            "HTTPRoute mouseion must route all paths to Service mouseion/mouseion-web port 8080"
        )
    return failures


def check_mouseion_route(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    routes: list[tuple[Path, dict]] = []
    workload_path = (root / MOUSEION_WORKLOAD_PATH).resolve()
    for path in yaml_files(root):
        if path.name == "kustomization.yaml":
            continue
        try:
            documents = load_documents(path)
        except ValueError as error:
            failures.append(report(path, f"invalid YAML: {error}", root))
            continue
        for document in documents:
            if not isinstance(document, dict) or document.get("kind") != "HTTPRoute":
                continue
            metadata = _workload_metadata(document)
            if (
                metadata.get("namespace") == "mouseion"
                or path.resolve().is_relative_to(workload_path)
            ):
                routes.append((path, document))
    if len(routes) != 1:
        failures.append(
            report(
                root, "HTTPRoute mouseion must be declared exactly once", root
            )
        )
        return failures
    path, document = routes[0]
    if path.resolve().parent != workload_path:
        failures.append(
            report(
                path,
                f"HTTPRoute mouseion must be in {MOUSEION_WORKLOAD_PATH}",
                root,
            )
        )
    failures.extend(
        report(path, message, root)
        for message in mouseion_route_document_failures(document)
    )
    return failures


def check_mouseion_bindings(root: Path = ROOT) -> list[str]:
    """Mouseion's allowed connections, CA ConfigMap and host aliases."""
    boundary = root / "components/mouseion-boundary"
    policies: dict[object, list[tuple[Path, dict]]] = {}
    config_maps: list[tuple[Path, dict]] = []
    failures: list[str] = []
    resources, unreadable = _mouseion_resources(root)
    failures.extend(unreadable)
    for path, document in resources:
        metadata = _workload_metadata(document)
        kind = document.get("kind")
        is_policy = kind == "CiliumNetworkPolicy"
        is_ca = kind == "ConfigMap" and metadata.get("name") == MOUSEION_CA_CONFIG_MAP
        # Only the boundary Application reconciles these.
        if (is_policy or is_ca) and boundary not in path.parents:
            failures.append(
                report(
                    path,
                    f"{kind} mouseion/{metadata.get('name')} must be in "
                    "components/mouseion-boundary",
                    root,
                )
            )
        if is_policy:
            policies.setdefault(metadata.get("name"), []).append((path, document))
        elif is_ca:
            config_maps.append((path, document))
    for name, found in policies.items():
        path, document = found[0]
        label = f"CiliumNetworkPolicy mouseion/{name}"
        if name not in MOUSEION_POLICIES:
            failures.append(report(path, f"{label} is not allowed", root))
        elif (
            set(document) != {"apiVersion", "kind", "metadata", "spec"}
            or document.get("apiVersion") != "cilium.io/v2"
            or _workload_metadata(document).get("namespace") != "mouseion"
            or document.get("spec") != MOUSEION_POLICIES[name]
        ):
            failures.append(report(path, f"{label} differs from the allowed rules", root))
    for name in MOUSEION_POLICIES:
        if len(policies.get(name, [])) != 1:
            failures.append(
                report(
                    boundary,
                    f"CiliumNetworkPolicy mouseion/{name} must be declared exactly once",
                    root,
                )
            )
    if len(config_maps) != 1:
        failures.append(
            report(
                boundary,
                f"ConfigMap mouseion/{MOUSEION_CA_CONFIG_MAP} must be declared exactly once",
                root,
            )
        )
    else:
        path, document = config_maps[0]
        data = document.get("data")
        certificate = data.get("ca.crt") if isinstance(data, dict) else None
        if (
            document.get("apiVersion") != "v1"
            or not isinstance(data, dict)
            or set(data) != {"ca.crt"}
            or "binaryData" in document
            or not isinstance(certificate, str)
            or certificate.count("-----BEGIN CERTIFICATE-----") != 1
        ):
            failures.append(
                report(path, "ca.crt must be the only key and hold one certificate", root)
            )
    values_path = root / "workloads/mouseion/values.yaml"
    try:
        values = load_documents(values_path)
    except ValueError as error:
        return failures + [report(values_path, f"invalid YAML: {error}", root)]
    web = values[0].get("web") if values and isinstance(values[0], dict) else None
    web = web if isinstance(web, dict) else {}
    if web.get("hostAliases") != MOUSEION_HOST_ALIASES:
        failures.append(
            report(
                values_path,
                "web.hostAliases must map 192.168.0.15 to postgres.infra.justinhayes.me "
                "and 192.168.0.16 to s3.infra.justinhayes.me",
                root,
            )
        )
    if web.get("caConfigMapName") != MOUSEION_CA_CONFIG_MAP:
        failures.append(
            report(
                values_path,
                f"web.caConfigMapName must be {MOUSEION_CA_CONFIG_MAP}",
                root,
            )
        )
    return failures


def check_mouseion_inputs(root: Path = ROOT) -> list[str]:
    """Mouseion's two cache claims and three ExternalSecrets, and nothing else."""
    boundary = root / "components/mouseion-boundary"
    failures: list[str] = []
    inputs: list[dict] = []
    resources, unreadable = _mouseion_resources(root)
    failures.extend(unreadable)
    for path, resource in resources:
        metadata = _workload_metadata(resource)
        kind = resource.get("kind")
        if kind not in MOUSEION_INPUT_KINDS:
            continue
        inputs.append(resource)
        if boundary not in path.parents:
            failures.append(
                report(
                    path,
                    f"{kind} mouseion/{metadata.get('name')} must be in "
                    "components/mouseion-boundary",
                    root,
                )
            )
        message = _mouseion_input_message(resource)
        if message is not None:
            failures.append(report(path, message, root))
    failures.extend(
        report(boundary, message, root)
        for message in _missing_mouseion_inputs(inputs)
    )
    return failures


def _mapping(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _quantity(value: object) -> Decimal | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = str(value)
    match = QUANTITY.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    return Decimal(match[1]) * QUANTITY_SCALE[match[2]]


def _quantities(resources: object, label: str, failures: list[str]) -> dict:
    parsed: dict[str, Decimal] = {}
    for name, value in _mapping(resources).items():
        quantity = _quantity(value)
        if quantity is None:
            failures.append(f"{label} {name} is not a quantity")
        else:
            parsed[name] = quantity
    return parsed


def _container_resources(
    container: dict, limit_range: dict, label: str, failures: list[str]
) -> dict[str, dict[str, Decimal]]:
    """Requests and limits as admission would leave them (WORKLOAD-06)."""
    resources = _mapping(container.get("resources"))
    requests = _quantities(resources.get("requests"), label, failures)
    limits = _quantities(resources.get("limits"), label, failures)
    # The API server copies a lone limit into the request before LimitRange.
    requests = {**limits, **requests}
    defaults = _quantities(limit_range.get("defaultRequest"), label, failures)
    requests = {**defaults, **requests}
    limits = {
        **_quantities(limit_range.get("default"), label, failures),
        **limits,
    }
    maxima = _quantities(limit_range.get("max"), label, failures)
    for name, maximum in maxima.items():
        if max(requests.get(name, 0), limits.get(name, 0)) > maximum:
            failures.append(f"{label} {name} exceeds the LimitRange maximum")
    for name, request in requests.items():
        if name in limits and request > limits[name]:
            failures.append(f"{label} {name} request exceeds its limit")
    return {"requests": requests, "limits": limits}


def _containers(pod_spec: dict, field: str) -> list[dict]:
    containers = pod_spec.get(field)
    return [item for item in containers or [] if isinstance(item, dict)]


def _unmodelled_shapes(document: dict, pod_spec: dict) -> list[str]:
    """Shapes whose quota use the sum in `mouseion_quota_failures` would miss."""
    shapes = []
    if document.get("kind") != "Deployment":
        shapes.append(f"kind {document.get('kind')}")
    # A rolling update's surge Pods also count against the quota.
    if _mapping(_workload_spec(document).get("strategy")).get("type") != "Recreate":
        shapes.append("a strategy other than Recreate")
    for field in (
        "resources",
        "overhead",
        "runtimeClassName",
        "resourceClaims",
        "ephemeralContainers",
    ):
        if field in pod_spec:
            shapes.append(f"Pod-level {field}")
    for field in ("containers", "initContainers"):
        for container in _containers(pod_spec, field):
            if "restartPolicy" in container or "restartPolicyRules" in container:
                shapes.append(f"restartable container {container.get('name')}")
            if "claims" in _mapping(container.get("resources")):
                shapes.append(f"resource claims of container {container.get('name')}")
    # A generic ephemeral volume creates a claim.
    if any("ephemeral" in volume for volume in _containers(pod_spec, "volumes")):
        shapes.append("an ephemeral volume")
    return shapes


def mouseion_quota_failures(
    documents: list[dict], boundary: list[dict]
) -> list[str]:
    """Whether the chart's Pods and objects fit the Mouseion namespace."""
    failures: list[str] = []
    quota: dict = {}
    limit_range: dict = {}
    for document in boundary:
        if document.get("kind") == "ResourceQuota":
            quota = _mapping(_workload_spec(document).get("hard"))
        elif document.get("kind") == "LimitRange":
            limits = _workload_spec(document).get("limits")
            limit_range = next(
                (
                    item
                    for item in limits or []
                    if isinstance(item, dict) and item.get("type") == "Container"
                ),
                {},
            )
    if not quota or not limit_range:
        return ["Mouseion's ResourceQuota and LimitRange must be declared"]
    usage: dict[str, Decimal] = {}

    def add(name: str, amount: Decimal | int) -> None:
        usage[name] = usage.get(name, Decimal(0)) + amount

    for document in documents:
        pod_spec = _workload_pod_spec(document)
        if pod_spec is None:
            continue
        name = _workload_metadata(document).get("name")
        failures.extend(
            f"{document.get('kind')} {name} uses {shape}, "
            "which the quota check does not model"
            for shape in _unmodelled_shapes(document, pod_spec)
        )
        replicas = _workload_spec(document).get("replicas", 1)
        if not isinstance(replicas, int):
            failures.append(f"Deployment {name} replicas must be an integer")
            continue
        add("pods", replicas)
        stages = {
            field: [
                _container_resources(
                    container,
                    limit_range,
                    f"Deployment {name} container {container.get('name')}",
                    failures,
                )
                for container in _containers(pod_spec, field)
            ]
            for field in ("containers", "initContainers")
        }
        for side in ("requests", "limits"):
            running = stages["containers"]
            starting = stages["initContainers"]
            names = {key for item in running + starting for key in item[side]}
            for resource in names:
                total = sum(item[side].get(resource, 0) for item in running)
                largest = max(
                    (item[side].get(resource, 0) for item in starting), default=0
                )
                add(f"{side}.{resource}", max(total, largest) * replicas)
    object_keys = {
        "Service": "services",
        "ConfigMap": "configmaps",
        "Secret": "secrets",
        # An ExternalSecret creates one Secret.
        "ExternalSecret": "secrets",
        "Job": "count/jobs.batch",
        "PersistentVolumeClaim": "persistentvolumeclaims",
    }
    for document in documents + boundary:
        kind = document.get("kind")
        if kind in object_keys:
            add(object_keys[kind], 1)
        if kind == "PersistentVolumeClaim":
            requests = _mapping(
                _mapping(_workload_spec(document).get("resources")).get("requests")
            )
            add("requests.storage", _quantity(requests.get("storage")) or 0)
    for name, used in sorted(usage.items()):
        if name not in quota:
            continue
        hard = _quantity(quota[name])
        if hard is None or used > hard:
            failures.append(f"Mouseion {name} exceeds ResourceQuota mouseion")
    return failures


def _boundary_documents(root: Path) -> list[dict]:
    return [
        resource
        for path in sorted((root / "components/mouseion-boundary").glob("*.yaml"))
        if path.name != "kustomization.yaml"
        for document in load_documents(path)
        for resource in document_resources(document)
    ]


def load_mouseion_release(root: Path = ROOT) -> tuple[dict, list[str]]:
    """The pinned release and why it is not acceptable."""
    path = root / "workloads/mouseion/release.yaml"
    try:
        documents = load_documents(path)
    except ValueError as error:
        return {}, [report(path, f"invalid YAML: {error}", root)]
    release = documents[0] if len(documents) == 1 else None
    if (
        not isinstance(release, dict)
        or set(release) != set(MOUSEION_RELEASE_FIELDS)
        or any(
            fields
            and (
                not isinstance(release.get(name), dict)
                or set(release[name]) != fields
            )
            for name, fields in MOUSEION_RELEASE_FIELDS.items()
        )
    ):
        return {}, [
            report(
                path,
                "must hold exactly follow, chart, web, nlp and dictionary with the "
                "required fields and values",
                root,
            )
        ]
    failures = []
    if (
        not isinstance(release.get("follow"), str)
        or release["follow"] not in MOUSEION_FOLLOW_VALUES
    ):
        failures.append(report(path, "follow must be main or hold", root))
    for name, entry in release.items():
        if name == "follow":
            continue
        if not SHA256_DIGEST.fullmatch(str(entry["digest"])):
            failures.append(report(path, f"{name}.digest must be a sha256 digest", root))
    if not EXACT_CHART_VERSION.match(str(release["chart"]["version"])):
        failures.append(report(path, "chart.version must be exact", root))
    if not _non_empty_string(release["dictionary"]["version"]):
        failures.append(report(path, "dictionary.version must be set", root))
    return release, failures


def _mouseion_nlp_memory_failures(values: dict) -> list[str]:
    """The NLP memory request and limit, shared by both NLP containers."""
    failures = []
    for field, expected in (
        ("nlp.resources.requests.memory", MOUSEION_NLP_MEMORY_REQUEST),
        ("nlp.resources.limits.memory", MOUSEION_NLP_MEMORY_LIMIT),
    ):
        quantity = _quantity(nested_value(values, field))
        maximum = _quantity(expected)
        if quantity is None:
            failures.append(f"{field} must be a quantity")
        elif quantity > maximum:
            failures.append(f"{field} must not exceed {expected}")
        elif quantity != maximum:
            failures.append(f"{field} must be {expected}")
    return failures


def check_mouseion_release(root: Path = ROOT) -> list[str]:
    """The release pins, the values that use them and their quota fit.

    Offline: the chart's two Deployments and two Services are modelled from the
    values. `render_sources.py` applies `mouseion_chart_failures` to the chart.
    """
    release, failures = load_mouseion_release(root)
    if not release:
        return failures
    path = root / "workloads/mouseion/values.yaml"
    try:
        documents = load_documents(path)
    except ValueError as error:
        return failures + [report(path, f"invalid YAML: {error}", root)]
    values = _mapping(documents[0] if documents else None)
    messages = []
    for name in ("web", "nlp"):
        section = values.get(name)
        if isinstance(section, dict) and "image" in section:
            messages.append(
                f"{name}.image must not be set; the published chart supplies it"
            )
    expected = {"digest": release["dictionary"]["digest"]}
    if nested_value(values, "dictionary.image") != expected:
        messages.append(
            "dictionary.image must be exactly the digest that release.yaml pins"
        )
    for field, expected in MOUSEION_VALUE_REFERENCES.items():
        actual = nested_value(values, field)
        if type(actual) is not type(expected) or actual != expected:
            shown = str(expected).lower() if expected is False else expected
            messages.append(f"{field} must be {shown}")
    messages.extend(_mouseion_nlp_memory_failures(values))
    nlp = {
        "name": "nlp",
        "resources": nested_value(values, "nlp.resources"),
    }
    chart = [
        {"kind": "Deployment", "metadata": {"name": "web"}, "spec": {
            "strategy": {"type": "Recreate"},
            "template": {"spec": {"containers": [{"name": "web"}]}},
        }},
        {"kind": "Deployment", "metadata": {"name": "nlp"}, "spec": {
            "strategy": {"type": "Recreate"},
            "template": {"spec": {"initContainers": [nlp], "containers": [nlp]}},
        }},
        {"kind": "Service"},
        {"kind": "Service"},
    ]
    messages.extend(mouseion_quota_failures(chart, _boundary_documents(root)))
    return failures + [report(path, message, root) for message in messages]


def _has_key(value: object, key: str) -> bool:
    if isinstance(value, dict):
        return key in value or any(_has_key(item, key) for item in value.values())
    if isinstance(value, list):
        return any(_has_key(item, key) for item in value)
    return False


def _probe_hosts(container: dict) -> list[object]:
    lifecycle = _mapping(container.get("lifecycle"))
    handlers = [
        container.get(field)
        for field in ("livenessProbe", "readinessProbe", "startupProbe")
    ] + [lifecycle.get(field) for field in ("postStart", "preStop")]
    return [
        host
        for handler in handlers
        for action in ("httpGet", "tcpSocket")
        if (host := _mapping(_mapping(handler).get(action)).get("host"))
    ]


def _security_context_failures(security: dict, label: str) -> list[str]:
    """Restricted rules that apply alike to a Pod's and a container's context."""
    failures: list[str] = []
    if security.get("runAsUser") == 0:
        failures.append(f"{label} must not run as user 0")
    seccomp = security.get("seccompProfile")
    if seccomp is not None and _mapping(seccomp).get("type") != MOUSEION_SECCOMP_TYPE:
        failures.append(f"{label} seccompProfile must be {MOUSEION_SECCOMP_TYPE}")
    apparmor = security.get("appArmorProfile")
    if apparmor is not None and _mapping(apparmor).get("type") not in (
        None,
        "RuntimeDefault",
        "Localhost",
    ):
        failures.append(f"{label} must keep a restricted AppArmor profile")
    selinux = _mapping(security.get("seLinuxOptions"))
    if selinux.get("type") not in SELINUX_TYPES:
        failures.append(f"{label} must not set SELinux type {selinux.get('type')}")
    if selinux.get("user") or selinux.get("role"):
        failures.append(f"{label} must not set an SELinux user or role")
    if _mapping(security.get("windowsOptions")).get("hostProcess"):
        failures.append(f"{label} must not set hostProcess")
    return failures


def _restricted_failures(pod_spec: dict, metadata: dict, label: str) -> list[str]:
    """The Restricted profile, tightened by what ADR 0210 section 2 fixes."""
    failures: list[str] = []
    if pod_spec.get("serviceAccountName") != "mouseion":
        failures.append(f"{label} must use ServiceAccount mouseion")
    if pod_spec.get("automountServiceAccountToken") is not False:
        failures.append(f"{label} must disable service account token automount")
    for field in ("hostNetwork", "hostPID", "hostIPC"):
        if pod_spec.get(field) not in (None, False):
            failures.append(f"{label} must not set {field}")
    for key, value in _mapping(metadata.get("annotations")).items():
        if str(key).startswith(APPARMOR_ANNOTATION) and not (
            value == "runtime/default" or str(value).startswith("localhost/")
        ):
            failures.append(f"{label} must keep a restricted AppArmor profile")
    pod_security = _mapping(pod_spec.get("securityContext"))
    if pod_security.get("runAsNonRoot") is not True:
        failures.append(f"{label} must set runAsNonRoot: true")
    if pod_security.get("seccompProfile") is None:
        failures.append(f"{label} seccompProfile must be {MOUSEION_SECCOMP_TYPE}")
    failures.extend(_security_context_failures(pod_security, label))
    for sysctl in _containers(pod_security, "sysctls"):
        if sysctl.get("name") not in SAFE_SYSCTLS:
            failures.append(f"{label} must not set sysctl {sysctl.get('name')}")
    for volume in _containers(pod_spec, "volumes"):
        name = f"{label} volume {volume.get('name')}"
        if set(volume) - {"name"} - RESTRICTED_VOLUME_TYPES:
            failures.append(f"{name} is not restricted")
        for source in _containers(_mapping(volume.get("projected")), "sources"):
            for kind in sorted(set(source) - PROJECTED_SOURCE_TYPES):
                failures.append(f"{name} must not project {kind}")
    for container in (
        _containers(pod_spec, "initContainers")
        + _containers(pod_spec, "containers")
        + _containers(pod_spec, "ephemeralContainers")
    ):
        name = f"{label} container {container.get('name')}"
        security = _mapping(container.get("securityContext"))
        capabilities = _mapping(security.get("capabilities"))
        failures.extend(_security_context_failures(security, name))
        if security.get("privileged") not in (None, False):
            failures.append(f"{name} must not run privileged")
        if security.get("allowPrivilegeEscalation") is not False:
            failures.append(f"{name} must disable privilege escalation")
        # ADR 0210 section 2: the chart fixes this for every container.
        if security.get("readOnlyRootFilesystem") is not True:
            failures.append(f"{name} must use a read-only root filesystem")
        if "ALL" not in (capabilities.get("drop") or []) or capabilities.get("add"):
            failures.append(f"{name} must drop ALL capabilities and add none")
        if security.get("runAsNonRoot") is False:
            failures.append(f"{name} must not unset runAsNonRoot")
        if security.get("procMount") not in (None, "Default"):
            failures.append(f"{name} must keep the default procMount")
        if any(port.get("hostPort") for port in _containers(container, "ports")):
            failures.append(f"{name} must not bind host ports")
        if _probe_hosts(container):
            failures.append(f"{name} must not set a probe or lifecycle hook host")
    return failures


def _single_container(pod_spec: dict, field: str = "containers") -> dict:
    containers = _containers(pod_spec, field)
    return containers[0] if len(containers) == 1 else {}


def _container_environment(container: dict) -> dict[object, dict]:
    return {item.get("name"): item for item in _containers(container, "env")}


def _environment_value(environment: dict[object, dict], name: str) -> object:
    return _mapping(environment.get(name)).get("value")


def _data_service_failures(pod_spec: dict, label: str) -> list[str]:
    """The web Pod reaches the data services by verified name and CA (READY-06)."""
    failures: list[str] = []
    if pod_spec.get("hostAliases") != MOUSEION_HOST_ALIASES:
        failures.append(f"{label} hostAliases must map the data service names")
    web = _single_container(pod_spec)
    environment = _container_environment(web)
    certificate = f"{MOUSEION_CA_DIRECTORY}/ca.crt"
    database = urlsplit(
        str(_environment_value(environment, "MOUSEION_DATABASE_URL"))
    )
    host = MOUSEION_VALUE_REFERENCES["web.database.host"]
    if (
        database.netloc.rpartition("@")[2] != f"{host}:5432"
        or parse_qs(database.query).get("sslmode") != ["verify-full"]
        or parse_qs(database.query).get("sslrootcert") != [certificate]
    ):
        failures.append(f"{label} MOUSEION_DATABASE_URL must verify {host}")
    endpoint = MOUSEION_VALUE_REFERENCES["web.objectStore.endpoint"]
    if _environment_value(environment, "MOUSEION_S3_ENDPOINT") != endpoint:
        failures.append(f"{label} MOUSEION_S3_ENDPOINT must be {endpoint}")
    if _environment_value(environment, "AWS_CA_BUNDLE") != certificate:
        failures.append(f"{label} AWS_CA_BUNDLE must be {certificate}")
    volumes = {
        volume.get("name")
        for volume in _containers(pod_spec, "volumes")
        if _mapping(volume.get("configMap")).get("name") == MOUSEION_CA_CONFIG_MAP
    }
    if not any(
        mount.get("name") in volumes
        and mount.get("mountPath") == MOUSEION_CA_DIRECTORY
        for mount in _containers(web, "volumeMounts")
    ):
        failures.append(
            f"{label} must mount ConfigMap {MOUSEION_CA_CONFIG_MAP} at "
            f"{MOUSEION_CA_DIRECTORY}"
        )
    return failures


def _llm_failures(pod_spec: dict, label: str) -> list[str]:
    """The web Pod turns LLM features on with the boundary's key (ADR 0210 section 3)."""
    failures: list[str] = []
    web = _single_container(pod_spec)
    environment = _container_environment(web)
    if _mapping(environment.get("MOUSEION_LLM_ENABLED")).get("value") != "true":
        failures.append(f"{label} MOUSEION_LLM_ENABLED must be true")
    secret = MOUSEION_VALUE_REFERENCES["web.llm.apiKeySecretName"]
    key = MOUSEION_VALUE_REFERENCES["web.llm.apiKeySecretKey"]
    reference = _mapping(
        _mapping(_mapping(environment.get("MOUSEION_LLM_API_KEY")).get("valueFrom"))
        .get("secretKeyRef")
    )
    if reference.get("name") != secret or reference.get("key") != key:
        # Constant text: CodeQL treats values looked up by a secret-like name as
        # sensitive, and these messages are printed.
        failures.append(
            f"{label} MOUSEION_LLM_API_KEY must come from Secret mouseion-llm "
            "key api-key"
        )
    return failures


def _dictionary_mount_failures(
    pod_spec: dict, web: dict, label: str, expected_reference: str
) -> list[str]:
    """The web container mounts the pinned dictionary image read-only."""
    dictionary_volumes = [
        volume
        for volume in _containers(pod_spec, "volumes")
        if _mapping(volume.get("image")).get("reference") == expected_reference
    ]
    if not dictionary_volumes:
        return [f"{label} does not use the pinned dictionary image"]
    failures: list[str] = []
    mounts = _containers(web, "volumeMounts")
    for volume in dictionary_volumes:
        name = volume.get("name")
        if not _non_empty_string(name):
            failures.append(f"{label} dictionary image volume must have a name")
            continue
        if not any(
            mount.get("name") == name
            and mount.get("readOnly") is True
            and _non_empty_string(mount.get("mountPath"))
            for mount in mounts
        ):
            failures.append(
                f"{label} must mount its dictionary image volume read-only "
                "at a non-empty mountPath"
            )
    return failures


def _mouseion_nlp_container_memory_failures(
    container: dict, label: str
) -> list[str]:
    resources = _mapping(container.get("resources"))
    failures: list[str] = []
    for side, expected in (
        ("requests", MOUSEION_NLP_MEMORY_REQUEST),
        ("limits", MOUSEION_NLP_MEMORY_LIMIT),
    ):
        quantity = _quantity(_mapping(resources.get(side)).get("memory"))
        maximum = _quantity(expected)
        if quantity is None:
            failures.append(f"{label} {side}.memory must be a quantity")
        elif quantity > maximum:
            failures.append(f"{label} {side}.memory must not exceed {expected}")
        elif quantity != maximum:
            failures.append(f"{label} {side}.memory must be {expected}")
    return failures


def mouseion_chart_failures(
    documents: Iterable[object], root: Path = ROOT
) -> list[str]:
    """Judge the pinned chart as rendered with Mouseion's values.

    Only Deployments and Services, the namespace's limits, restricted settings,
    verified data service connections, LLM features with the boundary's key and
    digest-only images with no pull secret.
    """
    release, failures = load_mouseion_release(root)
    if not release:
        return failures
    resources = [
        resource
        for document in documents
        for resource in document_resources(document)
    ]
    images = {
        name: f"{MOUSEION_IMAGE_REPOSITORY}/{name}@{release[name]['digest']}"
        for name in ("web", "nlp", "dictionary")
    }
    used: set[str] = set()
    deployment_components = {"web": 0, "nlp": 0}
    for document in resources:
        kind = document.get("kind")
        name = _workload_metadata(document).get("name")
        label = f"{kind} {name}"
        api_version = str(document.get("apiVersion"))
        group = api_version.rpartition("/")[0]
        if (group, kind) not in MOUSEION_CHART_KINDS:
            failures.append(f"the chart must not supply {group}/{kind} {name}")
        if _workload_metadata(document).get("namespace") not in (None, "mouseion"):
            failures.append(f"{label} must stay in namespace mouseion")
        if _has_key(document, "imagePullSecrets"):
            failures.append(f"{label} must not set imagePullSecrets")
        template = _mapping(_workload_spec(document).get("template"))
        metadata = _mapping(template.get("metadata"))
        labels = _mapping(metadata.get("labels"))
        component = labels.get("app.kubernetes.io/component")
        if kind == "Deployment":
            if component not in deployment_components:
                failures.append(
                    f"{label} must set app.kubernetes.io/component to web or nlp"
                )
            else:
                deployment_components[component] += 1
        pod_spec = _workload_pod_spec(document)
        if pod_spec is None:
            continue
        failures.extend(_restricted_failures(pod_spec, metadata, label))
        if component == "web":
            failures.extend(_data_service_failures(pod_spec, label))
            failures.extend(_llm_failures(pod_spec, label))
        container_references = [
            str(container.get("image"))
            for field in ("initContainers", "containers")
            for container in _containers(pod_spec, field)
        ]
        volume_references = [
            str(_mapping(volume.get("image")).get("reference"))
            for volume in _containers(pod_spec, "volumes")
            if "image" in volume
        ]
        for reference in container_references + volume_references:
            if not PINNED_IMAGE_DIGEST.search(reference):
                failures.append(f"{label} image {reference} must be pinned by digest")
            elif reference not in images.values():
                failures.append(
                    f"{label} image {reference} differs from release.yaml"
                )
            used.add(reference)
        if component in ("web", "nlp"):
            expected = images[component]
            for reference in container_references:
                if reference != expected:
                    failures.append(
                        f"{label} container image {reference} must be the pinned "
                        f"{component} image"
                    )
            if component == "web":
                web = _single_container(pod_spec)
                for reference in volume_references:
                    if reference != images["dictionary"]:
                        failures.append(
                            f"{label} image volume {reference} must be the pinned "
                            "dictionary image"
                        )
                failures.extend(
                    _dictionary_mount_failures(
                        pod_spec, web, label, images["dictionary"]
                    )
                )
            else:
                init_containers = _containers(pod_spec, "initContainers")
                serving_containers = _containers(pod_spec, "containers")
                if not init_containers:
                    failures.append(
                        f"{label} must declare an NLP init container"
                    )
                if not serving_containers:
                    failures.append(
                        f"{label} must declare an NLP serving container"
                    )
                for container in init_containers + serving_containers:
                    failures.extend(
                        _mouseion_nlp_container_memory_failures(
                            container,
                            f"{label} container {container.get('name')}",
                        )
                    )
    for name, image in images.items():
        if image not in used:
            failures.append(f"the chart does not use the pinned {name} image")
    for component in ("web", "nlp"):
        if deployment_components[component] != 1:
            failures.append(
                f"the chart must supply exactly one {component} Deployment"
            )
    failures.extend(mouseion_quota_failures(resources, _boundary_documents(root)))
    return failures


def _run_git(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, check=False
    )


def _parse_updater_file(path: str, content: str) -> object:
    if path.endswith(".json"):
        return json.loads(content)
    return yaml.safe_load(content)


def _drop_key(container: object, key: str) -> None:
    if isinstance(container, dict):
        container.pop(key, None)


def _normalize_updater_file(path: str, document: object) -> None:
    if not isinstance(document, dict):
        return
    if path == "clusters/homelab/applications/mouseion.yaml":
        spec = document.get("spec")
        if not isinstance(spec, dict):
            return
        sources = spec.get("sources")
        candidates = sources if isinstance(sources, list) else [spec.get("source")]
        for source in candidates:
            if isinstance(source, dict) and source.get("repoURL") == MOUSEION_CHART_URL:
                source.pop("targetRevision", None)
        return
    if path == "validation/catalog.json":
        applications = document.get("applications")
        if not isinstance(applications, list):
            return
        for application in applications:
            if (
                isinstance(application, dict)
                and application.get("name") == MOUSEION_APPLICATION_NAME
            ):
                _drop_key(application.get("chart"), "version")
        return
    if path == "workloads/mouseion/release.yaml":
        for section, key in (
            ("chart", "version"),
            ("chart", "digest"),
            ("web", "digest"),
            ("nlp", "digest"),
        ):
            _drop_key(document.get(section), key)


def _difference(old: object, new: object, path: str = "") -> str | None:
    if type(old) is not type(new):
        return path or "<document>"
    if isinstance(old, dict):
        for key in sorted(set(old) | set(new), key=str):
            sub = f"{path}.{key}" if path else str(key)
            if key not in old or key not in new:
                return sub
            difference = _difference(old[key], new[key], sub)
            if difference is not None:
                return difference
        return None
    if isinstance(old, list):
        if len(old) != len(new):
            return f"{path} (length)" if path else "list length"
        for index, (old_item, new_item) in enumerate(zip(old, new)):
            sub = f"{path}[{index}]"
            difference = _difference(old_item, new_item, sub)
            if difference is not None:
                return difference
        return None
    if old != new:
        return path or "<document>"
    return None


def _updater_raw_changes(
    repo: Path, base: str
) -> tuple[list[tuple[str, str, str, str]], str | None]:
    diff = _run_git(
        repo, "diff", "--raw", "--no-renames", "-z", base, "HEAD", "--"
    )
    if diff.returncode != 0:
        detail = diff.stderr.decode("utf-8", "replace").strip()
        return [], f"updater-diff: cannot compare {base} with HEAD: {detail}"
    tokens = diff.stdout.split(b"\0")
    if tokens and tokens[-1] == b"":
        tokens.pop()
    if len(tokens) % 2:
        return [], "updater-diff: cannot parse git raw diff output"
    changes: list[tuple[str, str, str, str]] = []
    for index in range(0, len(tokens), 2):
        header = tokens[index].decode("utf-8", "replace")
        path = tokens[index + 1].decode("utf-8", "replace")
        fields = header.split(" ")
        if (
            len(fields) != 5
            or not fields[0].startswith(":")
            or len(fields[0]) != 7
            or not fields[4]
        ):
            return [], f"updater-diff: cannot parse git raw diff output: {header}"
        changes.append((path, fields[0][1:], fields[1], fields[4]))
    return changes, None


def check_updater_diff(base: str, root: Path | None = None) -> list[str]:
    """Refuse updater changes outside the six Mouseion pin values.

    Compares the committed tree at ``base`` with ``HEAD`` and ignores only the
    allowed pin fields when parsing the three permitted files. Comments are
    ignored by YAML parsing, so a comment-only change in an allowed file passes.
    """
    repo = root if root is not None else Path.cwd()
    changes, error = _updater_raw_changes(repo, base)
    if error is not None:
        return [error]
    failures: list[str] = []
    changed = {path for path, _, _, _ in changes}
    for path in sorted(changed):
        if path not in UPDATER_PIN_PATHS:
            failures.append(
                f"{path}: updater may change only the pin values in "
                + ", ".join(sorted(UPDATER_PIN_PATHS))
            )
    statuses: dict[str, str] = {}
    for path, old_mode, new_mode, status in changes:
        statuses[path] = status
        if status.startswith("D"):
            failures.append(
                f"{path}: missing from HEAD version (updater may not delete files)"
            )
        elif status.startswith("A"):
            failures.append(f"{path}: updater may not add files")
        elif old_mode != new_mode:
            failures.append(
                f"{path}: updater may not change file mode or type "
                f"({old_mode} -> {new_mode})"
            )
        elif status != "M":
            failures.append(
                f"{path}: updater may not make git change {status}"
            )
    for path in sorted(UPDATER_PIN_PATHS & changed):
        if statuses[path].startswith(("A", "D")):
            continue
        contents: dict[str, str] = {}
        for label, revision in (("base", base), ("HEAD", "HEAD")):
            shown = _run_git(repo, "show", f"{revision}:{path}")
            if shown.returncode != 0:
                detail = shown.stderr.decode("utf-8", "replace").strip()
                failures.append(
                    f"{path}: missing from {label} version ({detail})"
                )
                break
            try:
                contents[label] = shown.stdout.decode("utf-8")
            except UnicodeDecodeError as error:
                failures.append(f"{path}: {label} version is not UTF-8: {error}")
                break
        else:
            try:
                old = _parse_updater_file(path, contents["base"])
                new = _parse_updater_file(path, contents["HEAD"])
            except (ValueError, yaml.YAMLError) as error:
                failures.append(f"{path}: invalid YAML/JSON: {error}")
                continue
            _normalize_updater_file(path, old)
            _normalize_updater_file(path, new)
            difference = _difference(old, new)
            if difference is not None:
                failures.append(
                    f"{path}: updater may change only the pin values "
                    f"({difference} differs)"
                )
    return failures


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "check",
        choices=(
            "all",
            "secrets",
            "identifiers",
            "immutable",
            "catalog",
            "event-text",
            "updater-diff",
        ),
    )
    parser.add_argument("path", nargs="?")
    args = parser.parse_args()
    if args.check == "secrets":
        failures = check_secrets()
    elif args.check == "identifiers":
        failures = check_identifiers()
    elif args.check == "event-text":
        if not args.path:
            parser.error("event-text requires a GitHub event file path")
        failures = check_event_text(Path(args.path))
    elif args.check == "immutable":
        failures = check_immutable_references()
    elif args.check == "catalog":
        failures = (
            check_yaml_documents()
            + check_schema_policy()
            + check_secret_policy()
            + check_readonly_access()
            + check_certificate_policy()
            + check_signer_approval()
            + check_kubelet_tls_policy()
            + check_default_storage_class()
            + check_tailscale_policy()
            + check_service_policy()
            + check_gateway_policy()
            + check_workload_policy()
            + check_catalog_paths()
            + check_ownership()
            + check_kustomizations()
            + check_prune_confirmation()
            + check_argo_graph()
            + check_mouseion_project()
            + check_mouseion_bindings()
            + check_mouseion_inputs()
            + check_mouseion_route()
            + check_mouseion_release()
        )
    elif args.check == "updater-diff":
        if not args.path:
            parser.error("updater-diff requires a base revision")
        failures = check_updater_diff(args.path)
    else:
        failures = (
            check_secrets()
            + check_identifiers()
            + check_immutable_references()
            + check_yaml_documents()
            + check_schema_policy()
            + check_secret_policy()
            + check_readonly_access()
            + check_certificate_policy()
            + check_signer_approval()
            + check_kubelet_tls_policy()
            + check_default_storage_class()
            + check_tailscale_policy()
            + check_service_policy()
            + check_gateway_policy()
            + check_workload_policy()
            + check_catalog_paths()
            + check_ownership()
            + check_kustomizations()
            + check_prune_confirmation()
            + check_argo_graph()
            + check_mouseion_project()
            + check_mouseion_bindings()
            + check_mouseion_inputs()
            + check_mouseion_route()
            + check_mouseion_release()
        )
    for failure in failures:
        print(f"ERROR: {failure}", file=sys.stderr)
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
