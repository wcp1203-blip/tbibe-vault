"""The Kubernetes manifests, as kustomize renders them from what
`cluster.py` generates: what is deployed with and without the simulated OAuth
provider, for different numbers of key authorities, and how every workload
runs."""

from __future__ import annotations

import importlib.util
import ipaddress
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

_K8S = Path(__file__).resolve().parent.parent / "deploy" / "k8s"
_REGISTRY = "ghcr.io/wcp1203-blip/tbibe-vault"

pytestmark = pytest.mark.skipif(shutil.which("kubectl") is None, reason="needs kubectl")

_spec = importlib.util.spec_from_file_location("cluster", _K8S / "cluster.py")
cluster = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cluster)


def _render(path: Path) -> list[dict]:
    out = subprocess.run(
        ["kubectl", "kustomize", str(path)], capture_output=True, check=True, text=True
    ).stdout
    return [doc for doc in yaml.safe_load_all(out) if doc]


@pytest.fixture(scope="module")
def render(tmp_path_factory):
    """Render what `cluster.py up` applies for `n` authorities, with or
    without the simulated provider."""
    rendered = {}

    def render(n: int, fake_oauth: bool) -> list[dict]:
        if (n, fake_oauth) not in rendered:
            out = tmp_path_factory.mktemp(f"generated-{n}-{fake_oauth}")
            rendered[n, fake_oauth] = _render(cluster.write_manifests(out, n, fake_oauth))
        return rendered[n, fake_oauth]

    return render


@pytest.fixture(scope="module")
def base(render):
    return render(3, False)


@pytest.fixture(scope="module")
def fake_oauth(render):
    return render(3, True)


def _authorities(n: int) -> list[str]:
    return [f"authority-{i}" for i in range(1, n + 1)]


def _names(docs: list[dict]) -> set[tuple[str, str]]:
    return {(d["kind"], d["metadata"]["name"]) for d in docs}


def _workloads(docs: list[dict]) -> list[dict]:
    return [d for d in docs if d["kind"] in ("Deployment", "StatefulSet")]


def test_base_has_no_trace_of_the_simulated_provider(base):
    assert "fake-github" not in yaml.safe_dump_all(base)


def test_the_overlay_only_adds_the_simulated_provider(base, fake_oauth):
    assert _names(fake_oauth) - _names(base) == {
        ("Deployment", "fake-github"),
        ("Service", "fake-github"),
        ("NetworkPolicy", "auth-to-fake-github"),
        ("NetworkPolicy", "auth-egress-fake-github"),
        ("NetworkPolicy", "gateway-to-fake-github"),
        ("HTTPRoute", "fake-github"),
    }
    assert _names(base) <= _names(fake_oauth)


@pytest.mark.parametrize("n", [3, 5])
def test_services_and_replicas(n, render):
    docs = render(n, False)
    replicas = {d["metadata"]["name"]: d["spec"]["replicas"] for d in _workloads(docs)}
    assert replicas == {"api": 2, "auth": 2, "frontend": 2} | dict.fromkeys(_authorities(n), 1)
    services = {d["metadata"]["name"] for d in docs if d["kind"] == "Service"}
    assert services == {"api", "auth", "frontend", *_authorities(n)}


def test_the_base_alone_has_no_authority():
    """Without the generated kustomization there is nothing to say how many."""
    docs = _render(_K8S / "base")
    assert not [w for w in _workloads(docs) if w["kind"] == "StatefulSet"]


@pytest.mark.parametrize("n", [3, 5])
def test_the_identity_service_issues_a_tag_per_authority(n, render):
    (auth,) = [w for w in _workloads(render(n, True)) if w["metadata"]["name"] == "auth"]
    (container,) = auth["spec"]["template"]["spec"]["containers"]
    env = {e["name"]: e.get("value") for e in container["env"]}
    assert env["AUTHORITY_COUNT"] == str(n)


def test_generated_manifests_replace_only_their_own_output(tmp_path):
    someone_elses = tmp_path / "kustomization.yaml"
    someone_elses.write_text("resources: []\n", "utf-8")
    with pytest.raises(FileExistsError):
        cluster.write_manifests(tmp_path, 3, False)
    assert someone_elses.read_text("utf-8") == "resources: []\n"

    out = tmp_path / "out"
    cluster.write_manifests(out, 5, False)
    cluster.write_manifests(out, 3, False)
    assert sorted(p.name for p in out.glob("authority-*")) == _authorities(3)


def test_every_workload_is_hardened(fake_oauth):
    for workload in _workloads(fake_oauth):
        name, pod = workload["metadata"]["name"], workload["spec"]["template"]["spec"]
        assert pod["automountServiceAccountToken"] is False, name
        assert pod["securityContext"]["runAsNonRoot"] is True, name
        assert pod["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}, name
        for container in pod["containers"]:
            context = container["securityContext"]
            assert context["readOnlyRootFilesystem"] is True, name
            assert context["allowPrivilegeEscalation"] is False, name
            assert context["capabilities"] == {"drop": ["ALL"]}, name
            assert container["image"].startswith(f"{_REGISTRY}-"), name
            assert container["image"].endswith(":dev"), name
            assert "readinessProbe" in container, name


def _quantity(value: str) -> float:
    units = {"m": 1e-3, "Ki": 2**10, "Mi": 2**20, "Gi": 2**30}
    for suffix, factor in units.items():
        if value.endswith(suffix):
            return float(value[: -len(suffix)]) * factor
    return float(value)


def test_every_container_has_probes_and_bounded_resources(fake_oauth):
    for workload in _workloads(fake_oauth):
        for container in workload["spec"]["template"]["spec"]["containers"]:
            name = container["name"]
            for probe in ("livenessProbe", "readinessProbe"):
                assert container[probe]["httpGet"]["port"] == "http", (name, probe)
            # Liveness only asks whether the process answers: a dependency
            # being down must not restart the replicas that depend on it.
            assert container["livenessProbe"]["httpGet"]["path"] == "/healthz", name
            resources = container["resources"]
            for kind in ("cpu", "memory"):
                request = _quantity(str(resources["requests"][kind]))
                limit = _quantity(str(resources["limits"][kind]))
                assert 0 < request <= limit, (name, kind)


def test_python_services_wait_for_startup_before_liveness(fake_oauth):
    for workload in _workloads(fake_oauth):
        (container,) = workload["spec"]["template"]["spec"]["containers"]
        if container["name"] == "frontend":
            continue  # Nginx with static files: up as soon as it starts
        startup = container["startupProbe"]
        assert startup["periodSeconds"] * startup["failureThreshold"] >= 60, container["name"]


def test_a_hung_authority_is_replaced_without_waiting_long(base):
    """#67: check_probes.py waits for a frozen authority to be restarted.
    The liveness probe it relies on keeps its production settings; only the
    grace period, which a hung process ignores anyway, is short."""
    authorities = [w for w in _workloads(base) if w["kind"] == "StatefulSet"]
    assert len(authorities) == 3
    for workload in authorities:
        spec = workload["spec"]["template"]["spec"]
        (container,) = spec["containers"]
        liveness = container["livenessProbe"]
        assert (liveness["periodSeconds"], liveness["failureThreshold"]) == (10, 3)
        assert spec["terminationGracePeriodSeconds"] == 10


def test_file_api_readiness_follows_the_object_storage(base):
    (api,) = [w for w in _workloads(base) if w["metadata"]["name"] == "api"]
    (container,) = api["spec"]["template"]["spec"]["containers"]
    assert container["readinessProbe"]["httpGet"]["path"] == "/readyz"


@pytest.mark.parametrize("n", [3, 5])
def test_each_authority_holds_only_its_own_share(n, render):
    docs = render(n, False)
    for i in range(1, n + 1):
        (authority,) = [w for w in _workloads(docs) if w["metadata"]["name"] == f"authority-{i}"]
        pod = authority["spec"]["template"]["spec"]
        secrets = [v["secret"]["secretName"] for v in pod["volumes"] if "secret" in v]
        assert secrets == [f"authority-{i}-share"]
        env = {e["name"]: e.get("value") for e in pod["containers"][0]["env"]}
        assert env["AUTHORITY_INDEX"] == str(i)


def test_only_the_identity_service_mounts_its_keys(fake_oauth):
    for workload in _workloads(fake_oauth):
        pod = workload["spec"]["template"]["spec"]
        mounted = {v["secret"]["secretName"] for v in pod.get("volumes", []) if "secret" in v}
        if "auth-keys" in mounted:
            assert workload["metadata"]["name"] == "auth"


def _filters(rule: dict) -> tuple[set[str], list[str]]:
    types = {f["type"] for f in rule["filters"]}
    refs = [f["extensionRef"] for f in rule["filters"] if f["type"] == "ExtensionRef"]
    middlewares = [r["name"] for r in refs]
    return types, middlewares


@pytest.mark.parametrize("n", [3, 5])
def test_routes_match_the_compose_stack(n, render):
    routes = {}
    for route in (d for d in render(n, False) if d["kind"] == "HTTPRoute"):
        for rule in route["spec"]["rules"]:
            (match,) = rule["matches"]
            (backend,) = rule["backendRefs"]
            key = (match["path"]["value"], match.get("method"))
            routes[key] = (backend["name"], backend["port"])
    expected = {
        ("/auth", None): ("auth", 8000),
        ("/api", None): ("api", 8000),
        ("/", "GET"): ("frontend", 8080),
    }
    for i in range(1, n + 1):
        expected[(f"/authority/{i}/extract", "POST")] = (f"authority-{i}", 8000)
        expected[(f"/authority/{i}/public", "GET")] = (f"authority-{i}", 8000)
    assert routes == expected


def test_every_route_has_headers_and_a_body_limit(base):
    for route in (d for d in base if d["kind"] == "HTTPRoute"):
        for rule in route["spec"]["rules"]:
            types, middlewares = _filters(rule)
            path = rule["matches"][0]["path"]["value"]
            assert "ResponseHeaderModifier" in types, path
            headers = next(
                f["responseHeaderModifier"]["set"]
                for f in rule["filters"]
                if f["type"] == "ResponseHeaderModifier"
            )
            assert {"name": "Strict-Transport-Security", "value": "max-age=31536000"} in headers
            limits = [m for m in middlewares if m in ("small-body", "upload-body")]
            assert limits == (["upload-body"] if path == "/api" else ["small-body"]), path
            limited = "extract-rate-limit" in middlewares
            assert limited == path.endswith("/extract"), path


def test_middlewares_referenced_exist(base):
    defined = {d["metadata"]["name"] for d in base if d["kind"] == "Middleware"}
    for route in (d for d in base if d["kind"] == "HTTPRoute"):
        for rule in route["spec"]["rules"]:
            assert set(_filters(rule)[1]) <= defined


def test_the_only_way_in_is_https_on_the_gateway(base):
    (gateway,) = [d for d in base if d["kind"] == "Gateway"]
    (listener,) = gateway["spec"]["listeners"]
    assert listener["protocol"] == "HTTPS"
    assert listener["tls"]["certificateRefs"] == [{"kind": "Secret", "name": "gateway-tls"}]
    services = [d for d in base if d["kind"] == "Service"]
    assert all(s["spec"].get("type", "ClusterIP") == "ClusterIP" for s in services)

    traefik = yaml.safe_load((_K8S / "traefik-values.yaml").read_text("utf-8"))
    kind = yaml.safe_load((_K8S / "kind-config.yaml").read_text("utf-8"))
    assert traefik["ports"]["web"]["expose"] == {"default": False}
    assert traefik["ports"]["websecure"]["port"] == listener["port"]
    mapping = kind["nodes"][0]["extraPortMappings"]
    assert mapping == [
        {
            "containerPort": traefik["ports"]["websecure"]["nodePort"],
            "hostPort": 8443,
            "listenAddress": "127.0.0.1",
            "protocol": "TCP",
        }
    ]


# --- NetworkPolicy -------------------------------------------------------
#
# A small evaluator for the subset of NetworkPolicy these manifests use, so
# the README's table of who may reach whom is checked against the policies
# themselves; check_network.py then shows the cluster enforces them.

_NS = "tbibe-vault"
_TRAEFIK = ("traefik", {"app.kubernetes.io/name": "traefik"})
_STORAGE = (_NS, {"app.kubernetes.io/component": "seaweedfs-all-in-one"})
_DNS = ("kube-system", {"k8s-app": "kube-dns"})
_GITHUB = "140.82.112.3"  # an address of github.com
_PROMETHEUS = (
    "monitoring",
    {"app.kubernetes.io/name": "prometheus", "app.kubernetes.io/component": "server"},
)


def _selects(selector: dict, labels: dict) -> bool:
    if any(labels.get(k) != v for k, v in selector.get("matchLabels", {}).items()):
        return False
    for expression in selector.get("matchExpressions", []):
        assert expression["operator"] == "In", expression
        if labels.get(expression["key"]) not in expression["values"]:
            return False
    return True


def _peer_matches(peer: dict, namespace: str, labels: dict | None, ip: str | None) -> bool:
    if "ipBlock" in peer:
        if ip is None:
            return False
        address = ipaddress.ip_address(ip)
        block = peer["ipBlock"]
        return address in ipaddress.ip_network(block["cidr"]) and not any(
            address in ipaddress.ip_network(e) for e in block.get("except", [])
        )
    if labels is None:
        return False
    if "namespaceSelector" in peer:
        ns_labels = {"kubernetes.io/metadata.name": namespace}
        if not _selects(peer["namespaceSelector"], ns_labels):
            return False
    elif namespace != _NS:
        return False
    return _selects(peer.get("podSelector", {}), labels)


def _port_matches(rule: dict, port: int) -> bool:
    return "ports" not in rule or any(p["port"] == port for p in rule["ports"])


def _allowed(policies: list[dict], source, target, port: int) -> bool:
    """`source`/`target` are (namespace, labels) of a Pod, or an IP string."""
    def policies_for(endpoint, kind):
        if isinstance(endpoint, str) or endpoint[0] != _NS:
            return None  # not in our namespace: no policy applies
        return [
            p
            for p in policies
            if kind in p["spec"]["policyTypes"] and _selects(p["spec"]["podSelector"], endpoint[1])
        ]

    def matches(peer, endpoint):
        if isinstance(endpoint, str):
            return _peer_matches(peer, "", None, endpoint)
        return _peer_matches(peer, endpoint[0], endpoint[1], None)

    egress = policies_for(source, "Egress")
    if egress is not None and egress:
        if not any(
            _port_matches(rule, port) and any(matches(peer, target) for peer in rule.get("to", []))
            for p in egress
            for rule in p["spec"].get("egress", [])
        ):
            return False
    ingress = policies_for(target, "Ingress")
    if ingress is not None and ingress:
        if not any(
            _port_matches(rule, port)
            and any(matches(peer, source) for peer in rule.get("from", []))
            for p in ingress
            for rule in p["spec"].get("ingress", [])
        ):
            return False
    return True


def _pods(docs: list[dict]) -> dict[str, tuple[str, dict]]:
    pods = {
        w["metadata"]["name"]: (_NS, w["spec"]["template"]["metadata"]["labels"])
        for w in _workloads(docs)
    }
    return pods | {
        "traefik": _TRAEFIK,
        "storage": _STORAGE,
        "dns": _DNS,
        "github": _GITHUB,
        "prometheus": _PROMETHEUS,
    }


# (source, target, port) that must be allowed; every other pair is denied.
_ALLOWED = {
    ("traefik", "api", 8000),
    ("traefik", "auth", 8000),
    ("traefik", "frontend", 8080),
    ("prometheus", "api", 9100),
    ("prometheus", "auth", 9100),
    ("api", "storage", 8333),
    ("api", "dns", 53),
    ("auth", "dns", 53),
    ("auth", "github", 443),
    ("storage", "storage", 9333),
    ("storage", "storage", 8333),
    # The storage's egress is not restricted (default-deny-egress is for our
    # workloads only), but our Pods' ingress still keeps it out of them.
    ("storage", "dns", 53),
    ("storage", "github", 443),
}
_FAKE_OAUTH_ALLOWED = {("auth", "fake-github", 8000), ("traefik", "fake-github", 8000)}
_PORTS = {
    "api": 8000,
    "auth": 8000,
    "frontend": 8080,
    "fake-github": 8000,
    "storage": 8333,
    "dns": 53,
    "github": 443,
}


@pytest.mark.parametrize(("n", "with_fake_oauth"), [(3, False), (3, True), (5, True)])
def test_who_may_reach_whom(n, with_fake_oauth, render):
    """The Gateway reaches every authority; nothing else does, the
    authorities included: each other, whatever their number."""
    docs = render(n, with_fake_oauth)
    policies = [d for d in docs if d["kind"] == "NetworkPolicy"]
    pods = _pods(docs)
    allowed = _ALLOWED | {("traefik", a, 8000) for a in _authorities(n)}
    allowed |= {("prometheus", a, 9100) for a in _authorities(n)}
    allowed |= _FAKE_OAUTH_ALLOWED if with_fake_oauth else set()
    port_of = _PORTS | dict.fromkeys(_authorities(n), 8000)
    sources = [name for name, pod in pods.items() if not isinstance(pod, str) and name != "dns"]
    targets = [name for name in pods if name != "traefik" and name in port_of]
    def ours(name):
        return not isinstance(pods[name], str) and pods[name][0] == _NS

    for source in sources:
        for target in targets:
            if not (ours(source) or ours(target)):
                continue  # no policy of ours governs it
            ports = {port_of[target]} | {p for s, t, p in allowed if (s, t) == (source, target)}
            for port in ports:
                want = (source, target, port) in allowed
                got = _allowed(policies, pods[source], pods[target], port)
                assert got == want, f"{source} -> {target}:{port}: allowed={got}, want {want}"


def test_every_workload_is_under_default_deny(fake_oauth):
    policies = {d["metadata"]["name"]: d for d in fake_oauth if d["kind"] == "NetworkPolicy"}
    for workload in _workloads(fake_oauth):
        labels = workload["spec"]["template"]["metadata"]["labels"]
        for name in ("default-deny-ingress", "default-deny-egress"):
            assert _selects(policies[name]["spec"]["podSelector"], labels), (
                f"{workload['metadata']['name']} is not under {name}"
            )


_METRICS_PORT = 9100


@pytest.mark.parametrize("n", [3, 5])
def test_metrics_port_is_declared_and_only_prometheus_reaches_it(n, render):
    """Each Python service serves /metrics on 9100 (#48). No Service or route
    points there, and only Prometheus may connect to it (#49): no other Pod,
    the Gateway included."""
    docs = render(n, True)
    python_services = {"api", "auth", *_authorities(n)}
    for workload in _workloads(docs):
        ports = {
            p["name"]: p["containerPort"]
            for c in workload["spec"]["template"]["spec"]["containers"]
            for p in c.get("ports", [])
        }
        if workload["metadata"]["name"] in python_services:
            assert ports.get("metrics") == _METRICS_PORT, workload["metadata"]["name"]

    for service in (d for d in docs if d["kind"] == "Service"):
        for port in service["spec"]["ports"]:
            assert port.get("targetPort") not in (_METRICS_PORT, "metrics"), service
            assert port["port"] != _METRICS_PORT, service
    for route in (d for d in docs if d["kind"] == "HTTPRoute"):
        for rule in route["spec"]["rules"]:
            for ref in rule.get("backendRefs", []):
                assert ref.get("port") != _METRICS_PORT, route["metadata"]["name"]

    policies = [d for d in docs if d["kind"] == "NetworkPolicy"]
    pods = _pods(docs)
    for source, pod in pods.items():
        for target in python_services:
            got = _allowed(policies, pod, pods[target], _METRICS_PORT)
            assert got == (source == "prometheus"), f"{source} -> {target}:{_METRICS_PORT}: {got}"


def test_object_storage_volumes_fit_their_claim():
    """A fixed number of fixed-size volumes inside the claim, rather than a
    count the volume server derives from the host's free disk (#49)."""
    values = yaml.safe_load((_K8S / "seaweedfs-values.yaml").read_text("utf-8"))
    (data_dir,) = values["volume"]["dataDirs"]
    count, size_mib = data_dir["maxVolumes"], values["master"]["volumeSizeLimitMB"]
    claim = values["allInOne"]["data"]["size"]
    assert claim.endswith("Gi")
    assert count > 0, "0 lets the volume server size itself from the host disk"
    assert count * size_mib <= int(claim[:-2]) * 1024
    assert size_mib > 50, "a volume must hold the largest upload (50 MiB)"
