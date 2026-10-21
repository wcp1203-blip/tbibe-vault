"""Check the Gateway from outside the kind cluster, at https://localhost:8443.

    python deploy/k8s/check_gateway.py

    the Gateway is programmed and every HTTPRoute accepted, its references
    resolved
    the only way in from outside is HTTPS on the Gateway: every Service in
    the namespace is cluster-internal, Traefik exposes only its HTTPS port,
    and plain HTTP gets no answer
    the compose stack's routes, rewrites, method limits and security headers
    an oversized body gets 413, on small routes and on upload
    key requests over the rate limit get 429
    with one authority down, the others and the rest of the site still answer

Run after `cluster.py up`; trusts the certificate in `deploy/k8s/secrets/`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from cluster import CONTEXT, SECRETS, TRAEFIK_NAMESPACE  # noqa: E402
from kube import kubectl, ready_pods, wait_until  # noqa: E402

BASE = "https://localhost:8443"
SMALL_LIMIT = 16 * 1024
UPLOAD_LIMIT = 50 * 1024 * 1024


def _conditions(obj_status: dict) -> dict[str, str]:
    return {c["type"]: c["status"] for c in obj_status.get("conditions", [])}


def check_resources() -> None:
    gateway = json.loads(kubectl("get", "gateway", "tbibe-vault", "-o", "json"))
    assert _conditions(gateway["status"]).get("Programmed") == "True", "Gateway not programmed"
    routes = json.loads(kubectl("get", "httproute", "-o", "json"))["items"]
    for route in routes:
        name = route["metadata"]["name"]
        for parent in route["status"]["parents"]:
            conditions = _conditions(parent)
            assert conditions.get("Accepted") == "True", f"httproute/{name} not accepted"
            assert conditions.get("ResolvedRefs") == "True", f"httproute/{name}: {conditions}"
    print(f"Gateway programmed; {len(routes)} HTTPRoutes accepted with references resolved")


def check_only_https_from_outside() -> None:
    services = json.loads(kubectl("get", "service", "-o", "json"))["items"]
    for service in services:
        assert service["spec"]["type"] == "ClusterIP", f"{service['metadata']['name']} is exposed"
    traefik = json.loads(kubectl("get", "service", "-o", "json", namespace=TRAEFIK_NAMESPACE))
    exposed = [
        (s["metadata"]["name"], p.get("nodePort"))
        for s in traefik["items"]
        if s["spec"]["type"] != "ClusterIP"
        for p in s["spec"]["ports"]
    ]
    assert [port for _, port in exposed] == [30443], f"Traefik exposes {exposed}"
    try:
        plain = httpx.get("http://localhost:8443/", timeout=5)
    except httpx.HTTPError:
        pass
    else:
        assert plain.status_code >= 400, f"plain HTTP answered {plain.status_code}"
    print("from outside: only HTTPS on the Gateway (NodePort 30443)")


def check_routes(http: httpx.Client, public: dict) -> None:
    page = http.get("/")
    assert page.status_code == 200 and "TB-IBE Vault" in page.text, "frontend not served"
    assert page.headers.get("strict-transport-security") == "max-age=31536000"
    assert page.headers.get("x-content-type-options") == "nosniff"
    assert "default-src 'self'" in page.headers.get("content-security-policy", "")
    for path in ("/auth/healthz", "/api/healthz"):
        response = http.get(path)
        assert response.status_code == 200, f"{path}: {response.status_code}"
        assert response.headers.get("x-content-type-options") == "nosniff", path
    for i in range(1, public["n"] + 1):
        body = http.get(f"/authority/{i}/public").json()
        assert body == {"index": i, "v": public["vk"][str(i)], "w": public["wk"][str(i)]}, i
    # Methods the compose stack's Nginx refused do not reach a backend.
    assert http.post("/", content=b"").status_code == 404
    assert http.get("/authority/1/extract").status_code == 404
    assert http.post("/authority/1/public", content=b"").status_code == 404
    print("routes, rewrites, method limits and security headers as in compose")


def check_body_limits(http: httpx.Client) -> None:
    too_big = bytes(SMALL_LIMIT + 1)
    for path in ("/authority/1/extract", "/auth/cert"):
        status = http.post(path, content=too_big).status_code
        assert status == 413, f"{path} with {len(too_big)} bytes: {status}"
    assert http.post("/auth/cert", content=bytes(SMALL_LIMIT)).status_code != 413
    upload = http.post("/api/files", content=bytes(UPLOAD_LIMIT + 1))
    assert upload.status_code == 413, f"upload over 50 MiB: {upload.status_code}"
    print("oversized bodies get 413 (16 KiB on small routes, 50 MiB on upload)")


def check_rate_limit(http: httpx.Client) -> None:
    statuses = [http.post("/authority/3/extract", json={}).status_code for _ in range(40)]
    assert statuses[0] != 429, "the first key request was rate limited"
    assert 429 in statuses, f"40 key requests in a row, none limited: {set(statuses)}"
    print(f"key requests over the limit get 429 ({statuses.count(429)} of 40)")


def check_one_authority_down(http: httpx.Client) -> None:
    kubectl("scale", "statefulset", "authority-2", "--replicas=0")
    try:
        selector = "app.kubernetes.io/instance=authority-2"
        wait_until(
            lambda: not json.loads(kubectl("get", "pod", "-l", selector, "-o", "json"))["items"],
            "authority-2 to stop",
        )
        down = http.get("/authority/2/public").status_code
        assert down >= 500, f"/authority/2/public answered {down} with authority 2 down"
        for path in ("/authority/1/public", "/authority/3/public", "/", "/api/healthz"):
            assert http.get(path).status_code == 200, f"{path} failed with authority 2 down"
        print(f"authority 2 down: its route answers {down}, everything else 200")
    finally:
        kubectl("scale", "statefulset", "authority-2", "--replicas=1")
        wait_until(lambda: bool(ready_pods(selector)), "authority-2 to come back")


def main() -> None:
    public = json.loads((SECRETS / "public.json").read_text("ascii"))
    check_resources()
    check_only_https_from_outside()
    with httpx.Client(base_url=BASE, verify=str(SECRETS / "tls.crt"), timeout=60) as http:
        check_routes(http, public)
        check_body_limits(http)
        check_one_authority_down(http)
        check_rate_limit(http)
    print(f"gateway check passed ({CONTEXT})")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"gateway check FAILED: {exc!r}")
