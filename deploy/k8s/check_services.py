"""Check the file API, identity service and frontend in the kind cluster.

    python deploy/k8s/check_services.py

    every Deployment has all its replicas ready
    from a Pod in the cluster, each service (and each authority) answers
    a file uploaded through one file API replica is listed and downloaded,
    unchanged, through the other: the replicas share their state through
    the object storage only
    with a GitHub OAuth App, nothing of the simulated provider is deployed

Run after `cluster.py up`; signs its own session token with the session key
in `deploy/k8s/secrets/`, as the identity service would.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import keymaterial  # noqa: E402
from cluster import SECRETS  # noqa: E402
from kube import kubectl, ready_pods, run_in_pod  # noqa: E402

from services import session  # noqa: E402
from services.auth.app import load_signing_key  # noqa: E402

REACHABLE = """
import json, sys, urllib.request
for url in sys.argv[1:]:
    with urllib.request.urlopen(url, timeout=5) as response:
        assert response.status == 200, f"{url}: {response.status}"
print(json.dumps(sys.argv[1:]))
"""

# Upload through replica A, then list and download through replica B.
ACROSS_REPLICAS = """
import hashlib, json, os, sys, urllib.request
from tbibe import hybrid
a, b = sys.argv[1:3]
auth = {"Authorization": "Bearer " + os.environ["TOKEN"]}
envelope = hybrid.MAGIC + os.urandom(hybrid.MIN_ENVELOPE_BYTES + 4096)

def call(url, data=None, headers=None):
    request = urllib.request.Request(url, data=data, headers=auth | (headers or {}))
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read()

sent = json.loads(call(f"http://{a}:8000/files", envelope, {"X-Recipient": "check@example.com"}))
listed = {f["id"] for f in json.loads(call(f"http://{b}:8000/files"))}
assert sent["id"] in listed, "uploaded through one replica, not listed by the other"
assert call(f"http://{b}:8000/files/{sent['id']}") == envelope, "downloaded envelope differs"
print(sent["id"])
"""


def check_ready() -> None:
    deployments = json.loads(kubectl("get", "deployment", "-o", "json"))["items"]
    ours = [d for d in deployments if not d["metadata"]["name"].startswith("seaweedfs")]
    for deployment in ours:
        name, want = deployment["metadata"]["name"], deployment["spec"]["replicas"]
        ready = deployment["status"].get("readyReplicas", 0)
        assert ready == want, f"deployment/{name}: {ready} of {want} replicas ready"
    print("ready: " + ", ".join(f"{d['metadata']['name']} x{d['spec']['replicas']}" for d in ours))


def check_reachable(fake_oauth: bool) -> None:
    urls = [
        "http://api:8000/healthz",
        "http://auth:8000/healthz",
        "http://frontend:8080/healthz",
        "http://authority-1:8000/public",
        "http://authority-2:8000/public",
        "http://authority-3:8000/public",
    ]
    if fake_oauth:
        urls.append("http://fake-github:8000/healthz")
    run_in_pod(REACHABLE, *urls)
    print("reachable inside the cluster: " + ", ".join(u.split("/")[2] for u in urls))


def check_api_replicas() -> None:
    pods = ready_pods("app.kubernetes.io/component=api")
    assert len(pods) >= 2, f"{len(pods)} file API replicas ready, want 2"
    a, b = pods[0]["status"]["podIP"], pods[1]["status"]["podIP"]
    key = load_signing_key(SECRETS / "session.key")
    token = session.issue(key, "check@example.com", ttl_seconds=300)
    file_id = run_in_pod(ACROSS_REPLICAS, a, b, env={"TOKEN": token})
    print(
        f"uploaded {file_id[:16]}... through {pods[0]['metadata']['name']}, "
        f"listed and downloaded it through {pods[1]['metadata']['name']}"
    )


def check_no_fake_oauth() -> None:
    names = kubectl("get", "all,configmap,secret", "-o", "name").split()
    leftovers = [n for n in names if "fake-github" in n]
    assert not leftovers, f"simulated OAuth provider deployed with a real OAuth App: {leftovers}"
    print("no trace of the simulated OAuth provider")


def main() -> None:
    settings = json.loads((SECRETS / "settings.json").read_text("ascii"))
    fake_oauth = keymaterial.uses_fake_oauth(settings)
    check_ready()
    check_reachable(fake_oauth)
    check_api_replicas()
    if not fake_oauth:
        check_no_fake_oauth()
    print("services check passed")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"services check FAILED: {exc}")
