"""Check the file API, identity service and frontend in the kind cluster.

    python deploy/k8s/check_services.py

    every Deployment has all its replicas ready
    a file uploaded through one file API replica is listed and downloaded,
    unchanged, through the other: the replicas share their state through
    the object storage only
    with a GitHub OAuth App, nothing of the simulated provider is deployed

Who can reach which service is `check_network.py`'s and, from outside,
`check_gateway.py`'s. Run after `cluster.py up`; signs its own session token
with the session key in `deploy/k8s/secrets/`, as the identity service would.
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
from kube import exec_python, kubectl, ready_pods  # noqa: E402

from services import session  # noqa: E402
from services.auth.app import load_signing_key  # noqa: E402

# Each script talks to its own Pod's file API on localhost, so the two
# replicas share nothing but the object storage behind them.
UPLOAD = """
import hashlib, json, os, sys, urllib.request
from tbibe import hybrid
envelope = hybrid.MAGIC + os.urandom(hybrid.MIN_ENVELOPE_BYTES + 4096)
request = urllib.request.Request(
    "http://127.0.0.1:8000/files", data=envelope,
    headers={"Authorization": "Bearer " + sys.argv[1], "X-Recipient": "check@example.com"},
)
with urllib.request.urlopen(request, timeout=10) as response:
    print(json.loads(response.read())["id"], hashlib.sha256(envelope).hexdigest())
"""

DOWNLOAD = """
import hashlib, json, sys, urllib.request
auth = {"Authorization": "Bearer " + sys.argv[1]}
def get(path):
    request = urllib.request.Request("http://127.0.0.1:8000" + path, headers=auth)
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read()
listed = {f["id"] for f in json.loads(get("/files"))}
assert sys.argv[2] in listed, "uploaded through one replica, not listed by the other"
print(hashlib.sha256(get("/files/" + sys.argv[2])).hexdigest())
"""


def check_ready() -> None:
    deployments = json.loads(kubectl("get", "deployment", "-o", "json"))["items"]
    ours = [d for d in deployments if not d["metadata"]["name"].startswith("seaweedfs")]
    for deployment in ours:
        name, want = deployment["metadata"]["name"], deployment["spec"]["replicas"]
        ready = deployment["status"].get("readyReplicas", 0)
        assert ready == want, f"deployment/{name}: {ready} of {want} replicas ready"
    print("ready: " + ", ".join(f"{d['metadata']['name']} x{d['spec']['replicas']}" for d in ours))


def check_api_replicas() -> None:
    pods = ready_pods("app.kubernetes.io/component=api")
    assert len(pods) >= 2, f"{len(pods)} file API replicas ready, want 2"
    a, b = pods[0]["metadata"]["name"], pods[1]["metadata"]["name"]
    key = load_signing_key(SECRETS / "session.key")
    token = session.issue(key, "check@example.com", ttl_seconds=300)
    file_id, sent = exec_python(a, UPLOAD, token).split()
    assert exec_python(b, DOWNLOAD, token, file_id) == sent, "downloaded envelope differs"
    print(f"uploaded {file_id[:16]}... through {a}, listed and downloaded it through {b}")


def check_no_fake_oauth() -> None:
    names = kubectl("get", "all,configmap,secret,networkpolicy", "-o", "name").split()
    leftovers = [n for n in names if "fake-github" in n]
    assert not leftovers, f"simulated OAuth provider deployed with a real OAuth App: {leftovers}"
    print("no trace of the simulated OAuth provider")


def main() -> None:
    settings = json.loads((SECRETS / "settings.json").read_text("ascii"))
    check_ready()
    check_api_replicas()
    if not keymaterial.uses_fake_oauth(settings):
        check_no_fake_oauth()
    print("services check passed")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"services check FAILED: {exc}")
