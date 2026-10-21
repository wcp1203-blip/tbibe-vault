"""Check the object storage running in the kind cluster.

    python deploy/k8s/check_storage.py

With the file API's image, its S3 credentials and its storage code
(`services/api/storage.py`), from a one-off Pod in the cluster:

    the bucket can be created and an object written and read back
    the same request with wrong credentials is refused

then deletes the storage Pod and reads the object back from its replacement,
which must find it on the persistent volume. Also checks the S3 endpoint is
only a ClusterIP Service, not reachable from outside the cluster.

Run after `cluster.py up`.
"""

from __future__ import annotations

import json
import secrets
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from cluster import CONTEXT, NAMESPACE  # noqa: E402

S3_ENDPOINT = "http://seaweedfs-all-in-one:8333"
BUCKET = "vault"
STORAGE_POD_LABEL = "app.kubernetes.io/component=seaweedfs-all-in-one"

WRITE = """
import hashlib, os, sys
from services.api.storage import S3Storage
storage = S3Storage(os.environ["S3_BUCKET"], os.environ["S3_ENDPOINT_URL"])
storage.ensure_bucket()
data = os.urandom(256 * 1024)
storage.put(sys.argv[1], data)
assert storage.get(sys.argv[1]) == data, "read back differs"
print(hashlib.sha256(data).hexdigest())
"""

READ = """
import hashlib, os, sys
from services.api.storage import S3Storage
data = S3Storage(os.environ["S3_BUCKET"], os.environ["S3_ENDPOINT_URL"]).get(sys.argv[1])
assert data is not None, "object is gone"
print(hashlib.sha256(data).hexdigest())
"""

WRONG_CREDENTIALS = """
import os, sys
from botocore.exceptions import ClientError
from services.api.storage import S3Storage
os.environ["AWS_SECRET_ACCESS_KEY"] = "not-the-secret-key"
try:
    S3Storage(os.environ["S3_BUCKET"], os.environ["S3_ENDPOINT_URL"]).get(sys.argv[1])
except ClientError as exc:
    print(exc.response["Error"]["Code"])
else:
    sys.exit("read with the wrong secret key succeeded")
"""


def _kubectl(*args: str, input: bytes | None = None) -> str:
    result = subprocess.run(
        ["kubectl", "--context", CONTEXT, "-n", NAMESPACE, *args],
        input=input,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {result.stderr.decode().strip()}")
    return result.stdout.decode()


def _run_in_api_pod(script: str, *args: str) -> str:
    """Run `script` in a one-off Pod set up like the file API; return its output."""
    name = f"storage-check-{secrets.token_hex(3)}"
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "labels": {"app.kubernetes.io/part-of": "tbibe-vault-check"}},
        "spec": {
            "restartPolicy": "Never",
            "automountServiceAccountToken": False,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 10001,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "check",
                    "image": "tbibe-vault-api:dev",
                    "command": ["python", "-c", script, *args],
                    "env": [
                        {"name": "S3_ENDPOINT_URL", "value": S3_ENDPOINT},
                        {"name": "S3_BUCKET", "value": BUCKET},
                    ],
                    "envFrom": [{"secretRef": {"name": "api-s3-credentials"}}],
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                }
            ],
        },
    }
    _kubectl("create", "-f", "-", input=json.dumps(pod).encode())
    try:
        deadline = time.monotonic() + 120
        while (phase := _kubectl("get", "pod", name, "-o", "jsonpath={.status.phase}")) not in (
            "Succeeded",
            "Failed",
        ):
            if time.monotonic() > deadline:
                raise AssertionError(f"{name} did not finish (phase {phase or 'unknown'})")
            time.sleep(2)
        output = _kubectl("logs", name).strip()
        if phase == "Failed":
            raise AssertionError(f"{name} failed: {output}")
        return output.splitlines()[-1]
    finally:
        _kubectl("delete", "pod", name, "--wait=false")


def _storage_pod() -> tuple[str, str, bool]:
    pods = json.loads(_kubectl("get", "pod", "-l", STORAGE_POD_LABEL, "-o", "json"))["items"]
    live = [p for p in pods if "deletionTimestamp" not in p["metadata"]]
    if len(live) != 1:
        return "", "", False
    pod = live[0]
    ready = any(
        c["type"] == "Ready" and c["status"] == "True"
        for c in pod["status"].get("conditions", [])
    )
    return pod["metadata"]["name"], pod["metadata"]["uid"], ready


def _replace_storage_pod() -> None:
    name, old_uid, _ = _storage_pod()
    assert name, "no storage Pod"
    _kubectl("delete", "pod", name, "--wait=true")
    deadline = time.monotonic() + 300
    while True:
        new_name, uid, ready = _storage_pod()
        if uid and uid != old_uid and ready:
            print(f"storage Pod {name} deleted and replaced by {new_name}")
            return
        if time.monotonic() > deadline:
            raise AssertionError("the storage Pod was not replaced by a ready Pod")
        time.sleep(3)


def check_cluster_only() -> None:
    services = json.loads(_kubectl("get", "service", "-o", "json"))["items"]
    storage = [s for s in services if s["metadata"]["name"].startswith("seaweedfs")]
    assert storage, "no storage Service"
    for service in storage:
        assert service["spec"]["type"] == "ClusterIP", f"{service['metadata']['name']} is exposed"
    ingresses = json.loads(_kubectl("get", "ingress", "-o", "json"))["items"]
    assert not ingresses, "an Ingress exposes the namespace"
    claims = json.loads(_kubectl("get", "pvc", "-o", "json"))["items"]
    assert [c["status"]["phase"] for c in claims] == ["Bound"], "the data PVC is not bound"
    print("S3 endpoint is cluster-internal; data PVC is bound")


def main() -> None:
    check_cluster_only()
    key = f"storage-check/{secrets.token_hex(8)}"
    written = _run_in_api_pod(WRITE, key)
    print(f"bucket {BUCKET} ready; wrote and read back {key}")
    refused = _run_in_api_pod(WRONG_CREDENTIALS, key)
    print(f"wrong credentials refused ({refused})")
    _replace_storage_pod()
    assert _run_in_api_pod(READ, key) == written, "the object changed across the restart"
    print(f"{key} survived the storage Pod being replaced")
    print("storage check passed")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"storage check FAILED: {exc}")
