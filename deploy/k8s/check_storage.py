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
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from kube import kubectl, ready_pods, run_in_pod, wait_until  # noqa: E402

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


def _storage_pod() -> dict | None:
    pods = ready_pods(STORAGE_POD_LABEL)
    return pods[0] if len(pods) == 1 else None


def _replace_storage_pod() -> None:
    old = _storage_pod()
    assert old, "no ready storage Pod"
    kubectl("delete", "pod", old["metadata"]["name"], "--wait=true")

    def replaced() -> bool:
        new = _storage_pod()
        return bool(new) and new["metadata"]["uid"] != old["metadata"]["uid"]

    wait_until(replaced, "the storage Pod to be replaced by a ready Pod", timeout=300)
    print(f"storage Pod {old['metadata']['name']} deleted and replaced")


def _run(script: str, key: str) -> str:
    """Run `script` set up like the file API: its image, endpoint and keys."""
    return run_in_pod(
        script,
        key,
        env={"S3_ENDPOINT_URL": S3_ENDPOINT, "S3_BUCKET": BUCKET},
        secret_env=["api-s3-credentials"],
    )


def check_cluster_only() -> None:
    services = json.loads(kubectl("get", "service", "-o", "json"))["items"]
    storage = [s for s in services if s["metadata"]["name"].startswith("seaweedfs")]
    assert storage, "no storage Service"
    for service in storage:
        assert service["spec"]["type"] == "ClusterIP", f"{service['metadata']['name']} is exposed"
    ingresses = json.loads(kubectl("get", "ingress", "-o", "json"))["items"]
    assert not ingresses, "an Ingress exposes the namespace"
    claims = json.loads(kubectl("get", "pvc", "-o", "json"))["items"]
    assert [c["status"]["phase"] for c in claims] == ["Bound"], "the data PVC is not bound"
    print("S3 endpoint is cluster-internal; data PVC is bound")


def main() -> None:
    check_cluster_only()
    key = f"storage-check/{secrets.token_hex(8)}"
    written = _run(WRITE, key)
    print(f"bucket {BUCKET} ready; wrote and read back {key}")
    refused = _run(WRONG_CREDENTIALS, key)
    print(f"wrong credentials refused ({refused})")
    _replace_storage_pod()
    assert _run(READ, key) == written, "the object changed across the restart"
    print(f"{key} survived the storage Pod being replaced")
    print("storage check passed")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"storage check FAILED: {exc}")
