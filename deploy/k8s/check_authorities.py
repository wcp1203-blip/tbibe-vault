"""Check the key authorities running in the kind cluster.

    python deploy/k8s/check_authorities.py

For each authority i, from inside its Pod authority-<i>-0:

    /public returns the v_i and w_i in public.json
    the only Secret it can read is share i, which matches the local file
    it has no Kubernetes API token to ask for other Secrets with

and its spec names no other Secret. Then deletes one authority's Pod and
checks the replacement has the same name, number and share.

Run after `cluster.py up`; reads the key material in `deploy/k8s/secrets/`.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from cluster import CONTEXT, NAMESPACE, SECRETS  # noqa: E402

# Runs inside the authority's container, which has Python and nothing else.
IN_POD = """
import hashlib, json, os, urllib.request
names = {f for _, _, files in os.walk("/run/secrets") for f in files}
with open("/run/secrets/share/share", "rb") as f:
    share = hashlib.sha256(f.read().strip()).hexdigest()
print(json.dumps({
    "public": json.load(urllib.request.urlopen("http://127.0.0.1:8000/public", timeout=5)),
    "secret_files": sorted(names),
    "share_sha256": share,
    "api_token": os.path.exists("/var/run/secrets/kubernetes.io/serviceaccount/token"),
}))
"""


def _kubectl(*args: str) -> str:
    result = subprocess.run(
        ["kubectl", "--context", CONTEXT, "-n", NAMESPACE, *args],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {result.stderr.decode().strip()}")
    return result.stdout.decode()


def _local_share_sha256(i: int) -> str:
    return hashlib.sha256((SECRETS / f"authority-{i}.share").read_bytes().strip()).hexdigest()


def check_authority(i: int, public: dict) -> None:
    pod = f"authority-{i}-0"
    seen = json.loads(_kubectl("exec", pod, "--", "python", "-c", IN_POD))
    assert seen["public"] == {"index": i, "v": public["vk"][str(i)], "w": public["wk"][str(i)]}, (
        f"{pod}: /public does not match public.json"
    )
    assert seen["secret_files"] == ["share"], f"{pod} sees {seen['secret_files']}"
    assert seen["share_sha256"] == _local_share_sha256(i), f"{pod} holds the wrong share"
    assert not seen["api_token"], f"{pod} has a Kubernetes API token"

    spec = json.loads(_kubectl("get", "pod", pod, "-o", "json"))["spec"]
    named = {v["secret"]["secretName"] for v in spec["volumes"] if "secret" in v}
    for container in spec["containers"]:
        for env in container.get("env", []):
            if "secretKeyRef" in env.get("valueFrom", {}):
                named.add(env["valueFrom"]["secretKeyRef"]["name"])
        named |= {e["secretRef"]["name"] for e in container.get("envFrom", []) if "secretRef" in e}
    assert named == {f"authority-{i}-share"}, f"{pod} names the Secrets {named}"
    print(f"{pod}: /public matches, sees only its own share, no API token")


def _pod_state(pod: str) -> tuple[str, bool]:
    status = json.loads(_kubectl("get", "pod", pod, "-o", "json"))
    ready = any(
        c["type"] == "Ready" and c["status"] == "True"
        for c in status["status"].get("conditions", [])
    )
    return status["metadata"]["uid"], ready


def check_replacement(i: int, public: dict) -> None:
    pod = f"authority-{i}-0"
    old_uid, _ = _pod_state(pod)
    _kubectl("delete", "pod", pod, "--wait=true")
    deadline = time.monotonic() + 180
    while True:
        try:
            uid, ready = _pod_state(pod)
        except RuntimeError:  # not recreated yet
            uid, ready = None, False
        if uid not in (None, old_uid) and ready:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{pod} was not replaced by a ready Pod")
        time.sleep(2)
    print(f"{pod} deleted and replaced")
    check_authority(i, public)


def main() -> None:
    public = json.loads((SECRETS / "public.json").read_text("ascii"))
    for i in range(1, public["n"] + 1):
        check_authority(i, public)
    check_replacement(2, public)
    print("authorities check passed")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"authorities check FAILED: {exc}")
