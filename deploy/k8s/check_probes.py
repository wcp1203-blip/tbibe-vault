"""Check the probes and resource settings of the workloads in the kind cluster.

    python deploy/k8s/check_probes.py

    prints each container's peak memory and CPU throttling so far, from its
    cgroup, against its limits: run after the other checks, it shows what
    they cost
    with the object storage scaled to zero, every file API Pod turns
    NotReady and leaves the Service's endpoints, without being restarted;
    scaled back, they return to Ready on their own
    an authority whose process is frozen (SIGSTOP from its node) is
    restarted by its liveness probe and comes back Ready

Run after `cluster.py up`. Needs `docker`, to reach the kind nodes.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from kube import kubectl, ready_pods, wait_until  # noqa: E402

PART_OF = "app.kubernetes.io/part-of=tbibe-vault"
API = "app.kubernetes.io/component=api"
STORAGE = "deployment/seaweedfs-all-in-one"
FROZEN = "authority-2-0"


def _pods(selector: str) -> list[dict]:
    pods = json.loads(kubectl("get", "pod", "-l", selector, "-o", "json"))["items"]
    return [p for p in pods if "deletionTimestamp" not in p["metadata"]]


def _restarts(pod: dict) -> int:
    return sum(c["restartCount"] for c in pod["status"].get("containerStatuses", []))


def _cgroup(pod: str, *files: str) -> str:
    return kubectl("exec", pod, "--", "cat", *(f"/sys/fs/cgroup/{f}" for f in files))


def report_usage() -> None:
    print(f"{'pod':28} {'peak MiB':>8} {'limit':>6} {'throttled':>9} {'periods':>8}")
    for pod in sorted(_pods(PART_OF), key=lambda p: p["metadata"]["name"]):
        name = pod["metadata"]["name"]
        (container,) = pod["spec"]["containers"]
        limit = container["resources"]["limits"]["memory"]
        try:
            peak = int(_cgroup(name, "memory.peak")) / 2**20
        except RuntimeError:  # kernels before 5.19 have no memory.peak
            peak = int(_cgroup(name, "memory.current")) / 2**20
        stat = dict(line.split() for line in _cgroup(name, "cpu.stat").splitlines())
        print(
            f"{name:28} {peak:8.0f} {limit:>6} "
            f"{stat.get('nr_throttled', '?'):>9} {stat.get('nr_periods', '?'):>8}"
        )


def _ready_api_endpoints() -> int:
    slices = json.loads(
        kubectl("get", "endpointslice", "-l", "kubernetes.io/service-name=api", "-o", "json")
    )["items"]
    return sum(
        1
        for s in slices
        for e in s.get("endpoints") or []
        if e.get("conditions", {}).get("ready")
    )


def check_storage_outage() -> None:
    before = {p["metadata"]["name"]: _restarts(p) for p in _pods(API)}
    assert len(before) == 2 and len(ready_pods(API)) == 2, "file API not fully ready"

    kubectl("scale", STORAGE, "--replicas=0")
    try:
        wait_until(lambda: not ready_pods(API), "every file API Pod to turn NotReady", 60)
        wait_until(lambda: _ready_api_endpoints() == 0, "the api Service to have no endpoint", 30)
        print("storage down: every file API Pod NotReady, no endpoint in the api Service")
    finally:
        kubectl("scale", STORAGE, "--replicas=1")
    wait_until(lambda: len(ready_pods(API)) == 2, "the file API Pods to be Ready again", 300)
    wait_until(lambda: _ready_api_endpoints() == 2, "the api Service to have its endpoints", 30)

    after = {p["metadata"]["name"]: _restarts(p) for p in _pods(API)}
    assert after == before, f"file API Pods restarted during the outage: {before} -> {after}"
    print("storage back: both file API Pods Ready again, neither restarted")


def _node_pid(pod: dict) -> tuple[str, str]:
    """The kind node (a docker container) running `pod`, and the host PID of
    its container's main process as that node sees it."""
    node = pod["spec"]["nodeName"]
    container_id = pod["status"]["containerStatuses"][0]["containerID"].split("://")[1]
    info = subprocess.run(
        ["docker", "exec", node, "crictl", "inspect", container_id],
        capture_output=True, check=True, text=True,
    ).stdout  # fmt: skip
    return node, str(json.loads(info)["info"]["pid"])


def check_hung_authority() -> None:
    pod = json.loads(kubectl("get", "pod", FROZEN, "-o", "json"))
    restarts = _restarts(pod)
    node, pid = _node_pid(pod)
    # From the node, not `kubectl exec`: inside its own PID namespace the
    # process is PID 1, which ignores SIGSTOP sent from there.
    subprocess.run(["docker", "exec", node, "kill", "-STOP", pid], check=True)
    print(f"{FROZEN}: froze PID {pid} on {node}")

    def restarted() -> bool:
        return _restarts(json.loads(kubectl("get", "pod", FROZEN, "-o", "json"))) > restarts

    # Three missed liveness probes 10 s apart, the production settings
    # unchanged, then the 10 s grace period before the frozen process is
    # killed.
    wait_until(restarted, f"{FROZEN} to be restarted by its liveness probe", 180)
    def ready_again() -> bool:
        pods = ready_pods("app.kubernetes.io/instance=authority-2")
        return FROZEN in {p["metadata"]["name"] for p in pods}

    wait_until(ready_again, f"{FROZEN} to be Ready again", 120)
    print(f"{FROZEN}: restarted by its liveness probe and Ready again")


def main() -> None:
    report_usage()
    check_storage_outage()
    check_hung_authority()
    print("probe check passed")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"probe check FAILED: {exc}")
