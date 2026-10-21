"""kubectl helpers shared by the cluster checks (`check_*.py`)."""

from __future__ import annotations

import json
import subprocess
import time

from cluster import CONTEXT, NAMESPACE


def kubectl(*args: str, input: bytes | None = None, namespace: str = NAMESPACE) -> str:
    """Run kubectl in the cluster's namespace (or `namespace`); return stdout,
    raise on failure."""
    result = subprocess.run(
        ["kubectl", "--context", CONTEXT, "-n", namespace, *args],
        input=input,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {result.stderr.decode().strip()}")
    return result.stdout.decode()


def is_ready(pod: dict) -> bool:
    return any(
        c["type"] == "Ready" and c["status"] == "True"
        for c in pod["status"].get("conditions", [])
    )


def ready_pods(selector: str) -> list[dict]:
    pods = json.loads(kubectl("get", "pod", "-l", selector, "-o", "json"))["items"]
    return [p for p in pods if "deletionTimestamp" not in p["metadata"] and is_ready(p)]


def one_ready_pod(selector: str) -> dict:
    pods = ready_pods(selector)
    assert pods, f"no ready Pod with {selector}"
    return pods[0]


def wait_until(condition, what: str, timeout: float = 180) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


def exec_python(pod: str, script: str, *args: str) -> str:
    """Run a Python `script` inside the running `pod`, with that container's
    own environment, mounts and network identity; return the last line it
    printed. `kubectl exec` goes through the API server, so NetworkPolicy
    applies to the connections the script makes, not to running it."""
    output = kubectl("exec", pod, "--", "python", "-c", script, *args).strip()
    return output.splitlines()[-1] if output else ""
