"""Check the NetworkPolicies are enforced in the kind cluster.

    python deploy/k8s/check_network.py

From inside the running Pods, opens TCP connections to other Pods' IPs and
to an outside address: the ones the policies allow must connect, the ones
they deny must not. A CNI that ignored NetworkPolicy would let the denied
ones through, so this also shows kind's CNI enforces them. The Gateway's
own paths in are `check_gateway.py`'s.

Run after `cluster.py up`.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import keymaterial  # noqa: E402
from cluster import CONTEXT, NAMESPACE, SECRETS  # noqa: E402
from kube import exec_python, one_ready_pod  # noqa: E402

GITHUB_IP = "140.82.112.3"  # an address of github.com

# Tries each "host:port" in argv; prints {"host:port": "open" | "blocked: ..."}.
PROBE = """
import json, socket, sys
seen = {}
for target in sys.argv[1:]:
    host, port = target.rsplit(":", 1)
    try:
        socket.create_connection((host, int(port)), timeout=3).close()
        seen[target] = "open"
    except OSError as exc:
        seen[target] = "blocked: " + type(exc).__name__
print(json.dumps(seen))
"""

SELECTORS = {
    "authority-1": "app.kubernetes.io/instance=authority-1",
    "authority-2": "app.kubernetes.io/instance=authority-2",
    "api": "app.kubernetes.io/component=api",
    "auth": "app.kubernetes.io/component=auth",
    "frontend": "app.kubernetes.io/component=frontend",
    "storage": "app.kubernetes.io/component=seaweedfs-all-in-one",
    "fake-github": "app.kubernetes.io/component=fake-github",
}


def _probe_from_python(pod: str, targets: list[str]) -> dict[str, str]:
    return json.loads(exec_python(pod, PROBE, *targets))


def _probe_from_frontend(pod: str, targets: list[str]) -> dict[str, str]:
    """The frontend's image has no Python; BusyBox wget will do."""
    seen = {}
    for target in targets:
        result = subprocess.run(
            ["kubectl", "--context", CONTEXT, "-n", NAMESPACE, "exec", pod, "--",
             "wget", "-T", "3", "-q", "-O", "/dev/null", f"http://{target}/"],
            capture_output=True, check=False,
        )  # fmt: skip
        # Any HTTP answer, even an error status, means it connected.
        error = result.stderr.lower()
        blocked = any(m in error for m in (b"timed out", b"refused", b"unreachable", b"no route"))
        seen[target] = "blocked" if result.returncode != 0 and blocked else "open"
    return seen


def main() -> None:
    settings = json.loads((SECRETS / "settings.json").read_text("ascii"))
    fake_oauth = keymaterial.uses_fake_oauth(settings)
    pods = {
        name: one_ready_pod(selector)
        for name, selector in SELECTORS.items()
        if fake_oauth or name != "fake-github"
    }
    ip = {name: pod["status"]["podIP"] for name, pod in pods.items()}

    # source -> [(target, expected)]
    cases: dict[str, list[tuple[str, bool]]] = {
        "authority-1": [
            (f"{ip['authority-2']}:8000", False),
            (f"{ip['storage']}:8333", False),
            (f"{ip['api']}:8000", False),
            (f"{GITHUB_IP}:443", False),
        ],
        "api": [
            (f"{ip['storage']}:8333", True),
            (f"{ip['authority-1']}:8000", False),
            (f"{ip['auth']}:8000", False),
            (f"{GITHUB_IP}:443", False),
        ],
        "auth": [
            (f"{GITHUB_IP}:443", True),
            (f"{ip['authority-1']}:8000", False),
            (f"{ip['storage']}:8333", False),
            (f"{ip['api']}:8000", False),
        ],
        "frontend": [
            (f"{ip['api']}:8000", False),
            (f"{ip['authority-1']}:8000", False),
        ],
    }
    if fake_oauth:
        cases["auth"].append((f"{ip['fake-github']}:8000", True))
        cases["api"].append((f"{ip['fake-github']}:8000", False))
        cases["fake-github"] = [
            (f"{ip['auth']}:8000", False),
            (f"{ip['storage']}:8333", False),
        ]

    name_of = {address: name for name, address in ip.items()} | {GITHUB_IP: "github.com"}
    failures = []
    for source, expected in cases.items():
        pod = pods[source]["metadata"]["name"]
        probe = _probe_from_frontend if source == "frontend" else _probe_from_python
        seen = probe(pod, [target for target, _ in expected])
        for target, allowed in expected:
            host, port = target.rsplit(":", 1)
            connection = f"{source} -> {name_of[host]}:{port}"
            got = "allowed" if seen[target] == "open" else "denied"
            want = "allowed" if allowed else "denied"
            print(f"  {'ok' if got == want else 'WRONG':5} {connection}: {got}")
            if got != want:
                failures.append(f"{connection} {got}, want {want}")
    assert not failures, "; ".join(failures)
    print("network check passed: allowed connections open, denied ones blocked")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"network check FAILED: {exc}")
