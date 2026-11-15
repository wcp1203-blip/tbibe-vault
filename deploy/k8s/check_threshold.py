"""Check the threshold of the key authorities running in the kind cluster.

    python deploy/k8s/check_threshold.py

With n authorities and threshold t (from `deploy/k8s/secrets/public.json`):

    with n - t authorities scaled to zero, t are left and the smoke test
    passes: the key is assembled from exactly t shares
    with one more scaled to zero, the smoke test gets as far as decrypting
    and is refused there, with `KeyRetrievalError`
    scaled back to one each, the smoke test passes again, with nothing else
    restarted

The authorities taken away are the highest-numbered ones, so authority-1,
which the smoke test also sends an oversized request to, stays up. Run
after `cluster.py up`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import smoke_test  # noqa: E402
from cluster import SECRETS  # noqa: E402
from kube import kubectl, ready_pods, wait_until  # noqa: E402

from client import keys  # noqa: E402

PART_OF = "app.kubernetes.io/part-of=tbibe-vault"


def _selector(i: int) -> str:
    return f"app.kubernetes.io/instance=authority-{i}"


def _has_pods(i: int) -> bool:
    """Any Pod of authority i, terminating ones included."""
    return bool(json.loads(kubectl("get", "pod", "-l", _selector(i), "-o", "json"))["items"])


def _scale(i: int, replicas: int) -> None:
    kubectl("scale", "statefulset", f"authority-{i}", f"--replicas={replicas}")
    if replicas:
        wait_until(lambda: bool(ready_pods(_selector(i))), f"authority-{i} to be Ready")
    else:
        wait_until(lambda: not _has_pods(i), f"authority-{i}'s Pod to be gone")


def _restarts() -> dict[str, int]:
    """Container restarts so far, per Pod of ours."""
    pods = json.loads(kubectl("get", "pod", "-l", PART_OF, "-o", "json"))["items"]
    return {
        p["metadata"]["name"]: sum(
            c["restartCount"] for c in p["status"].get("containerStatuses", [])
        )
        for p in pods
    }


def _smoke() -> None:
    smoke_test.run(smoke_test.DEFAULT_BASE, SECRETS)


def main() -> None:
    public = json.loads((SECRETS / "public.json").read_text("ascii"))
    n, t = public["n"], public["k"]
    spare = list(range(n, t, -1))  # n, n-1, ..., t+1: n - t of them
    before = _restarts()
    down: list[int] = []
    try:
        for i in spare:
            _scale(i, 0)
            down.append(i)
        print(f"== {t} of {n} authorities up (scaled to zero: {down})")
        _smoke()

        _scale(t, 0)
        down.append(t)
        print(f"== {t - 1} of {n} authorities up, below the threshold")
        try:
            _smoke()
        except keys.KeyRetrievalError as exc:
            print(f"decryption refused, as it should be: {exc}")
        else:
            raise AssertionError(f"decrypted with {t - 1} authorities, threshold {t}")
    finally:
        for i in reversed(down):
            _scale(i, 1)

    print(f"== all {n} authorities back")
    _smoke()
    # The scaled authorities' Pods are new, with their restart counts back at
    # zero, so they are left out; every other Pod is the same one, and none of
    # them was restarted along the way.
    replaced = {f"authority-{i}-0" for i in down}
    after = _restarts()
    restarted = {
        p: after[p] - r
        for p, r in before.items()
        if p not in replaced and p in after and after[p] != r
    }
    assert not restarted, f"restarted while authorities were away: {restarted}"
    print("threshold check passed")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"threshold check FAILED: {exc!r}")
