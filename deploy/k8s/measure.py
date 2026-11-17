"""Measure authority Pod rebuild time and key-retrieval latency in the kind
cluster, and turn the results into the tables in the devlog.

    python deploy/k8s/measure.py run --out measure-n3-t2.json
    python deploy/k8s/measure.py run --rounds 10 --samples 20 --out m.json
    python deploy/k8s/measure.py summarize measure-*.json   # Markdown tables

`run` works against the cluster `cluster.py up` built, with n and t from
`deploy/k8s/secrets/public.json`, through the Gateway at
https://localhost:8443, the way the client reaches it:

rebuild    --rounds times, authority (round mod n) + 1 has its Pod deleted.
           Timed from the delete: until the replacement Pod is Ready, and
           until /extract answers 200 again after it first stopped
           answering. The old Pod keeps answering while it shuts down, so a
           200 before the first failure is the old Pod and does not count.
           Both are polled about every 0.2 s.
latency    --samples times each, with a 64 KiB file: `obtain_key` alone
           (every authority asked in parallel, shares checked and combined)
           and a whole `receive` (download, tags from the identity service,
           `obtain_key`, decrypt). Three cases:
             all-up      every authority up
             one-down    authority n scaled to zero, so the Gateway answers
                         its requests at once with an error
             one-silent  the client is given an address for authority n that
                         never answers (192.0.2.1, RFC 5737 TEST-NET-1), so
                         that request runs to the client timeout
           one-silent is sampled --silent-samples times: each sample takes
           about the timeout.

The output file keeps every sample and where it was measured (runner, CPU
count, kind version, commit). `summarize` reads any number of them, one per
(n, t), and prints the two tables. Run after `cluster.py up`.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import statistics
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

SILENT = "https://192.0.2.1"  # TEST-NET-1: routed nowhere, never answers
FILE_SIZE = 64 * 1024
CASES = ("all-up", "one-down", "one-silent")
POLL = 0.2


# -- statistics and tables (no cluster needed) --------------------------------


def stats(values: list[float]) -> dict[str, float]:
    if not values:
        return {"count": 0}
    return {
        "count": len(values),
        "median": statistics.median(values),
        "max": max(values),
        "min": min(values),
    }


def _seconds(value: float | None) -> str:
    return "-" if value is None else f"{value:.2f}"


def rebuild_table(results: list[dict]) -> str:
    lines = [
        "| (n, t) | rounds | to Ready, median | to Ready, max | "
        "to first /extract, median | to first /extract, max |",
        "|---|---|---|---|---|---|",
    ]
    for r in sorted(results, key=lambda r: (r["n"], r["t"])):
        ready = stats([x["ready"] for x in r["rebuild"]])
        extract = stats([x["extract"] for x in r["rebuild"]])
        lines.append(
            f"| ({r['n']}, {r['t']}) | {ready['count']} | {_seconds(ready.get('median'))} s | "
            f"{_seconds(ready.get('max'))} s | {_seconds(extract.get('median'))} s | "
            f"{_seconds(extract.get('max'))} s |"
        )
    return "\n".join(lines)


def latency_table(results: list[dict]) -> str:
    lines = [
        "| (n, t) | case | samples | obtain_key, median | obtain_key, max | "
        "receive, median | receive, max |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in sorted(results, key=lambda r: (r["n"], r["t"])):
        for case in CASES:
            samples = r["latency"].get(case)
            if not samples:
                continue
            key = stats(samples["obtain_key"])
            whole = stats(samples["receive"])
            lines.append(
                f"| ({r['n']}, {r['t']}) | {case} | {key['count']} | "
                f"{_seconds(key.get('median'))} s | {_seconds(key.get('max'))} s | "
                f"{_seconds(whole.get('median'))} s | {_seconds(whole.get('max'))} s |"
            )
    return "\n".join(lines)


def environment_lines(results: list[dict]) -> str:
    seen = []
    for r in results:
        env = r["environment"]
        line = (
            f"- ({r['n']}, {r['t']}): {env['where']}, {env['cpus']} CPUs, kind {env['kind']}, "
            f"client timeout {r['timeout']:.0f} s, commit {env['commit'][:7]}"
        )
        seen.append(line)
    return "\n".join(seen)


def summarize(results: list[dict]) -> str:
    return "\n\n".join(
        [
            "Pod rebuild (delete -> replacement Ready / -> /extract answers again):",
            rebuild_table(results),
            f"Key retrieval latency ({FILE_SIZE // 1024} KiB file):",
            latency_table(results),
            "Measured on:",
            environment_lines(results),
        ]
    )


# -- against the cluster ------------------------------------------------------


def _environment() -> dict[str, str | int]:
    on_ci = os.environ.get("GITHUB_ACTIONS") == "true"
    return {
        "where": (
            f"GitHub Actions {os.environ.get('RUNNER_OS', '')} runner "
            f"({os.environ.get('ImageOS', 'unknown image')})"
            if on_ci
            else f"local {platform.system()} {platform.machine()}"
        ),
        "cpus": os.cpu_count() or 0,
        "kind": os.environ.get("KIND_VERSION", "unknown"),
        "commit": os.environ.get("GITHUB_SHA", "unknown"),
    }


def measure_rebuild(i: int, extract_once) -> dict[str, float]:
    """Delete authority i's Pod; seconds from the delete to its replacement
    being Ready, and to /extract answering again after it first failed."""
    from kube import kubectl, ready_pods

    selector = f"app.kubernetes.io/instance=authority-{i}"
    old = {
        p["metadata"]["uid"]
        for p in json.loads(kubectl("get", "pod", "-l", selector, "-o", "json"))["items"]
    }
    marks: dict[str, float] = {}
    done = threading.Event()

    def poll_extract() -> None:
        failed = False
        while not done.is_set():
            ok = extract_once()
            now = time.monotonic()
            if not ok and not failed:
                failed = True
                marks["first_failure"] = now
            elif ok and failed:
                marks["extract"] = now
                return
            time.sleep(POLL)

    poller = threading.Thread(target=poll_extract, daemon=True)
    start = time.monotonic()
    kubectl("delete", "pod", f"authority-{i}-0", "--wait=false")
    poller.start()
    deadline = start + 180
    while "ready" not in marks:
        if any(p["metadata"]["uid"] not in old for p in ready_pods(selector)):
            marks["ready"] = time.monotonic()
        elif time.monotonic() > deadline:
            raise AssertionError(f"authority-{i}'s replacement never turned Ready")
        else:
            time.sleep(POLL)
    poller.join(timeout=max(deadline - time.monotonic(), 1))
    done.set()
    if "extract" not in marks:
        raise AssertionError(f"authority-{i} never answered /extract again")
    return {
        "authority": i,
        "ready": marks["ready"] - start,
        "extract": marks["extract"] - start,
        "stopped_answering": marks["first_failure"] - start,
    }


def _scale(i: int, replicas: int) -> None:
    from kube import kubectl, ready_pods, wait_until

    selector = f"app.kubernetes.io/instance=authority-{i}"
    kubectl("scale", "statefulset", f"authority-{i}", f"--replicas={replicas}")
    if replicas:
        wait_until(lambda: bool(ready_pods(selector)), f"authority-{i} to be Ready")
    else:
        wait_until(
            lambda: not json.loads(kubectl("get", "pod", "-l", selector, "-o", "json"))["items"],
            f"authority-{i}'s Pod to be gone",
        )


def run(rounds: int, samples: int, silent_samples: int, timeout: float) -> dict:
    import httpx
    import smoke_test
    from cluster import SECRETS

    from client import keys, vault

    public = keys.load_public(SECRETS / "public.json")
    n, t = public.n, public.k
    base = smoke_test.DEFAULT_BASE
    endpoints = {i: f"{base}/authority/{i}" for i in range(1, n + 1)}
    config = vault.Config(
        auth_url=f"{base}/auth",
        api_url=f"{base}/api",
        authorities=endpoints,
        public=public,
        verify=str(SECRETS / "tls.crt"),
        timeout=timeout,
    )
    alice, bob = smoke_test._sign_in(config, "alice"), smoke_test._sign_in(config, "bob")
    plaintext = secrets.token_bytes(FILE_SIZE)
    file_id = vault.send(config, bob, "alice@example.com", plaintext)["id"]
    with vault._http(config, alice) as http:
        gamma, td = vault._request_tags(config, http)
    print(f"n={n}, t={t}: signed in, sent a {FILE_SIZE // 1024} KiB file", flush=True)

    # -- rebuild
    rebuild = []
    with httpx.Client(timeout=2.0, verify=config.verify) as http:
        for r in range(rounds):
            i = r % n + 1

            def extract_once(i: int = i) -> bool:
                return keys._request_share(http, endpoints[i], i, gamma[i]) is not None

            result = measure_rebuild(i, extract_once)
            rebuild.append(result)
            print(
                f"  rebuild {r + 1}/{rounds} authority-{i}: Ready {result['ready']:.2f} s, "
                f"/extract {result['extract']:.2f} s",
                flush=True,
            )
            time.sleep(2)

    # -- latency
    def sample(cfg: vault.Config, count: int) -> dict[str, list[float]]:
        out: dict[str, list[float]] = {"obtain_key": [], "receive": []}
        for _ in range(count):
            started = time.perf_counter()
            keys.obtain_key(
                cfg.public, cfg.authorities, gamma, td, timeout=cfg.timeout, verify=cfg.verify
            )
            out["obtain_key"].append(time.perf_counter() - started)
            started = time.perf_counter()
            if vault.receive(cfg, alice, file_id) != plaintext:
                raise AssertionError("plaintext mismatch")
            out["receive"].append(time.perf_counter() - started)
        return out

    sample(config, 2)  # warm up connections and caches; not kept
    latency = {"all-up": sample(config, samples)}
    print(f"  all-up: {samples} samples", flush=True)

    _scale(n, 0)
    try:
        time.sleep(3)  # the Gateway stops routing to the removed endpoint
        latency["one-down"] = sample(config, samples)
        print(f"  one-down: {samples} samples", flush=True)
    finally:
        _scale(n, 1)

    silent = vault.Config(
        auth_url=config.auth_url,
        api_url=config.api_url,
        authorities={**endpoints, n: f"{SILENT}/authority/{n}"},
        public=public,
        verify=config.verify,
        timeout=timeout,
    )
    latency["one-silent"] = sample(silent, silent_samples)
    print(f"  one-silent: {silent_samples} samples", flush=True)

    return {
        "n": n,
        "t": t,
        "timeout": timeout,
        "file_size": FILE_SIZE,
        "environment": _environment(),
        "rebuild": rebuild,
        "latency": latency,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    measure = commands.add_parser("run", help="measure the running cluster")
    measure.add_argument("--rounds", type=int, default=10, help="Pod deletions (default 10)")
    measure.add_argument(
        "--samples", type=int, default=20, help="latency samples per case (default 20)"
    )
    measure.add_argument(
        "--silent-samples", type=int, default=3, help="one-silent samples (default 3)"
    )
    measure.add_argument(
        "--timeout", type=float, default=10.0, help="client timeout in seconds (default 10)"
    )
    measure.add_argument("--out", type=Path, required=True, help="where to write the results")
    tables = commands.add_parser("summarize", help="print the tables from result files")
    tables.add_argument("files", type=Path, nargs="+")
    args = parser.parse_args()

    if args.command == "summarize":
        print(summarize([json.loads(f.read_text("utf-8")) for f in args.files]))
        return
    result = run(args.rounds, args.samples, args.silent_samples, args.timeout)
    args.out.write_text(json.dumps(result, indent=2), "utf-8")
    print(summarize([result]))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"measure FAILED: {exc!r}")
