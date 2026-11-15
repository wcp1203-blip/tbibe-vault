"""Fault-tolerance demo: take key authorities away while a client keeps
decrypting, and check every attempt came out the way the threshold says.

    python deploy/k8s/chaos.py                      # random seed, printed
    python deploy/k8s/chaos.py --seed 7             # same seed, same order
    python deploy/k8s/chaos.py --seed 1 --rounds 2 --hold 8    # short, as CI
    python deploy/k8s/chaos.py --seed 7 --plan      # print the plan only
    python deploy/k8s/chaos.py --report chaos.json  # also write the attempts

With n authorities and threshold t (from `deploy/k8s/secrets/public.json`),
one client signs in, is sent a file, and then downloads and decrypts it over
and over through the Gateway while these phases run in order:

    baseline     all n up                                  must decrypt
    delete-one   --rounds times, delete one random
                 authority's Pod and let its StatefulSet
                 replace it                                must decrypt
    exactly-t    n - t random authorities scaled to zero   must decrypt
    below-t      one more scaled to zero                   must be refused
                                                           (KeyRetrievalError)
    restored     all scaled back to one                    must decrypt
    node         one worker drained, everything
                 rescheduled onto the other                must decrypt once
                                                           it is all back

(delete-one only expects success when n - 1 >= t.) Each phase is judged on
the attempts that start and end inside its steady window: after the action
has taken effect and, where Pods came back, a few seconds for the Gateway to
route to them. Attempts in between are kept and shown, not judged. Which
authorities are deleted and scaled down comes from the seed alone, so a seed
gives the same order on every run; the plan is printed first.

The drained worker is the one without the storage Pod: the storage volume is
local to its node, so draining that node would leave storage Pending, which
says nothing about the authorities and needs a person to fix. The worker is
made schedulable again at the end.

At the end it prints a timeline, per-phase statistics and how long each
recovery took, and checks that every workload is Ready again and that no Pod
that was there all along was restarted. Exits non-zero if any judged attempt
or that last check went the wrong way. Run after `cluster.py up`.
"""

from __future__ import annotations

import argparse
import json
import random
import secrets
import statistics
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

OK, REFUSED = "decrypts", "refused"
SETTLE = 5.0  # seconds for the Gateway to route to Pods that just turned Ready
AUTHORITY = "app.kubernetes.io/component=authority"
STORAGE = "app.kubernetes.io/component=seaweedfs-all-in-one"
TRAEFIK_NAMESPACE = "traefik"


# -- the plan: from n, t and the seed alone -----------------------------------


@dataclass(frozen=True)
class Plan:
    seed: int
    n: int
    t: int
    deletions: list[int]  # authority whose Pod each delete-one round deletes
    down_to_t: list[int]  # scaled to zero for exactly-t, n - t of them
    below_t: int  # the one more for below-t

    def describe(self) -> str:
        return "\n".join(
            [
                f"seed {self.seed}: n={self.n}, t={self.t}",
                f"  delete-one: Pods of authorities {self.deletions}, one at a time",
                f"  exactly-t:  scale {self.down_to_t} to zero",
                f"  below-t:    scale {self.below_t} to zero as well",
                "  restored:   scale them all back",
                "  node:       drain the worker without the storage Pod",
            ]
        )


def make_plan(n: int, t: int, seed: int, rounds: int) -> Plan:
    if not 2 <= t <= n:
        raise ValueError(f"need 2 <= t <= n, got n={n}, t={t}")
    rng = random.Random(seed)
    authorities = list(range(1, n + 1))
    deletions = [rng.choice(authorities) for _ in range(rounds)]
    taken = rng.sample(authorities, n - t + 1)
    return Plan(seed, n, t, deletions, sorted(taken[:-1]), taken[-1])


# -- what happened ------------------------------------------------------------


@dataclass
class Attempt:
    start: float  # seconds since the run started
    end: float
    ok: bool
    error: str = ""  # exception type and message when not ok
    refused: bool = False  # KeyRetrievalError: below the threshold, as reported

    @property
    def seconds(self) -> float:
        return self.end - self.start


@dataclass
class Phase:
    name: str
    expect: str | None  # OK, REFUSED, or None for not judged
    start: float  # the action began
    steady: float | None = None  # judged window opens
    end: float | None = None
    events: list[tuple[float, str]] = field(default_factory=list)

    def judged(self, attempts: list[Attempt]) -> list[Attempt]:
        if self.expect is None or self.steady is None or self.end is None:
            return []
        return [a for a in attempts if a.start >= self.steady and a.end <= self.end]

    def overlapping(self, attempts: list[Attempt]) -> list[Attempt]:
        end = self.end if self.end is not None else float("inf")
        return [a for a in attempts if a.end > self.start and a.start < end]


def violations(phase: Phase, attempts: list[Attempt]) -> list[Attempt]:
    """Judged attempts that went the wrong way for the phase."""
    judged = phase.judged(attempts)
    if phase.expect == OK:
        return [a for a in judged if not a.ok]
    if phase.expect == REFUSED:
        return [a for a in judged if a.ok or not a.refused]
    return []


def recovery(phase: Phase, attempts: list[Attempt]) -> float | None:
    """Seconds from the phase's action to the first success that started
    after it and after its last failure, or None if it never decrypted."""
    inside = phase.overlapping(attempts)
    last_failure = max((a.start for a in inside if not a.ok), default=phase.start)
    after = [a for a in attempts if a.ok and a.start >= max(phase.start, last_failure)]
    return min(a.end for a in after) - phase.start if after else None


def report(plan: Plan, phases: list[Phase], attempts: list[Attempt]) -> tuple[str, bool]:
    """The timeline and statistics as text, and whether every judged attempt
    went the way its phase expects."""
    lines = [f"== timeline (seed {plan.seed}, n={plan.n}, t={plan.t})"]
    for phase in phases:
        for at, what in phase.events:
            lines.append(f"  {at:7.1f}s  [{phase.name}] {what}")
        failed = [a for a in phase.overlapping(attempts) if not a.ok]
        if failed:
            lines.append(
                f"  {failed[0].start:7.1f}s  [{phase.name}] failures from here to "
                f"{failed[-1].end:.1f}s: {len(failed)}"
            )

    lines.append("== per phase")
    lines.append(
        f"  {'phase':<11} {'expect':<9} {'attempts':>8} {'ok':>4} {'fail':>5} "
        f"{'judged':>6} {'wrong':>5} {'p50 s':>6} {'max s':>6} {'recover s':>9}"
    )
    good = True
    for phase in phases:
        inside = phase.overlapping(attempts)
        wrong = violations(phase, attempts)
        good = good and not wrong
        seconds = [a.seconds for a in inside if a.ok]
        rec = recovery(phase, attempts) if phase.expect == OK else None
        lines.append(
            f"  {phase.name:<11} {phase.expect or '-':<9} {len(inside):>8} "
            f"{sum(a.ok for a in inside):>4} {sum(not a.ok for a in inside):>5} "
            f"{len(phase.judged(attempts)):>6} {len(wrong):>5} "
            f"{statistics.median(seconds) if seconds else 0:>6.2f} "
            f"{max(seconds, default=0):>6.2f} "
            f"{'-' if rec is None else f'{rec:.1f}':>9}"
        )
        for a in wrong[:3]:
            lines.append(f"      wrong at {a.start:.1f}s: {a.error or 'decrypted'}")
        if phase.expect == REFUSED:
            reasons = {a.error for a in phase.judged(attempts) if a.refused}
            for reason in sorted(reasons):
                lines.append(f"      refused with: {reason}")

    total = len(attempts)
    ok = sum(a.ok for a in attempts)
    lines.append(f"== {ok} of {total} attempts decrypted ({100 * ok / max(total, 1):.0f}%)")
    return "\n".join(lines), good


# -- driving the cluster ------------------------------------------------------


class Client(threading.Thread):
    """Downloads and decrypts the same file until stopped, recording each
    attempt."""

    def __init__(self, origin: float, receive) -> None:
        super().__init__(daemon=True)
        self.origin, self.receive = origin, receive
        self.attempts: list[Attempt] = []
        self.stopping = threading.Event()

    def run(self) -> None:
        from client import keys

        while not self.stopping.is_set():
            start = time.monotonic() - self.origin
            try:
                self.receive()
                attempt = Attempt(start, time.monotonic() - self.origin, ok=True)
            except keys.KeyRetrievalError as exc:
                attempt = Attempt(
                    start, time.monotonic() - self.origin, False, f"KeyRetrievalError: {exc}", True
                )
            except Exception as exc:
                attempt = Attempt(start, time.monotonic() - self.origin, False, repr(exc))
            self.attempts.append(attempt)
            self.stopping.wait(0.5)


class Cluster:
    def __init__(self, origin: float) -> None:
        from kube import kubectl, ready_pods, wait_until

        self.kubectl, self.ready_pods, self.wait_until = kubectl, ready_pods, wait_until
        self.origin = origin

    def now(self) -> float:
        return time.monotonic() - self.origin

    def _pods(self, selector: str, namespace: str | None = None) -> list[dict]:
        args = ("get", "pod", "-l", selector, "-o", "json")
        kwargs = {"namespace": namespace} if namespace else {}
        return json.loads(self.kubectl(*args, **kwargs))["items"]

    def _authority_ready(self, i: int) -> bool:
        return bool(self.ready_pods(f"app.kubernetes.io/instance=authority-{i}"))

    def delete_pod(self, i: int) -> None:
        old = self._pods(f"app.kubernetes.io/instance=authority-{i}")
        uids = {p["metadata"]["uid"] for p in old}
        self.kubectl("delete", "pod", f"authority-{i}-0", "--wait=false")

        def replaced() -> bool:
            return any(
                p["metadata"]["uid"] not in uids
                for p in self.ready_pods(f"app.kubernetes.io/instance=authority-{i}")
            )

        self.wait_until(replaced, f"authority-{i}-0 to be replaced")

    def scale(self, i: int, replicas: int) -> None:
        self.kubectl("scale", "statefulset", f"authority-{i}", f"--replicas={replicas}")
        if replicas:
            self.wait_until(lambda: self._authority_ready(i), f"authority-{i} to be Ready")
        else:
            self.wait_until(
                lambda: not self._pods(f"app.kubernetes.io/instance=authority-{i}"),
                f"authority-{i}'s Pod to be gone",
            )

    def workers(self) -> list[str]:
        nodes = json.loads(self.kubectl("get", "node", "-o", "json"))["items"]
        return sorted(
            node["metadata"]["name"]
            for node in nodes
            if "node-role.kubernetes.io/control-plane" not in node["metadata"]["labels"]
        )

    def worker_to_drain(self) -> str:
        storage_nodes = {p["spec"].get("nodeName") for p in self._pods(STORAGE)}
        candidates = [w for w in self.workers() if w not in storage_nodes]
        if not candidates:
            raise RuntimeError("every worker has a storage Pod; none can be drained")
        return candidates[0]

    def drain(self, node: str) -> None:
        self.kubectl(
            "drain", node, "--ignore-daemonsets", "--delete-emptydir-data", "--timeout=180s"
        )

    def uncordon(self, node: str) -> None:
        self.kubectl("uncordon", node)

    def _unready_workloads(self) -> list[str]:
        unready = []
        for namespace in (None, TRAEFIK_NAMESPACE):
            kwargs = {"namespace": namespace} if namespace else {}
            items = json.loads(
                self.kubectl("get", "deployment,statefulset", "-o", "json", **kwargs)
            )["items"]
            for item in items:
                want = item["spec"].get("replicas", 1)
                if item["status"].get("readyReplicas", 0) < want:
                    unready.append(f"{item['kind']}/{item['metadata']['name']}")
        return unready

    def wait_all_ready(self) -> None:
        self.wait_until(lambda: not self._unready_workloads(), "every workload to be Ready", 300)

    def restarts(self) -> dict[str, tuple[str, int]]:
        """Container restarts so far, per Pod UID: a replaced Pod has a new
        UID, so only Pods that were there all along compare."""
        pods = self._pods("app.kubernetes.io/part-of=tbibe-vault")
        return {
            p["metadata"]["uid"]: (
                p["metadata"]["name"],
                sum(c["restartCount"] for c in p["status"].get("containerStatuses", [])),
            )
            for p in pods
        }


def run(plan: Plan, hold: float, report_path: Path | None) -> bool:
    import smoke_test
    from cluster import SECRETS

    from client import keys, vault

    public = keys.load_public(SECRETS / "public.json")
    base = smoke_test.DEFAULT_BASE
    config = vault.Config(
        auth_url=f"{base}/auth",
        api_url=f"{base}/api",
        authorities={i: f"{base}/authority/{i}" for i in range(1, public.n + 1)},
        public=public,
        verify=str(SECRETS / "tls.crt"),
        timeout=5.0,
    )
    alice, bob = smoke_test._sign_in(config, "alice"), smoke_test._sign_in(config, "bob")
    plaintext = secrets.token_bytes(16 * 1024)
    file_id = vault.send(config, bob, "alice@example.com", plaintext)["id"]

    def receive() -> None:
        if vault.receive(config, alice, file_id) != plaintext:
            raise AssertionError("plaintext mismatch")

    origin = time.monotonic()
    cluster = Cluster(origin)
    before = cluster.restarts()
    client = Client(origin, receive)
    phases: list[Phase] = []
    drained: str | None = None
    scaled: list[int] = []

    def phase(name: str, expect: str | None) -> Phase:
        if phases:
            phases[-1].end = cluster.now()
        p = Phase(name, expect, cluster.now())
        phases.append(p)
        return p

    def note(p: Phase, what: str) -> None:
        p.events.append((cluster.now(), what))
        print(f"  {cluster.now():7.1f}s  [{p.name}] {what}", flush=True)

    def hold_steady(p: Phase, settle: float = 0.0) -> None:
        time.sleep(settle)
        p.steady = cluster.now()
        note(p, f"steady, holding {hold:.0f}s")
        time.sleep(hold)

    client.start()
    try:
        p = phase("baseline", OK)
        hold_steady(p)

        p = phase("delete-one", OK if plan.n - 1 >= plan.t else None)
        p.steady = p.start
        for i in plan.deletions:
            note(p, f"delete authority-{i}-0")
            cluster.delete_pod(i)
            note(p, f"authority-{i}-0 replaced and Ready")
            time.sleep(min(hold, 5.0))

        p = phase("exactly-t", OK)
        for i in plan.down_to_t:
            cluster.scale(i, 0)
            scaled.append(i)
        note(p, f"scaled {plan.down_to_t} to zero, {plan.t} of {plan.n} up")
        hold_steady(p)

        p = phase("below-t", REFUSED)
        cluster.scale(plan.below_t, 0)
        scaled.append(plan.below_t)
        note(p, f"scaled {plan.below_t} to zero as well, {plan.t - 1} of {plan.n} up")
        hold_steady(p)

        p = phase("restored", OK)
        note(p, f"scaling {sorted(scaled)} back to one")
        for i in reversed(scaled[:]):
            cluster.scale(i, 1)
            scaled.remove(i)
        note(p, f"all {plan.n} up")
        hold_steady(p, SETTLE)

        p = phase("node", OK)
        drained = cluster.worker_to_drain()
        note(p, f"drain {drained}")
        cluster.drain(drained)
        note(p, f"{drained} drained")
        cluster.wait_all_ready()
        note(p, "every workload Ready on the remaining nodes")
        hold_steady(p, SETTLE)
        phases[-1].end = cluster.now()
    finally:
        client.stopping.set()
        client.join(timeout=30)
        if phases and phases[-1].end is None:
            phases[-1].end = cluster.now()
        for i in scaled:
            cluster.scale(i, 1)
        if drained:
            cluster.uncordon(drained)

    text, good = report(plan, phases, client.attempts)
    print(text)

    cluster.wait_all_ready()
    after = cluster.restarts()
    restarted = {
        name: count - before[uid][1]
        for uid, (name, count) in after.items()
        if uid in before and count != before[uid][1]
    }
    if restarted:
        print(f"== FAILED: restarted while the authorities were away: {restarted}")
        good = False
    else:
        print("== every workload Ready, no Pod that stayed was restarted")

    if report_path:
        report_path.write_text(
            json.dumps(
                {
                    "plan": asdict(plan),
                    "phases": [asdict(p) for p in phases],
                    "attempts": [asdict(a) for a in client.attempts],
                },
                indent=2,
            ),
            "utf-8",
        )
    return good


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, help="random seed (default: a fresh one, printed)")
    parser.add_argument("--rounds", type=int, default=6, help="delete-one rounds (default 6)")
    parser.add_argument(
        "--hold", type=float, default=20, help="seconds each steady phase lasts (default 20)"
    )
    parser.add_argument("--plan", action="store_true", help="print the plan and stop")
    parser.add_argument("--report", type=Path, help="also write the attempts here as JSON")
    args = parser.parse_args()

    from cluster import SECRETS

    public = json.loads((SECRETS / "public.json").read_text("ascii"))
    seed = args.seed if args.seed is not None else secrets.randbelow(2**31)
    plan = make_plan(public["n"], public["k"], seed, args.rounds)
    print(plan.describe(), flush=True)
    if args.plan:
        return
    if not run(plan, args.hold, args.report):
        sys.exit(f"chaos FAILED (seed {seed})")
    print(f"chaos passed (seed {seed})")


if __name__ == "__main__":
    main()
