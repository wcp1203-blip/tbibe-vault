"""Operation counter for the primitive layer.

Per `00-common-conventions.md`: every primitive call must be countable, not
just timeable, and counting must be exact -- including operations whose
measured time is below 0.1 ms. Counting is switched on with the `counting()`
context manager; outside of it, `bump()` is a no-op so timing runs pay no
counting overhead. Counters are scoped per phase per scheme by simply using
one `OpCounter` instance per phase/scheme and running that phase inside its
own `counting()` block -- counting is never left on globally.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, fields

FIELD_NAMES = (
    # pairing internals
    "T_ml", "T_fe", "T_p",
    # exponentiation / scalar multiplication
    "T_e1", "T_e2", "T_eT",
    # group multiplication / addition
    "T_s1", "T_s2", "T_sT",
    # hashing
    "T_h", "T_hZp",
    # Zp arithmetic
    "T_m", "T_inv",
    # signatures
    "T_sign", "T_verify", "T_sigkg",
)


@dataclass
class OpCounter:
    T_ml: int = 0
    T_fe: int = 0
    T_p: int = 0
    T_e1: int = 0
    T_e2: int = 0
    T_eT: int = 0
    T_s1: int = 0
    T_s2: int = 0
    T_sT: int = 0
    T_h: int = 0
    T_hZp: int = 0
    T_m: int = 0
    T_inv: int = 0
    T_sign: int = 0
    T_verify: int = 0
    T_sigkg: int = 0

    def reset(self) -> None:
        for name in FIELD_NAMES:
            setattr(self, name, 0)

    def add(self, other: OpCounter) -> None:
        for name in FIELD_NAMES:
            setattr(self, name, getattr(self, name) + getattr(other, name))

    def as_dict(self) -> dict:
        return {name: getattr(self, name) for name in FIELD_NAMES}

    def __add__(self, other: OpCounter) -> OpCounter:
        result = OpCounter(**self.as_dict())
        result.add(other)
        return result


assert tuple(f.name for f in fields(OpCounter)) == FIELD_NAMES


_local = threading.local()


def _stack() -> list:
    if not hasattr(_local, "stack"):
        _local.stack = []
    return _local.stack


def current() -> OpCounter | None:
    """The active counter, or None if counting is switched off."""
    stack = _stack()
    return stack[-1] if stack else None


def bump(field: str, n: int = 1) -> None:
    """Increment `field` on the active counter. No-op if counting is off."""
    counter = current()
    if counter is not None:
        setattr(counter, field, getattr(counter, field) + n)


@contextmanager
def counting(counter: OpCounter | None = None) -> Iterator[OpCounter]:
    """Switch counting on for the duration of the block.

    Nested `counting()` blocks attribute to the innermost active counter, so
    a per-phase-per-scheme counter can be swapped in for exactly the code
    that phase runs.
    """
    if counter is None:
        counter = OpCounter()
    stack = _stack()
    stack.append(counter)
    try:
        yield counter
    finally:
        stack.pop()
