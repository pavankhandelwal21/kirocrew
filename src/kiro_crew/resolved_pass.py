"""Path resolutions shared inside one read or write pass.

A ledger read or a crew log fold checks the same few directories many times: the data
home, the crew log kind root, the unit's directory, the ledger's control directory.
Each check is a ``realpath``, one ``lstat`` per path component, and each syscall gives
up the GIL. Twenty sessions doing that at once queue on the GIL, so a pass resolves
each of those paths once and reuses the answer until the pass ends.

The scope is one pass on one thread (a context variable), never the process: a data
home that changes between passes (a test, a profile switch) is resolved afresh by the
next pass, and every key names the data home it was resolved under. The first check of
a pass always runs, so a directory swapped for a link between two passes is refused.
Inside a pass a swap goes unseen until the pass ends; the crew log root is hidden from
sandboxed processes, so only a writer that could already write the record itself could
make one.
"""

from __future__ import annotations

import functools
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import TypeVar

_T = TypeVar("_T")

#: This pass's resolved values by key, or ``None`` outside a pass.
_memo: "ContextVar[dict[tuple[str, ...], object] | None]" = ContextVar(
    "kiro_crew_resolved_pass", default=None
)


@contextmanager
def resolved_pass() -> Iterator[None]:
    """Share path resolutions inside this block. A nested block reuses the outer one."""
    if _memo.get() is not None:
        yield
        return
    token = _memo.set({})
    try:
        yield
    finally:
        _memo.reset(token)


def once_per_pass(key: "tuple[str, ...]", compute: "Callable[[], _T]") -> _T:
    """``compute()``, or the value it gave for *key* earlier in this pass.

    Outside a pass it simply runs. A ``compute`` that raises stores nothing, so a
    refusal is re-checked on the next call.
    """
    memo = _memo.get()
    if memo is None:
        return compute()
    if key in memo:
        return memo[key]  # type: ignore[return-value]
    value = compute()
    memo[key] = value
    return value


def held(key: "tuple[str, ...]") -> "object | None":
    """The value stored for *key* in this pass, or ``None``."""
    memo = _memo.get()
    return None if memo is None else memo.get(key)


def hold(key: "tuple[str, ...]", value: object) -> None:
    """Store *value* for *key* for the rest of this pass; a no-op outside a pass."""
    memo = _memo.get()
    if memo is not None:
        memo[key] = value


def in_one_pass(fn: "Callable[..., _T]") -> "Callable[..., _T]":
    """Run each call of *fn* as one pass (:func:`resolved_pass`)."""

    @functools.wraps(fn)
    def wrapper(*args: object, **kwargs: object) -> _T:
        with resolved_pass():
            return fn(*args, **kwargs)

    return wrapper
