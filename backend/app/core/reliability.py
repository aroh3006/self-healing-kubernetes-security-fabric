"""Retry and timeout helpers for remediation steps."""
from __future__ import annotations

import time
from typing import Callable, TypeVar

T = TypeVar("T")


class DeadlineExceeded(Exception):
    pass


class Deadline:
    def __init__(self, seconds: float):
        self.end = time.monotonic() + seconds

    def check(self, what: str = "operation") -> None:
        if time.monotonic() > self.end:
            raise DeadlineExceeded(f"{what} exceeded its time budget")


def retry(fn: Callable[[], T], attempts: int = 3, delay: float = 0.0, exceptions: tuple = (Exception,), on_retry: Callable[[int, Exception], None] | None = None) -> T:
    last: Exception | None = None
    for i in range(1, attempts + 1):
        try:
            return fn()
        except exceptions as e:  # noqa: PERF203
            last = e
            if on_retry:
                on_retry(i, e)
            if i < attempts and delay:
                time.sleep(delay * i)
    assert last is not None
    raise last
