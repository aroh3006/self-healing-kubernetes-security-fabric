"""In-process event bus feeding the SSE endpoint."""
from __future__ import annotations

import asyncio
import threading
from collections import deque
from typing import Any


class EventBus:
    def __init__(self, backlog: int = 200):
        self._subs: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = set()
        self._lock = threading.Lock()
        self.recent: deque[dict] = deque(maxlen=backlog)
        self._seq = 0

    def publish(self, topic: str, data: Any) -> None:
        with self._lock:
            self._seq += 1
            msg = {"id": self._seq, "topic": topic, "data": data}
            self.recent.append(msg)
            subs = list(self._subs)
        for loop, q in subs:
            try:
                loop.call_soon_threadsafe(self._offer, q, msg)
            except RuntimeError:
                self.unsubscribe(loop, q)

    @staticmethod
    def _offer(q: asyncio.Queue, msg: dict) -> None:
        if q.full():
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                pass
        q.put_nowait(msg)

    def subscribe(self) -> tuple[asyncio.AbstractEventLoop, asyncio.Queue]:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        with self._lock:
            self._subs.add((loop, q))
        return loop, q

    def unsubscribe(self, loop, q) -> None:
        with self._lock:
            self._subs.discard((loop, q))
