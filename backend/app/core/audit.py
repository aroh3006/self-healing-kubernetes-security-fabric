"""Append-only audit trail with hash chaining.

Each record stores the hash of the previous record. Editing or deleting a row
breaks the chain and verify() reports the first broken sequence number.
This makes tampering detectable. It does not prevent a database owner from
rewriting the whole chain. It is not a cryptographic immutability guarantee.
"""
from __future__ import annotations

import hashlib
import threading
from typing import Callable

from sqlalchemy import func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from ..models.db import AuditEntry
from .logging import redact
from .util import canonical_json, now_iso

GENESIS = "0" * 64


def _digest(prev: str, seq: int, ts: str, actor: str, action: str, resource: str, result: str, verification: str, details: dict) -> str:
    body = canonical_json([prev, seq, ts, actor, action, resource, result, verification, details])
    return hashlib.sha256(body.encode()).hexdigest()


class AuditLog:
    def __init__(self, engine: Engine):
        self._sm = sessionmaker(engine, expire_on_commit=False)
        self._lock = threading.RLock()
        self._listeners: list[Callable[[dict], None]] = []

    def subscribe(self, fn: Callable[[dict], None]) -> None:
        self._listeners.append(fn)

    def append(self, actor: str, action: str, resource: str, result: str = "ok", verification: str = "", details: dict | None = None) -> dict:
        details = redact(details or {})
        with self._lock, self._sm() as s:
            last = s.scalars(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1)).first()
            seq = (last.seq + 1) if last else 1
            prev = last.hash if last else GENESIS
            ts = now_iso()
            h = _digest(prev, seq, ts, actor, action, resource, result, verification, details)
            s.add(AuditEntry(seq=seq, ts=ts, actor=actor, action=action, resource=resource, result=result,
                             verification=verification, details=details, prev_hash=prev, hash=h))
            s.commit()
        rec = self._row_dict(seq, ts, actor, action, resource, result, verification, details, prev, h)
        for fn in self._listeners:
            try:
                fn(rec)
            except Exception:  # listeners must never break auditing
                pass
        return rec

    @staticmethod
    def _row_dict(seq, ts, actor, action, resource, result, verification, details, prev, h) -> dict:
        return {"seq": seq, "ts": ts, "actor": actor, "action": action, "resource": resource, "result": result,
                "verification": verification, "details": details, "prev_hash": prev, "hash": h}

    def list(self, limit: int = 200, offset: int = 0, action: str | None = None) -> list[dict]:
        with self._lock, self._sm() as s:
            q = select(AuditEntry).order_by(AuditEntry.seq.desc())
            if action:
                q = q.where(AuditEntry.action == action)
            rows = s.scalars(q.offset(offset).limit(limit)).all()
            return [self._row_dict(r.seq, r.ts, r.actor, r.action, r.resource, r.result, r.verification, r.details, r.prev_hash, r.hash) for r in rows]

    def count(self) -> int:
        with self._lock, self._sm() as s:
            return s.scalar(select(func.count()).select_from(AuditEntry)) or 0

    def verify(self) -> dict:
        with self._lock, self._sm() as s:
            prev = GENESIS
            expected_seq = 1
            n = 0
            for r in s.scalars(select(AuditEntry).order_by(AuditEntry.seq.asc())):
                n += 1
                if r.seq != expected_seq:
                    return {"valid": False, "checked": n, "first_bad_seq": expected_seq, "reason": "missing record"}
                if r.prev_hash != prev:
                    return {"valid": False, "checked": n, "first_bad_seq": r.seq, "reason": "chain link mismatch"}
                h = _digest(prev, r.seq, r.ts, r.actor, r.action, r.resource, r.result, r.verification, r.details)
                if h != r.hash:
                    return {"valid": False, "checked": n, "first_bad_seq": r.seq, "reason": "content hash mismatch"}
                prev = r.hash
                expected_seq += 1
            return {"valid": True, "checked": n, "first_bad_seq": None, "reason": None, "head": prev}
