"""Database engine and a small JSON document store."""
from __future__ import annotations

import threading
from typing import Any

from sqlalchemy import create_engine, delete, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from ..models.db import Base, Doc
from .util import now_iso


def make_engine(url: str) -> Engine:
    if url.startswith("sqlite"):
        kwargs: dict[str, Any] = {"connect_args": {"check_same_thread": False}}
        if ":memory:" in url or url.endswith("sqlite://"):
            kwargs["poolclass"] = StaticPool
        return create_engine(url, **kwargs)
    return create_engine(url, pool_pre_ping=True)


def init_db(engine: Engine) -> None:
    Base.metadata.create_all(engine)


class DocStore:
    """Persistent JSON documents keyed by (kind, id). Thread safe."""

    def __init__(self, engine: Engine):
        self.engine = engine
        self._sm = sessionmaker(engine, expire_on_commit=False)
        self._lock = threading.RLock()

    def session(self) -> Session:
        return self._sm()

    def put(self, kind: str, id: str, payload: dict, cluster_id: str = "") -> None:
        with self._lock, self._sm() as s:
            row = s.get(Doc, (kind, id))
            if row is None:
                s.add(Doc(kind=kind, id=id, cluster_id=cluster_id, created_at=now_iso(), payload=payload))
            else:
                row.payload = payload
            s.commit()

    def get(self, kind: str, id: str) -> dict | None:
        with self._lock, self._sm() as s:
            row = s.get(Doc, (kind, id))
            return dict(row.payload) if row else None

    def list(self, kind: str, cluster_id: str | None = None, limit: int = 500, newest_first: bool = True) -> list[dict]:
        with self._lock, self._sm() as s:
            q = select(Doc).where(Doc.kind == kind)
            if cluster_id:
                q = q.where(Doc.cluster_id == cluster_id)
            q = q.order_by(Doc.created_at.desc() if newest_first else Doc.created_at.asc()).limit(limit)
            return [dict(r.payload) for r in s.scalars(q)]

    def count(self, kind: str) -> int:
        with self._lock, self._sm() as s:
            from sqlalchemy import func

            return s.scalar(select(func.count()).select_from(Doc).where(Doc.kind == kind)) or 0

    def clear_kind(self, kind: str) -> None:
        with self._lock, self._sm() as s:
            s.execute(delete(Doc).where(Doc.kind == kind))
            s.commit()
