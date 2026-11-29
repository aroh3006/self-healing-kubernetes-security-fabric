import logging

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.services.platform import Platform
from app.simulator.demo import build_demo_cluster

logging.disable(logging.CRITICAL)


def make_settings(**kw) -> Settings:
    base = dict(database_url="sqlite://", log_json=False, rate_limit_per_minute=0)
    base.update(kw)
    return Settings(**base)


@pytest.fixture
def settings():
    return make_settings()


@pytest.fixture
def platform(settings):
    return Platform(settings)


@pytest.fixture
def cluster(platform):
    return platform.cluster("cluster-01")


@pytest.fixture
def raw_cluster():
    return build_demo_cluster("cluster-x")


@pytest.fixture
def client(settings):
    app = create_app(settings)
    with TestClient(app) as c:
        c.app_ = app
        yield c


def event(cluster_id="cluster-01", ns="production", pod="", etype="process_exec", **attrs):
    return {"cluster_id": cluster_id, "namespace": ns, "pod": pod, "event_type": etype, "attributes": attrs, "source": "test"}


def pod_name(c, ns, app):
    return sorted(p.name for p in c.pods_of_app(ns, app))[0]
