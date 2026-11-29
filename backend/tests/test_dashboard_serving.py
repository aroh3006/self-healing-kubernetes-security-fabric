import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import make_settings


DATA = Path(__file__).resolve().parents[2] / "data"


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(dir=DATA, prefix="tmp-") as d:
        yield Path(d)


@pytest.fixture
def site(tmp_path):
    root = tmp_path / "dist"
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text("<html>dashboard</html>", encoding="utf-8")
    (root / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
    (root / "favicon.txt").write_text("icon", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("outside", encoding="utf-8")
    return root


@pytest.fixture
def client(site):
    with TestClient(create_app(make_settings(static_dir=str(site)))) as c:
        yield c


def test_root_and_client_routes_get_the_dashboard(client):
    assert "dashboard" in client.get("/").text
    assert "dashboard" in client.get("/incidents").text  # client side route


def test_assets_and_files_are_served(client):
    assert client.get("/assets/app.js").text == "console.log(1)"
    assert client.get("/favicon.txt").text == "icon"


def test_api_and_docs_are_not_shadowed(client):
    assert client.get("/api/v1/health").json()["status"] == "ok"
    assert client.get("/openapi.json").json()["info"]["title"]
    r = client.get("/api/v1/does-not-exist")
    assert r.status_code == 404 and "dashboard" not in r.text


def test_path_traversal_never_leaves_the_static_dir(client):
    for p in ("/../secret.txt", "/%2e%2e/secret.txt", "/..%2fsecret.txt", "/assets/../../secret.txt"):
        assert "outside" not in client.get(p).text, p


def test_missing_index_is_a_clear_error(tmp_path):
    with pytest.raises(RuntimeError, match="index.html"):
        create_app(make_settings(static_dir=str(tmp_path)))


def test_no_static_dir_means_api_only():
    with TestClient(create_app(make_settings())) as c:
        assert c.get("/").status_code == 404
