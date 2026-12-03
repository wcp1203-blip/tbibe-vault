"""The kind cluster's key material: generated once, never overwritten, and
turned into Secrets that keep each authority's share apart."""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path

import pytest

_DEPLOY = Path(__file__).resolve().parent.parent / "deploy"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


keymaterial = _load("keymaterial", _DEPLOY / "keymaterial.py")
cluster = _load("cluster", _DEPLOY / "k8s" / "cluster.py")


@pytest.fixture(scope="module", params=[(3, 2), (5, 3)], ids=["n3-t2", "n5-t3"])
def material(request, tmp_path_factory):
    n, t = request.param
    directory = tmp_path_factory.mktemp(f"secrets-{n}-{t}")
    settings = keymaterial.generate(directory, n=n, t=t)
    (directory / "settings.json").write_text(json.dumps(settings), "ascii")
    return directory


def _n(material: Path) -> int:
    return json.loads((material / "public.json").read_text("ascii"))["n"]


@pytest.mark.parametrize(("n", "t"), [(3, 1), (3, 4), (1, 1)])
def test_generate_refuses_a_threshold_that_protects_nothing(n, t, tmp_path):
    with pytest.raises(ValueError):
        keymaterial.generate(tmp_path / "secrets", n=n, t=t)
    assert not (tmp_path / "secrets").exists()


def _decoded(obj: dict) -> dict[str, bytes]:
    return {key: base64.b64decode(value) for key, value in obj["data"].items()}


def test_generate_refuses_to_overwrite(material):
    before = (material / "authority-1.share").read_bytes()
    with pytest.raises(FileExistsError):
        keymaterial.generate(material)
    assert (material / "authority-1.share").read_bytes() == before


def test_each_share_is_alone_in_its_own_secret(material):
    objects = {obj["metadata"]["name"]: obj for obj in cluster.key_material_objects(material)}
    indices = range(1, _n(material) + 1)
    shares = {(material / f"authority-{i}.share").read_bytes() for i in indices}
    assert len(shares) == len(indices)
    for i in indices:
        assert _decoded(objects[f"authority-{i}-share"]) == {
            "share": (material / f"authority-{i}.share").read_bytes()
        }
    for name, obj in objects.items():
        if obj["kind"] == "Secret" and not name.startswith("authority-"):
            assert shares.isdisjoint(_decoded(obj).values()), f"{name} holds a share"
        if obj["kind"] == "ConfigMap":
            assert not any(s.decode().strip() in str(obj["data"]) for s in shares), name


def test_everything_lands_in_the_namespace(material):
    for obj in cluster.key_material_objects(material):
        assert obj["metadata"]["namespace"] == cluster.NAMESPACE


def test_secrets_and_config_match_the_files(material):
    objects = {obj["metadata"]["name"]: obj for obj in cluster.key_material_objects(material)}
    settings = json.loads((material / "settings.json").read_text("ascii"))

    tls = objects["gateway-tls"]
    assert tls["type"] == "kubernetes.io/tls"
    assert _decoded(tls)["tls.key"] == (material / "tls.key").read_bytes()
    assert _decoded(objects["auth-keys"])["ica.key"] == (material / "ica.key").read_bytes()
    assert _decoded(objects["api-s3-credentials"])["AWS_SECRET_ACCESS_KEY"] == (
        settings["S3_SECRET_KEY"].encode()
    )
    s3_config = json.loads(_decoded(objects["storage-s3-config"])["seaweedfs_s3_config"])
    assert s3_config["identities"][0]["credentials"][0]["accessKey"] == settings["S3_ACCESS_KEY"]

    public = objects["public-params"]["data"]
    assert json.loads(public["public.json"]) == json.loads(
        (material / "public.json").read_text("ascii")
    )
    assert public["ICA_PUBLIC_KEY"] == settings["ICA_PUBLIC_KEY"]
    assert objects["oauth"]["data"]["GITHUB_WEB_URL"] == keymaterial.FAKE_OAUTH_URL


def test_real_github_settings(tmp_path):
    secret_file = tmp_path / "client_secret"
    secret_file.write_text("s3cret\n", "ascii")
    directory = tmp_path / "secrets"
    settings = keymaterial.generate(directory, "client-id", secret_file)
    (directory / "settings.json").write_text(json.dumps(settings), "ascii")

    assert not keymaterial.uses_fake_oauth(settings)
    objects = {obj["metadata"]["name"]: obj for obj in cluster.key_material_objects(directory)}
    assert objects["oauth"]["data"] == {
        "GITHUB_CLIENT_ID": "client-id",
        "GITHUB_WEB_URL": "https://github.com",
        "GITHUB_API_URL": "https://api.github.com",
    }
    assert _decoded(objects["auth-keys"])["github_client_secret"].strip() == b"s3cret"


def test_fake_github_sends_browsers_through_the_entry_point(tmp_path):
    directory = tmp_path / "secrets"
    settings = keymaterial.generate(directory)
    (directory / "settings.json").write_text(json.dumps(settings), "ascii")

    assert keymaterial.uses_fake_oauth(settings)
    objects = {obj["metadata"]["name"]: obj for obj in cluster.key_material_objects(directory)}
    assert objects["oauth"]["data"]["GITHUB_BROWSER_URL"] == "/fake-github"
    assert objects["oauth"]["data"]["GITHUB_WEB_URL"] == "http://fake-github:8000"


def test_client_config_loads_and_goes_through_the_entry_point(material, tmp_path):
    from client import vault

    client_dir = tmp_path / "client"
    client_dir.mkdir()
    (client_dir / "token").write_text("stale\n", "ascii")
    path = keymaterial.write_client_config(material, client_dir, "https://localhost:8443")
    config = vault.Config.load(path)
    n = _n(material)
    assert config.auth_url == "https://localhost:8443/auth"
    assert config.api_url == "https://localhost:8443/api"
    expected = {i: f"https://localhost:8443/authority/{i}" for i in range(1, n + 1)}
    assert config.authorities == expected
    assert config.public.n == n
    assert config.verify == str(client_dir / "tls.crt")
    assert (client_dir / "tls.crt").read_bytes() == (material / "tls.crt").read_bytes()
    assert not (client_dir / "token").exists(), "a token from an earlier stack was kept"
    # Only public material: no share, signing key or credential is copied.
    assert sorted(p.name for p in client_dir.iterdir()) == ["config.json", "public.json", "tls.crt"]


def test_compose_client_home_is_git_ignored():
    ignored = (_DEPLOY.parent / ".gitignore").read_text("utf-8").splitlines()
    assert "deploy/compose/client/" in ignored
