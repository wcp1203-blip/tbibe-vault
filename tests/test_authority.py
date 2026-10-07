"""Key authority service: issuing, the signature gate, input validation."""

from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

from services import dealer
from services.authority.app import Settings, create_app
from tbibe import primitives as pr
from tbibe import scheme as tb

IDENTITY = b"alice@example.com"


@pytest.fixture(scope="module")
def env():
    setup = tb.kgc_setup(3, 2)
    ik, vk = tb.ica_setup()
    settings = Settings(index=1, sk_share=setup.sk_shares[1], vk_ica=vk)
    return setup, ik, TestClient(create_app(settings))


def _body(tag: tb.CertTag) -> dict:
    return {"u": pr.serialize_G1(tag.u_i).hex(), "sigma": tag.sigma_i.hex()}


def test_healthz(env):
    _, _, client = env
    assert client.get("/healthz").json() == {"status": "ok"}


def test_public_matches_published_keys(env):
    setup, _, client = env
    body = client.get("/public").json()
    assert body["index"] == 1
    assert body["v"] == pr.serialize_G2(setup.vk[1]).hex()
    assert body["w"] == pr.serialize_G1(setup.wk[1]).hex()


def test_extract_returns_a_share_that_verifies(env):
    setup, ik, client = env
    gamma, _ = tb.ica_cert(IDENTITY, [1], ik)
    response = client.post("/extract", json=_body(gamma[1]))
    assert response.status_code == 200
    body = response.json()
    assert body["index"] == 1
    mu_i = pr.deserialize_G1(bytes.fromhex(body["mu"]))
    assert tb.share_verify(setup.pk, gamma[1].u_i, mu_i, setup.vk[1])


def test_extract_refuses_unsigned_or_foreign_tags(env):
    _, ik, client = env
    gamma, _ = tb.ica_cert(IDENTITY, [1], ik)
    good = _body(gamma[1])

    flipped = bytearray(gamma[1].sigma_i)
    flipped[0] ^= 0xFF
    other_ik, _ = tb.ica_setup()
    foreign, _ = tb.ica_cert(IDENTITY, [1], other_ik)
    unsigned_point = pr.serialize_G1(pr.scalar_mult_G1(pr.G1, 7)).hex()

    for body in (
        {**good, "sigma": bytes(flipped).hex()},
        {**good, "sigma": ""},
        {**good, "u": unsigned_point},
        _body(foreign[1]),
    ):
        assert client.post("/extract", json=body).status_code == 403


def test_extract_rejects_malformed_input(env):
    _, ik, client = env
    assert client.post("/extract", json={"u": "zz", "sigma": "zz"}).status_code == 400
    assert client.post("/extract", json={"u": "00"}).status_code == 422

    # Even a tag the ICA did sign is refused if it is not a usable G1 point.
    for raw in (b"\x01" * 48, pr.serialize_G1(pr.Z1), b"short"):
        body = {"u": raw.hex(), "sigma": pr.ed25519_sign(ik, raw).hex()}
        assert client.post("/extract", json=body).status_code == 400


def test_settings_from_env(tmp_path, monkeypatch):
    dealer.deal(3, 2, tmp_path)
    _, vk = tb.ica_setup()
    raw_vk = vk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setenv("AUTHORITY_INDEX", "2")
    monkeypatch.setenv("AUTHORITY_SHARE_FILE", str(tmp_path / "authority-2.share"))
    monkeypatch.setenv("ICA_PUBLIC_KEY", raw_vk.hex())

    client = TestClient(create_app(Settings.from_env()))
    public = json.loads((tmp_path / "public.json").read_text())
    assert (public["n"], public["k"]) == (3, 2)
    assert client.get("/public").json() == {
        "index": 2,
        "v": public["vk"]["2"],
        "w": public["wk"]["2"],
    }


def test_dealer_refuses_to_overwrite(tmp_path):
    dealer.deal(3, 2, tmp_path)
    with pytest.raises(FileExistsError):
        dealer.deal(3, 2, tmp_path)
