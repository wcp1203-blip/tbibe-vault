"""Prometheus metrics of the three services (#48): they count, their labels
never carry an identity or a file id, and they are not on the service port."""

from __future__ import annotations

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from services import session
from services.api import app as api
from services.api.storage import MemoryStorage
from services.auth import app as auth
from services.auth.github import GitHubOAuth
from services.authority import app as authority
from services.metrics import UNMATCHED, Metrics
from tbibe import hybrid
from tbibe import primitives as pr
from tbibe import scheme as tb

ALICE = "alice@example.com"
SESSION_KEY = Ed25519PrivateKey.generate()


def _bearer() -> dict[str, str]:
    # Issued per test: a token made at import would expire during a long run.
    return {"Authorization": f"Bearer {session.issue(SESSION_KEY, ALICE, 60)}"}


def _value(client: TestClient, name: str, **labels: str) -> float:
    return client.app.state.metrics.registry.get_sample_value(name, labels) or 0.0


def _text(client: TestClient) -> str:
    return client.app.state.metrics.render().decode()


@pytest.fixture(scope="module")
def keys():
    return tb.kgc_setup(3, 2), tb.ica_setup()


@pytest.fixture
def authority_client(keys):
    setup, (_, vk) = keys
    settings = authority.Settings(index=1, sk_share=setup.sk_shares[1], vk_ica=vk)
    return TestClient(authority.create_app(settings))


class _Flaky(MemoryStorage):
    def __init__(self) -> None:
        super().__init__()
        self.down = False

    def get(self, key: str) -> bytes | None:
        if self.down:
            raise ConnectionError("storage unreachable")
        return super().get(key)

    def check(self) -> None:
        if self.down:
            raise ConnectionError("storage unreachable")


@pytest.fixture
def storage():
    return _Flaky()


@pytest.fixture
def api_client(storage):
    settings = api.Settings(storage=storage, session_public_key=SESSION_KEY.public_key())
    return TestClient(api.create_app(settings), raise_server_exceptions=False)


def _no_github(request: httpx.Request) -> httpx.Response:
    return httpx.Response(404)


@pytest.fixture
def auth_client():
    settings = auth.Settings(
        ica_key=Ed25519PrivateKey.generate(),
        session_key=SESSION_KEY,
        github=GitHubOAuth("id", "secret", transport=httpx.MockTransport(_no_github)),
        public_url="https://vault.test/auth",
        authority_count=3,
    )
    return TestClient(auth.create_app(settings), base_url="https://vault.test")


def test_requests_are_counted_by_route_template(authority_client):
    labels = {"route": "/healthz", "method": "GET", "status": "200"}
    before = _value(authority_client, "http_requests_total", **labels)
    for _ in range(3):
        authority_client.get("/healthz")
    assert _value(authority_client, "http_requests_total", **labels) == before + 3
    assert _value(authority_client, "http_request_duration_seconds_count", **labels) == before + 3


def test_unknown_paths_share_one_label(authority_client):
    for path in ("/nope", "/alice@example.com", "/" + "ab" * 32):
        assert authority_client.get(path).status_code == 404
    labels = {"route": UNMATCHED, "method": "GET", "status": "404"}
    assert _value(authority_client, "http_requests_total", **labels) == 3
    assert "alice" not in _text(authority_client) and "abab" not in _text(authority_client)


def test_metrics_are_not_on_the_service_port(authority_client, api_client, auth_client):
    for client in (authority_client, api_client, auth_client):
        response = client.get("/metrics")
        assert response.status_code == 404
        assert "http_requests_total" not in response.text


def test_extract_outcomes(authority_client, keys):
    _, (ik, _) = keys
    gamma, _ = tb.ica_cert(ALICE.encode(), [1], ik)
    good = {"u": pr.serialize_G1(gamma[1].u_i).hex(), "sigma": gamma[1].sigma_i.hex()}
    zero = pr.serialize_G1(pr.Z1)
    requests = [
        (good, 200),
        (good, 200),
        ({"u": "zz", "sigma": "zz"}, 400),
        ({**good, "sigma": "00" * 64}, 403),
        ({"u": (b"\x01" * 48).hex(), "sigma": pr.ed25519_sign(ik, b"\x01" * 48).hex()}, 400),
        ({"u": zero.hex(), "sigma": pr.ed25519_sign(ik, zero).hex()}, 400),
    ]
    for body, status in requests:
        assert authority_client.post("/extract", json=body).status_code == status

    counts = {
        outcome: _value(authority_client, "authority_extract_total", outcome=outcome)
        for outcome in authority._OUTCOMES
    }
    assert counts == {
        "issued": 2,
        "not_hex": 1,
        "bad_signature": 1,
        "bad_encoding": 1,
        "invalid_tag": 1,
    }
    ok = {"route": "/extract", "method": "POST", "status": "200"}
    assert _value(authority_client, "http_requests_total", **ok) == 2
    assert good["u"] not in _text(authority_client)


def test_file_api_counts_bytes_and_storage_errors(api_client, storage):
    envelope = hybrid.MAGIC + bytes(hybrid.MIN_ENVELOPE_BYTES - len(hybrid.MAGIC)) + b"x" * 100
    sent = api_client.post("/files", content=envelope, headers=_bearer() | {"X-Recipient": ALICE})
    assert sent.status_code == 201
    file_id = sent.json()["id"]
    assert api_client.get(f"/files/{file_id}", headers=_bearer()).content == envelope
    assert api_client.get(f"/files/{file_id}", headers=_bearer()).status_code == 200

    assert _value(api_client, "api_upload_bytes_total") == len(envelope)
    assert _value(api_client, "api_download_bytes_total") == 2 * len(envelope)
    download = {"route": "/files/{file_id}", "method": "GET", "status": "200"}
    assert _value(api_client, "http_requests_total", **download) == 2

    storage.down = True
    assert api_client.get(f"/files/{file_id}", headers=_bearer()).status_code == 500
    assert api_client.get("/readyz").status_code == 503
    assert _value(api_client, "api_storage_errors_total", operation="get") == 1
    assert _value(api_client, "api_storage_errors_total", operation="check") == 1
    assert _value(api_client, "api_storage_errors_total", operation="put") == 0
    failed = {"route": "/files/{file_id}", "method": "GET", "status": "500"}
    assert _value(api_client, "http_requests_total", **failed) == 1

    text = _text(api_client)
    assert file_id not in text and file_id[:32] not in text and "alice" not in text


def test_identity_service_labels_carry_no_identity(auth_client):
    issued = auth_client.post("/cert", json={}, headers=_bearer())
    assert issued.status_code == 200 and issued.json()["identity"] == ALICE
    assert auth_client.post("/cert", json={}).status_code == 401
    cert = {"route": "/cert", "method": "POST"}
    assert _value(auth_client, "http_requests_total", **cert, status="200") == 1
    assert _value(auth_client, "http_requests_total", **cert, status="401") == 1
    assert "alice" not in _text(auth_client).lower()


def test_serve_exposes_the_registry_on_its_own_port(authority_client):
    authority_client.get("/healthz")
    metrics: Metrics = authority_client.app.state.metrics
    port = metrics.serve(0, addr="127.0.0.1")
    scraped = httpx.get(f"http://127.0.0.1:{port}/metrics", timeout=5)
    assert scraped.status_code == 200
    assert 'http_requests_total{method="GET",route="/healthz",status="200"}' in scraped.text
    assert "authority_extract_total" in scraped.text
