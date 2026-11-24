"""The publish job signs what it pushes, keyless and by digest (#62)."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/images.yml").read_text("utf-8"))
SETUP = yaml.safe_load((ROOT / ".github/actions/setup-cosign/action.yml").read_text("utf-8"))
PUBLISH = WORKFLOW["jobs"]["publish"]


def run_of(name):
    (step,) = [s for s in PUBLISH["steps"] if s.get("name") == name]
    return step["run"]


def test_cosign_is_pinned_and_checked():
    inputs = SETUP["inputs"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", inputs["version"]["default"])
    assert re.fullmatch(r"[0-9a-f]{64}", inputs["sha256"]["default"])
    (step,) = SETUP["runs"]["steps"]
    assert "sha256sum --check --strict" in step["run"]
    uses = [s.get("uses", "") for job in WORKFLOW["jobs"].values() for s in job["steps"]]
    assert not any("cosign-installer" in u for u in uses)


def test_publish_signs_keyless_by_digest():
    assert PUBLISH["permissions"]["id-token"] == "write"
    assert "--key" not in run_of("Sign")
    for name in ("Sign", "Attach the SBOM", "Verify"):
        step = next(s for s in PUBLISH["steps"] if s.get("name") == name)
        assert step["env"]["REF"].endswith("@${{ steps.build.outputs.digest }}")
    assert "cosign attest" in run_of("Attach the SBOM")


def test_verify_accepts_only_this_workflow_on_main():
    env = PUBLISH["env"]
    assert env["IDENTITY"].endswith("/.github/workflows/images.yml@refs/heads/main")
    assert env["ISSUER"] == "https://token.actions.githubusercontent.com"
    verify = run_of("Verify")
    assert "--certificate-identity \"$IDENTITY\"" in verify
    assert "--certificate-identity-regexp" not in verify
    assert "cosign verify-attestation" in verify


def test_signing_happens_only_after_scan():
    assert set(PUBLISH["needs"]) >= {"scan", "compose-smoke"}
    assert PUBLISH["if"] == "github.event_name == 'push'"
