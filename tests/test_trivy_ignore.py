"""The image scan's rules (#61): what fails CI, what may be let through, and
that nothing unscanned is published. The scan itself runs in CI."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/images.yml").read_text("utf-8"))
SETUP = yaml.safe_load((ROOT / ".github/actions/setup-trivy/action.yml").read_text("utf-8"))
IGNORED = yaml.safe_load((ROOT / ".trivyignore.yaml").read_text("utf-8"))
ID = re.compile(r"(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})")


def _scan_command() -> str:
    (step,) = [s for s in WORKFLOW["jobs"]["scan"]["steps"] if s.get("name") == "Scan"]
    return step["run"]


def test_every_exception_has_a_reason_and_an_expiry():
    entries = IGNORED["vulnerabilities"]
    assert isinstance(entries, list)
    for entry in entries:
        assert ID.fullmatch(entry["id"]), f"not one vulnerability: {entry['id']}"
        assert len(entry.get("statement", "").strip()) >= 20, f"{entry['id']}: no reason"
        expiry = entry["expired_at"]
        assert isinstance(expiry, dt.date), f"{entry['id']}: expired_at is not a date"
        assert entry.get("purls"), f"{entry['id']}: name the package it applies to"


def test_high_and_critical_with_a_fix_fail_the_scan():
    command = _scan_command()
    assert "--exit-code 1" in command
    assert "--severity HIGH,CRITICAL" in command
    assert "--ignore-unfixed" in command
    assert "--scanners vuln,secret" in command
    assert "--ignorefile .trivyignore.yaml" in command
    assert "pipefail" in command, "tee would hide Trivy's exit code"


def test_every_published_image_is_scanned_first():
    jobs = WORKFLOW["jobs"]
    assert "scan" in jobs["publish"]["needs"]

    def built(job: str) -> set[tuple[str, str]]:
        return {(m["context"], m["file"]) for m in jobs[job]["strategy"]["matrix"]["include"]}

    assert built("publish") == built("scan")


def test_trivy_is_pinned_and_checked():
    inputs = SETUP["inputs"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", inputs["version"]["default"])
    assert re.fullmatch(r"[0-9a-f]{64}", inputs["sha256"]["default"])
    (step,) = SETUP["runs"]["steps"]
    assert "sha256sum --check --strict" in step["run"]
    uses = [
        s.get("uses", "")
        for job in WORKFLOW["jobs"].values()
        for s in job["steps"]
    ]
    assert not any("trivy-action" in u or "setup-trivy@" in u for u in uses)


def test_frontend_takes_fixes_newer_than_its_base_image():
    dockerfile = (ROOT / "frontend/Dockerfile").read_text("utf-8")
    users = re.findall(r"^USER (\S+)", dockerfile, re.M)
    assert users[0] == "root" and "apk upgrade" in dockerfile
    assert users[-1] == "101", "runs as the user the Deployment's runAsUser expects"


def test_python_images_take_debian_fixes_newer_than_their_base_image():
    for service in ("api", "auth", "authority"):
        dockerfile = (ROOT / f"services/{service}/Dockerfile").read_text("utf-8")
        final_stage = dockerfile.rsplit("\nFROM ", 1)[1]
        assert "apt-get upgrade" in final_stage, service
        assert "rm -rf /var/lib/apt/lists/*" in final_stage, service
        assert re.findall(r"^USER (\S+)", final_stage, re.M)[-1] == "10001", service


def test_upgrade_layers_are_rebuilt_daily_in_ci():
    """The build cache would otherwise keep each image's upgrade layer, and
    the stale packages in it, from the first build on: the image scan saw
    the frontend fail on fixes `apk upgrade` should have taken."""
    services = [f"services/{s}/Dockerfile" for s in ("api", "auth", "authority")]
    for path in ["frontend/Dockerfile", *services]:
        final_stage = (ROOT / path).read_text("utf-8").rsplit("\nFROM ", 1)[-1]
        before_upgrade = re.split(r"apk upgrade|apt-get upgrade", final_stage)[0]
        assert "ARG UPGRADE_DATE" in before_upgrade, path
    builds = [
        step
        for name in ("scan", "publish")
        for step in WORKFLOW["jobs"][name]["steps"]
        if step.get("uses", "").startswith("docker/build-push-action@")
    ]
    assert len(builds) == 2
    for step in builds:
        assert step["with"]["build-args"] == "UPGRADE_DATE=${{ steps.date.outputs.today }}"
