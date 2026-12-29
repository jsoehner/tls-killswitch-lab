"""Unit tests for scripts/next_semver.py automated SemVer tag bumping."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from next_semver import compute_next_version, parse_semver, resolve_version_from_git


def test_parse_semver_valid_and_invalid() -> None:
    assert parse_semver("v1.2.3") == (1, 2, 3)
    assert parse_semver("0.1.0") == (0, 1, 0)
    with pytest.raises(ValueError):
        parse_semver("release-1")


def test_compute_initial_version_without_prior_tag() -> None:
    assert compute_next_version(None, ["feat: init"]) == ("v0.1.0", "initial")


@pytest.mark.parametrize(
    ("commits", "expected"),
    [
        (["fix: handle timeout", "docs: clarify README"], ("v0.1.1", "patch")),
        (["chore(deps): bump cryptography"], ("v0.1.1", "patch")),
        (["feat: add canary jitter"], ("v0.2.0", "minor")),
        (["feat(api): add status endpoint", "fix: typo"], ("v0.2.0", "minor")),
        (["feat!: drop legacy mode"], ("v1.0.0", "major")),
        (["refactor: change API\n\nBREAKING CHANGE: renamed flag"], ("v1.0.0", "major")),
        (["docs(security): refresh audit [skip ci]"], ("v0.1.1", "patch")),
    ],
)
def test_compute_next_version_rules(commits: list[str], expected: tuple[str, str]) -> None:
    assert compute_next_version("v0.1.0", commits) == expected


def test_explicit_tag_ref_skips_tag_creation(tmp_path: Path) -> None:
    result = resolve_version_from_git(tmp_path, ref_name="v1.4.2")
    assert result["tag"] == "v1.4.2"
    assert result["version"] == "1.4.2"
    assert result["major_minor"] == "1.4"
    assert result["major"] == "1"
    assert result["should_create_tag"] == "false"


def test_resolve_version_from_real_git_repo(tmp_path: Path) -> None:
    def run_git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    run_git("init", "-b", "main")
    run_git("config", "user.name", "Test User")
    run_git("config", "user.email", "test@example.com")

    (tmp_path / "app.py").write_text("print('v1')\n", encoding="utf-8")
    run_git("add", "app.py")
    run_git("commit", "-m", "feat: initial release")

    first = resolve_version_from_git(tmp_path, ref_name="main")
    assert first["tag"] == "v0.1.0"
    assert first["bump"] == "initial"
    assert first["should_create_tag"] == "true"

    run_git("tag", "-a", "v0.1.0", "-m", "v0.1.0")
    (tmp_path / "app.py").write_text("print('v2')\n", encoding="utf-8")
    run_git("add", "app.py")
    run_git("commit", "-m", "fix: tighten cipher check")

    patch = resolve_version_from_git(tmp_path, ref_name="main")
    assert patch["tag"] == "v0.1.1"
    assert patch["bump"] == "patch"
    assert patch["previous_tag"] == "v0.1.0"

    (tmp_path / "app.py").write_text("print('v3')\n", encoding="utf-8")
    run_git("add", "app.py")
    run_git("commit", "-m", "feat(tls): add hybrid ML-KEM probe")

    minor = resolve_version_from_git(tmp_path, ref_name="main")
    assert minor["tag"] == "v0.2.0"
    assert minor["bump"] == "minor"
