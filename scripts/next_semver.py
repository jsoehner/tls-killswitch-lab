#!/usr/bin/env python3
"""Deterministic Conventional-Commits SemVer tag bumper for CI container publishing."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
MAJOR_RE = re.compile(r"^[a-z]+(\([^)]+\))?!:")
FEAT_RE = re.compile(r"^feat(\([^)]+\))?:")


def parse_semver(tag: str) -> tuple[int, int, int]:
    """Parse a strict vMAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH string."""
    match = SEMVER_RE.match(tag.strip())
    if not match:
        raise ValueError(f"Invalid SemVer tag: {tag!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def compute_next_version(
    latest_tag: str | None,
    commit_messages: list[str],
    initial_version: str = "0.1.0",
) -> tuple[str, str]:
    """Compute the next vMAJOR.MINOR.PATCH tag and bump classification.

    Rules:
    - No prior tag -> initial_version (bump="initial")
    - Any non-[skip ci] commit with '!' header or 'BREAKING CHANGE:' body -> major
    - Any non-[skip ci] commit with 'feat:' / 'feat(scope):' header -> minor
    - Otherwise -> patch (ensures every push bumps the published image tag)
    """
    if not latest_tag:
        maj, minor, pat = parse_semver(initial_version)
        return f"v{maj}.{minor}.{pat}", "initial"

    maj, minor, pat = parse_semver(latest_tag)
    relevant = [msg.strip() for msg in commit_messages if msg.strip() and "[skip ci]" not in msg]

    bump = "patch"
    for msg in relevant:
        header = msg.splitlines()[0].strip()
        if MAJOR_RE.match(header) or "BREAKING CHANGE:" in msg or "BREAKING-CHANGE:" in msg:
            bump = "major"
            break
        if FEAT_RE.match(header):
            bump = "minor"

    if bump == "major":
        return f"v{maj + 1}.0.0", bump
    if bump == "minor":
        return f"v{maj}.{minor + 1}.0", bump
    return f"v{maj}.{minor}.{pat + 1}", bump


def _git(repo_dir: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def resolve_version_from_git(
    repo_dir: Path,
    ref_name: str = "",
    initial_version: str = "0.1.0",
) -> dict[str, str]:
    """Inspect git tags/history and return structured SemVer outputs for CI."""
    if ref_name and SEMVER_RE.match(ref_name.strip()) and ref_name.strip().startswith("v"):
        maj, minor, pat = parse_semver(ref_name)
        tag = f"v{maj}.{minor}.{pat}"
        return {
            "tag": tag,
            "version": f"{maj}.{minor}.{pat}",
            "major_minor": f"{maj}.{minor}",
            "major": f"{maj}",
            "bump": "explicit-tag",
            "previous_tag": "",
            "should_create_tag": "false",
        }

    tags_raw = _git(repo_dir, "tag", "-l", "v*", "--sort=-v:refname").splitlines()
    semver_tags = [t.strip() for t in tags_raw if SEMVER_RE.match(t.strip())]
    latest_tag = semver_tags[0] if semver_tags else None

    if latest_tag:
        log_out = _git(repo_dir, "log", f"{latest_tag}..HEAD", "--format=%B%x1e")
        messages = [chunk.strip() for chunk in log_out.split("\x1e") if chunk.strip()]
    else:
        messages = []

    next_tag, bump = compute_next_version(latest_tag, messages, initial_version=initial_version)
    maj, minor, pat = parse_semver(next_tag)
    return {
        "tag": next_tag,
        "version": f"{maj}.{minor}.{pat}",
        "major_minor": f"{maj}.{minor}",
        "major": f"{maj}",
        "bump": bump,
        "previous_tag": latest_tag or "",
        "should_create_tag": "true",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compute next SemVer tag from git history.")
    parser.add_argument("--repo", default=".", help="Path to git repository (default: .)")
    parser.add_argument("--ref-name", default="", help="Current git ref name (e.g., main or v1.2.3)")
    parser.add_argument("--initial-version", default="0.1.0", help="First tag when no v* tags exist")
    parser.add_argument("--github-output", default="", help="Optional path to $GITHUB_OUTPUT file")
    parser.add_argument("--json", action="store_true", help="Print outputs as JSON")
    args = parser.parse_args(argv)

    result = resolve_version_from_git(
        Path(args.repo).resolve(),
        ref_name=args.ref_name,
        initial_version=args.initial_version,
    )

    if args.github_output:
        out_path = Path(args.github_output)
        with out_path.open("a", encoding="utf-8") as handle:
            for key, value in result.items():
                handle.write(f"{key}={value}\n")

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(
            f"Resolved SemVer: {result['tag']} "
            f"(bump={result['bump']}, prev={result['previous_tag'] or 'none'}, "
            f"create_tag={result['should_create_tag']})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
