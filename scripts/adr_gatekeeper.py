#!/usr/bin/env python3
"""ADR Gatekeeper — validates ADR indexing and mandatory MADR sections."""

from __future__ import annotations

import re
import sys
from pathlib import Path

REQUIRED_SECTIONS = ("## Context", "## Decision", "## Consequences")
ADR_PATTERN = re.compile(r"^(\d{4})-[a-z0-9-]+\.md$")


def validate_adrs(repo_root: Path) -> list[str]:
    errors: list[str] = []
    adr_dir = repo_root / "docs" / "adr"
    index_path = adr_dir / "README.md"

    if not adr_dir.is_dir():
        return [f"Missing ADR directory: {adr_dir}"]
    if not index_path.is_file():
        return [f"Missing ADR index file: {index_path}"]

    index_text = index_path.read_text(encoding="utf-8")
    adr_files = sorted(p for p in adr_dir.iterdir() if p.is_file() and ADR_PATTERN.match(p.name))
    if not adr_files:
        return ["No numbered ADR files found in docs/adr/."]

    for adr_file in adr_files:
        if adr_file.name not in index_text:
            errors.append(f"ADR not indexed in docs/adr/README.md: {adr_file.name}")
        content = adr_file.read_text(encoding="utf-8")
        for section in REQUIRED_SECTIONS:
            if section not in content:
                errors.append(f"{adr_file.name} missing required section '{section}'")
        if "- **Status:**" not in content:
            errors.append(f"{adr_file.name} missing '- **Status:**' metadata field")

    return errors


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    errors = validate_adrs(repo_root)
    if errors:
        print("ADR Gatekeeper FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    adr_count = len(
        [p for p in (repo_root / "docs" / "adr").iterdir() if p.is_file() and ADR_PATTERN.match(p.name)]
    )
    print(f"ADR Gatekeeper PASSED: {adr_count} ADRs indexed and structurally valid.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
