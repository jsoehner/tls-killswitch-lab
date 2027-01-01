#!/usr/bin/env python3
"""Generate TTS narration audio for the demo video from narration.json.

Resilience pattern (per lesson chroma:narrated_slide_video_edge_tts_resilience_and_sync_pipeline):
- Cache each generated MP3 immediately; completed files are skipped on re-runs.
- Retry transient edge-tts failures (HTTP 403 / WebSocket 1006) with exponential backoff.
- Small inter-file delay to avoid rate-limit drops.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
NARRATION_DIR = REPO_ROOT / "docs" / "videos" / "narration"
BACKOFFS = (3, 6, 12, 20, 30, 45)


def _probe_duration(path: Path) -> float:
    proc = subprocess.run(
        [
            "ffprobe", "-v", "error",
            "-show_entries", "format=duration",
            "-of", "default=noprint_wrappers=1:nokey=1",
            str(path),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return float(proc.stdout.strip())


async def _synthesize(text: str, voice: str, rate: str, out_path: Path) -> None:
    import edge_tts

    communicate = edge_tts.Communicate(text, voice, rate=rate)
    await communicate.save(str(out_path))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate narration MP3s from narration.json.")
    parser.add_argument("--narration-dir", default=str(NARRATION_DIR))
    parser.add_argument("--force", action="store_true", help="Re-synthesize even if the MP3 exists.")
    args = parser.parse_args(argv)

    narration_dir = Path(args.narration_dir)
    manifest = json.loads((narration_dir / "narration.json").read_text(encoding="utf-8"))
    voice = manifest.get("voice", "en-US-AriaNeural")
    rate = manifest.get("rate", "+0%")

    durations: dict[str, float] = {}
    failures: list[str] = []

    for idx, seg in enumerate(manifest["segments"]):
        out_path = narration_dir / seg["file"]
        out_path.parent.mkdir(parents=True, exist_ok=True)

        if out_path.exists() and out_path.stat().st_size > 0 and not args.force:
            dur = _probe_duration(out_path)
            durations[seg["id"]] = dur
            print(f"[{idx + 1:02d}/{len(manifest['segments'])}] {seg['id']}: cached ({dur:.2f}s)")
            continue

        last_err: Exception | None = None
        for attempt, backoff in enumerate(BACKOFFS + (None,)):
            try:
                asyncio.run(_synthesize(seg["text"], voice, rate, out_path))
                dur = _probe_duration(out_path)
                durations[seg["id"]] = dur
                print(f"[{idx + 1:02d}/{len(manifest['segments'])}] {seg['id']}: synthesized ({dur:.2f}s)")
                last_err = None
                break
            except Exception as err:  # noqa: BLE001 - retry transient TTS failures
                last_err = err
                if backoff is not None:
                    print(f"    retrying {seg['id']} in {backoff}s after error: {err}", file=sys.stderr)
                    time.sleep(backoff)
        if last_err is not None:
            failures.append(seg["id"])
            print(f"    FAILED {seg['id']}: {last_err}", file=sys.stderr)

        time.sleep(1.0)  # inter-file delay to avoid rate-limit drops

    durations_path = narration_dir / "durations.json"
    durations_path.write_text(json.dumps(durations, indent=2) + "\n", encoding="utf-8")

    total = sum(durations.values())
    print(f"\nWrote {durations_path} — {len(durations)} segments, total narration {total:.1f}s")
    if failures:
        print(f"Failed segments: {failures}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())