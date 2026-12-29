#!/usr/bin/env python3
"""Record a shareable 720p H.264 MP4 walkthrough video of tls-killswitch-lab.

Launches an isolated ephemeral control-plane server + simulated OpenSSL TLS
upstream, drives the real 6-stage Auto-Play Tour (with colorful presenter-paced
overlay dialogs and Problem/Solution/Live Wire Evidence callouts) in headless
Chrome via Playwright, and transcodes the recording to universally playable
H.264 MP4 via ffmpeg.
"""

from __future__ import annotations

import argparse
import base64
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from tls_killswitch.audit_log import HashChainedAuditLogger
from tls_killswitch.certs import ensure_ephemeral_pki
from tls_killswitch.control_server import start_control_server_in_thread
from tls_killswitch.flag_provider import FileBackedKillSwitchProvider
from tls_killswitch.gateway import TlsGatewayClient
from tls_killswitch.killswitch import KillSwitchController
from tls_killswitch.upstream_service import SimulatedUpstreamService


def _find_h264_encoder() -> str:
    proc = subprocess.run(
        ["ffmpeg", "-hide_banner", "-encoders"],
        capture_output=True,
        text=True,
        check=True,
    )
    if "libx264" in proc.stdout:
        return "libx264"
    if "libopenh264" in proc.stdout:
        return "libopenh264"
    raise RuntimeError("No supported H.264 ffmpeg encoder found (expected libx264 or libopenh264).")


def _encode_frames_to_mp4(
    frames: list[tuple[float, Path]],
    end_ts: float,
    output_path: Path,
    concat_file: Path,
) -> None:
    if not frames:
        raise RuntimeError("No screencast frames were captured.")

    lines: list[str] = []
    for idx, (ts, frame_path) in enumerate(frames):
        next_ts = frames[idx + 1][0] if idx + 1 < len(frames) else end_ts
        duration = max(0.04, min(15.0, next_ts - ts))
        escaped = str(frame_path).replace("'", "'\\''")
        lines.append(f"file '{escaped}'")
        lines.append(f"duration {duration:.4f}")
    # Repeat final frame per ffmpeg concat demuxer spec so the last duration applies
    last_escaped = str(frames[-1][1]).replace("'", "'\\''")
    lines.append(f"file '{last_escaped}'")
    concat_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    encoder = _find_h264_encoder()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", str(concat_file), "-c:v", encoder]
    if encoder == "libx264":
        cmd.extend(["-preset", "medium", "-crf", "23"])
    else:
        cmd.extend(["-b:v", "2200k", "-maxrate", "3000k", "-bufsize", "4400k"])
    cmd.extend(
        [
            "-vf",
            "scale=1280:720:force_original_aspect_ratio=decrease,pad=1280:720:(ow-iw)/2:(oh-ih)/2",
            "-fps_mode",
            "cfr",
            "-pix_fmt",
            "yuv420p",
            "-r",
            "24",
            "-movflags",
            "+faststart",
            "-an",
            str(output_path),
        ]
    )
    subprocess.run(cmd, check=True)


def _probe_video(video_path: Path) -> str:
    proc = subprocess.run(
        [
            "ffprobe",
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=codec_name,pix_fmt,width,height,duration",
            "-of",
            "default=noprint_wrappers=1",
            str(video_path),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip().replace("\n", ", ")


def record_demo(
    *,
    output_path: Path,
    pace_ms: int = 6000,
    chrome_path: str = "/usr/bin/google-chrome",
    keep_webm: bool = False,
) -> int:
    from playwright.sync_api import sync_playwright

    with tempfile.TemporaryDirectory(prefix="tls-ks-video-") as tmp:
        work = Path(tmp)
        video_dir = work / "raw_video"
        video_dir.mkdir(parents=True, exist_ok=True)

        pki = ensure_ephemeral_pki(work / "certs")
        fp = FileBackedKillSwitchProvider(work / "flags.json")
        audit = HashChainedAuditLogger(work / "audit.jsonl")

        with SimulatedUpstreamService(
            cert_file=pki.server_cert,
            key_file=pki.server_key,
            port=0,
        ) as upstream:
            controller = KillSwitchController(
                ca_cert=pki.ca_cert,
                flag_provider=fp,
                audit_logger=audit,
                upstream_target=f"localhost:{upstream.port}",
            )
            gateway = TlsGatewayClient(controller, "127.0.0.1", upstream.port)
            server, thread = start_control_server_in_thread(
                host="127.0.0.1",
                port=0,
                controller=controller,
                gateway=gateway,
                upstream=upstream,
                admin_token="",
            )
            url = f"http://127.0.0.1:{server.server_address[1]}/"
            page_errors: list[str] = []

            try:
                with sync_playwright() as p:
                    launch_kwargs: dict[str, object] = {"headless": True}
                    if chrome_path and Path(chrome_path).is_file():
                        launch_kwargs["executable_path"] = chrome_path

                    browser = p.chromium.launch(**launch_kwargs)
                    context = browser.new_context(
                        viewport={"width": 1280, "height": 720},
                        device_scale_factor=1,
                    )
                    page = context.new_page()
                    page.on("pageerror", lambda err: page_errors.append(str(err)))

                    frames: list[tuple[float, Path]] = []
                    cdp = context.new_cdp_session(page)

                    def _on_frame(event: dict[str, object]) -> None:
                        ts = time.monotonic()
                        frame_file = video_dir / f"frame_{len(frames):05d}.jpg"
                        frame_file.write_bytes(base64.b64decode(str(event["data"])))
                        frames.append((ts, frame_file))
                        try:
                            cdp.send("Page.screencastFrameAck", {"sessionId": event["sessionId"]})
                        except Exception:
                            pass

                    cdp.on("Page.screencastFrame", _on_frame)
                    page.goto(url, wait_until="networkidle")
                    cdp.send(
                        "Page.startScreencast",
                        {"format": "jpeg", "quality": 90, "maxWidth": 1280, "maxHeight": 720},
                    )
                    page.wait_for_timeout(1800)

                    # Choose presenter reading pace (defaults to 6s/step)
                    pace_value = str(pace_ms)
                    valid_values = {"8000", "6000", "3500"}
                    page.select_option("#tour-pace", pace_value if pace_value in valid_values else "6000")

                    page.click("#btn-autoplay")

                    # Wait naturally for all 6 stages + colorful overlay dialogs to complete
                    page.wait_for_function(
                        "() => { const el = document.getElementById('tour-outcome-pill'); "
                        "return el && el.textContent.includes('ALL STAGES PASSED'); }",
                        timeout=150_000,
                    )
                    page.wait_for_timeout(5500)

                    # Close completion overlay, scroll to forensics, and show SHA-256 chain inspector
                    page.click("#btn-tour-next")
                    page.wait_for_timeout(600)
                    page.locator("#section-forensics").scroll_into_view_if_needed()
                    page.wait_for_timeout(700)
                    first_row = page.locator("#audit-body tr.audit-row").first
                    if first_row.count() > 0:
                        first_row.click()
                    page.wait_for_timeout(3800)

                    end_ts = time.monotonic()
                    try:
                        cdp.send("Page.stopScreencast")
                    except Exception:
                        pass
                    context.close()
                    browser.close()

                if page_errors:
                    print(f"Page errors encountered: {page_errors}", file=sys.stderr)
                    return 1

                print(f"Captured {len(frames)} screencast frames; encoding H.264 MP4...")
                _encode_frames_to_mp4(frames, end_ts, output_path, work / "frames.txt")
                size_mb = output_path.stat().st_size / (1024 * 1024)
                meta = _probe_video(output_path)
                print(f"Recorded MP4: {output_path} ({size_mb:.2f} MB) | {meta}")
                return 0
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3.0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Record a shareable 720p H.264 demo video.")
    parser.add_argument(
        "--output",
        default="docs/videos/tls-killswitch-demo.mp4",
        help="Destination MP4 file path (default: docs/videos/tls-killswitch-demo.mp4).",
    )
    parser.add_argument(
        "--pace-ms",
        type=int,
        default=6000,
        choices=[3500, 6000, 8000],
        help="Tour overlay reading pace in milliseconds (default: 6000).",
    )
    parser.add_argument(
        "--chrome-path",
        default="/usr/bin/google-chrome",
        help="Path to local Chromium/Chrome executable (default: /usr/bin/google-chrome).",
    )
    parser.add_argument(
        "--keep-webm",
        action="store_true",
        help="Also save the un-transcoded Playwright WebM recording alongside the MP4.",
    )
    args = parser.parse_args(argv)
    return record_demo(
        output_path=Path(args.output),
        pace_ms=args.pace_ms,
        chrome_path=args.chrome_path,
        keep_webm=args.keep_webm,
    )


if __name__ == "__main__":
    sys.exit(main())
