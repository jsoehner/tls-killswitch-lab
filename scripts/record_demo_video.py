#!/usr/bin/env python3
"""Record a shareable 720p H.264 MP4 walkthrough video of tls-killswitch-lab.

Launches an isolated ephemeral control-plane server + simulated OpenSSL TLS
upstream, drives the real 6-stage Auto-Play Tour (with colorful presenter-paced
overlay dialogs and Problem/Solution/Live Wire Evidence callouts) in headless
Chrome via Playwright, and transcodes the recording to universally playable
H.264 MP4 via ffmpeg.

With --narration-dir, the tour runs in manual pace mode and each overlay dialog
is held on screen for the duration of its TTS narration (docs/videos/narration/
containing narration.json + audio/*.mp3 + durations.json from
scripts/generate_narration.py). Detected dialog appearance timestamps are then
used to place each narration segment on the muxed audio track.
"""

from __future__ import annotations

import argparse
import base64
import json
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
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
    max_gap_s: float = 15.0,
) -> None:
    if not frames:
        raise RuntimeError("No screencast frames were captured.")

    lines: list[str] = []
    for idx, (ts, frame_path) in enumerate(frames):
        next_ts = frames[idx + 1][0] if idx + 1 < len(frames) else end_ts
        # Long static holds (narration mode) must keep real-time duration so the
        # video timeline stays in sync with the muxed narration track.
        duration = max(0.04, min(max_gap_s, next_ts - ts))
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


def _load_narration(narration_dir: Path) -> tuple[dict, dict[str, float]]:
    manifest_path = narration_dir / "narration.json"
    durations_path = narration_dir / "durations.json"
    if not manifest_path.is_file():
        raise RuntimeError(f"Missing narration manifest: {manifest_path}")
    if not durations_path.is_file():
        raise RuntimeError(
            f"Missing {durations_path} — run scripts/generate_narration.py first."
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    durations = {k: float(v) for k, v in json.loads(durations_path.read_text(encoding="utf-8")).items()}
    return manifest, durations


def _normalize_step(text: str) -> str:
    return " ".join(str(text).split()).upper()


def _dialog_state(page) -> dict | None:
    return page.evaluate(
        """() => {
            const ov = document.getElementById("tour-overlay");
            if (!ov || ov.classList.contains("hidden")) return null;
            return {
                step: (document.getElementById("tour-step-pill").textContent || "").trim(),
                title: (document.getElementById("tour-dialog-title").textContent || "").trim(),
            };
        }"""
    )


def _mux_narration(
    video_path: Path,
    segments_log: list[dict],
    narration_dir: Path,
    output_path: Path,
    lead_s: float,
) -> None:
    """Place each narration MP3 at its recorded dialog-appearance timestamp."""
    inputs: list[str] = ["-i", str(video_path)]
    filters: list[str] = []
    labels: list[str] = []
    for idx, seg in enumerate(segments_log, start=1):
        delay_ms = int(max(0.0, seg["t_rel"] + lead_s) * 1000)
        audio_path = narration_dir / seg["file"]
        if not audio_path.is_file():
            raise RuntimeError(f"Missing narration audio: {audio_path}")
        inputs.extend(["-i", str(audio_path)])
        filters.append(f"[{idx}:a]aresample=44100,adelay={delay_ms}|{delay_ms}[a{idx}]")
        labels.append(f"[a{idx}]")
    filters.append(
        "".join(labels)
        + f"amix=inputs={len(segments_log)}:normalize=0:dropout_transition=0[aout]"
    )
    cmd = [
        "ffmpeg", "-y", *inputs,
        "-filter_complex", ";".join(filters),
        "-map", "0:v",
        "-map", "[aout]",
        "-c:v", "copy",
        "-c:a", "aac",
        "-b:a", "192k",
        "-movflags", "+faststart",
        str(output_path),
    ]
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
    narration_dir: Path | None = None,
) -> int:
    from playwright.sync_api import sync_playwright

    narration: dict | None = None
    if narration_dir is not None:
        manifest, durations = _load_narration(narration_dir)
        narration = {"manifest": manifest, "durations": durations}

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
                    frame_writer = ThreadPoolExecutor(max_workers=4)

                    def _write_frame(path: Path, data_b64: str) -> None:
                        path.write_bytes(base64.b64decode(data_b64))

                    def _on_frame(event: dict[str, object]) -> None:
                        # Stamp the frame time synchronously; keep the callback cheap so
                        # screencast flow-control cannot stretch the recording timeline.
                        ts = time.monotonic()
                        frame_file = video_dir / f"frame_{len(frames):05d}.jpg"
                        frames.append((ts, frame_file))
                        frame_writer.submit(_write_frame, frame_file, str(event["data"]))
                        try:
                            cdp.send("Page.screencastFrameAck", {"sessionId": event["sessionId"]})
                        except Exception:
                            pass

                    cdp.on("Page.screencastFrame", _on_frame)
                    page.goto(url, wait_until="networkidle")
                    screencast_params: dict[str, object] = {
                        "format": "jpeg",
                        "quality": 90,
                        "maxWidth": 1280,
                        "maxHeight": 720,
                    }
                    if narration is not None:
                        # Narrated holds are mostly static; sampling every 8th frame keeps
                        # thousands of near-identical JPEGs (and their ack round-trips) off
                        # the critical path without losing any visible state change.
                        screencast_params["everyNthFrame"] = 8
                    cdp.send("Page.startScreencast", screencast_params)
                    if narration is not None:
                        # Deterministic timeline anchor: grab one frame immediately via CDP
                        # so the video starts at the intro hero. Static pages produce no
                        # repaints and everyNthFrame>1 defers the first screencast frame,
                        # which would otherwise anchor t0 at the first dialog instead.
                        page.wait_for_timeout(150)
                        try:
                            shot = cdp.send("Page.captureScreenshot", {"format": "jpeg", "quality": 90})
                            anchor_file = video_dir / "frame_00000.jpg"
                            anchor_file.write_bytes(base64.b64decode(str(shot["data"])))
                            frames.append((time.monotonic(), anchor_file))
                        except Exception as err:  # noqa: BLE001
                            print(f"WARNING: anchor screenshot failed: {err}", file=sys.stderr)
                    page.wait_for_timeout(1800)

                    segments_log: list[dict] = []
                    if narration is not None:
                        # Manual pace: each dialog is held for its narration duration.
                        page.select_option("#tour-pace", "0")
                        manifest = narration["manifest"]
                        durations = narration["durations"]
                        lead_s = float(manifest.get("lead_s", 0.35))
                        trail_s = float(manifest.get("trailing_s", 0.55))
                        by_step = {
                            _normalize_step(seg["step"]): seg
                            for seg in manifest["segments"]
                            if seg.get("step")
                        }

                        intro_dur = float(durations.get("intro", 0.0))
                        if intro_dur > 0:
                            # Pump in slices so screencast events keep flowing during the intro.
                            remaining = intro_dur + 0.5
                            while remaining > 0:
                                page.wait_for_timeout(min(250, int(remaining * 1000)))
                                remaining -= 0.25

                        page.click("#btn-autoplay")

                        t0 = frames[0][0] if frames else time.monotonic()
                        intro_seg = next((s for s in manifest["segments"] if s["id"] == "intro"), None)
                        if intro_seg is not None:
                            segments_log.append(
                                {
                                    "id": "intro",
                                    "step": "",
                                    "title": "",
                                    "t_rel": 0.0,
                                    "file": intro_seg["file"],
                                    "audio_dur": intro_dur,
                                }
                            )
                        last_key: str | None = None
                        deadline = time.monotonic() + 300.0
                        complete_key = _normalize_step("STAGE 6 / 6 · COMPLETE")
                        while time.monotonic() < deadline:
                            state = _dialog_state(page)
                            if state is not None:
                                key = _normalize_step(state["step"])
                                if key != last_key:
                                    last_key = key
                                    seg = by_step.get(key)
                                    if seg is None:
                                        print(
                                            f"No narration segment for dialog step {state['step']!r}",
                                            file=sys.stderr,
                                        )
                                        return 1
                                    appear = time.monotonic()
                                    audio_dur = float(durations.get(seg["id"], 0.0))
                                    # QC: keep the captured frame showing this dialog for later inspection
                                    page.wait_for_timeout(600)
                                    if frames:
                                        qc_dir = Path("/tmp/narration_qc")
                                        qc_dir.mkdir(parents=True, exist_ok=True)
                                        qc_src = frames[-1][1]
                                        # The background writer may not have flushed the file yet.
                                        for _qc_try in range(10):
                                            try:
                                                shutil.copyfile(qc_src, qc_dir / f"{seg['id']}.jpg")
                                                break
                                            except FileNotFoundError:
                                                page.wait_for_timeout(100)
                                    # Pump the event loop while holding (plain time.sleep would
                                    # stall screencast frame delivery and skew frame timestamps).
                                    hold_s = audio_dur + lead_s + trail_s + 0.35
                                    held = 0.6  # already waited above for QC capture
                                    while held < hold_s:
                                        page.wait_for_timeout(min(250, int((hold_s - held) * 1000)))
                                        held += 0.25
                                    segments_log.append(
                                        {
                                            "id": seg["id"],
                                            "step": state["step"],
                                            "title": state["title"],
                                            "t_rel": appear - t0,
                                            "file": seg["file"],
                                            "audio_dur": audio_dur,
                                        }
                                    )
                                    if key == complete_key:
                                        break
                                    # Manual pace: advance the tour to the next dialog
                                    page.click("#btn-tour-next")
                            page.wait_for_timeout(90)
                        else:
                            print("Narration tour timed out waiting for dialogs.", file=sys.stderr)
                            return 1

                        # Close the completion overlay once the tour winding-down finishes.
                        # Escape triggers the app's own abort+hide shortcut (document-level,
                        # no hit-testing); fall back to the Next button, then a direct call.
                        page.wait_for_timeout(1500)
                        try:
                            diag = page.evaluate(
                                """() => ({
                                    tourRunning: appState.tourRunning,
                                    waitPending: appState.waitResolver !== null,
                                    overlayHidden: document.getElementById("tour-overlay").classList.contains("hidden"),
                                })"""
                            )
                            print(f"Close diagnostics: {diag}", file=sys.stderr)
                        except Exception as err:  # noqa: BLE001
                            print(f"Close diagnostics unavailable: {err}", file=sys.stderr)
                        def _capture_explicit_frame(tag: str) -> None:
                            # With everyNthFrame=8 a near-static page may not produce enough
                            # compositor frames for small changes to be delivered, so the
                            # screencast can freeze on a stale frame. Explicit CDP screenshots
                            # guarantee these moments reach the video timeline.
                            try:
                                shot = cdp.send("Page.captureScreenshot", {"format": "jpeg", "quality": 90})
                                shot_file = video_dir / f"frame_{tag}_{len(frames):05d}.jpg"
                                shot_file.write_bytes(base64.b64decode(str(shot["data"])))
                                frames.append((time.monotonic(), shot_file))
                            except Exception as err:  # noqa: BLE001
                                print(f"WARNING: explicit frame capture failed: {err}", file=sys.stderr)

                        for attempt in range(6):
                            _capture_explicit_frame("close")
                            if _dialog_state(page) is None:
                                break
                            if attempt == 0:
                                page.keyboard.press("Escape")
                            elif attempt == 1:
                                page.click("#btn-tour-next")
                            else:
                                page.evaluate("hideTourDialog()")
                            page.wait_for_timeout(400)
                        if _dialog_state(page) is not None:
                            print("WARNING: completion overlay could not be closed.", file=sys.stderr)

                        # Scroll to forensics and show SHA-256 chain inspector under outro narration
                        page.locator("#section-forensics").scroll_into_view_if_needed()
                        page.wait_for_timeout(700)
                        first_row = page.locator("#audit-body tr.audit-row").first
                        if first_row.count() > 0:
                            first_row.click()
                        outro_seg = next((s for s in manifest["segments"] if s["id"] == "outro"), None)
                        if outro_seg is not None:
                            segments_log.append(
                                {
                                    "id": "outro",
                                    "step": "",
                                    "title": "",
                                    "t_rel": time.monotonic() - t0,
                                    "file": outro_seg["file"],
                                    "audio_dur": float(durations.get("outro", 0.0)),
                                }
                            )
                        # Hold the forensics/inspector view under the outro narration with
                        # explicit screenshots (the static page alone may not repaint enough
                        # for the everyNthFrame=8 screencast to deliver the post-close state).
                        outro_remaining = float(durations.get("outro", 0.0)) * 1000 + 1200
                        while outro_remaining > 0:
                            slice_ms = min(500, max(50, int(outro_remaining)))
                            page.wait_for_timeout(slice_ms)
                            outro_remaining -= slice_ms
                            _capture_explicit_frame("outro")
                    else:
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
                    frame_writer.shutdown(wait=True)

                if page_errors:
                    print(f"Page errors encountered: {page_errors}", file=sys.stderr)
                    return 1

                print(f"Captured {len(frames)} screencast frames; encoding H.264 MP4...")
                silent_path = work / "video_silent.mp4"
                if narration is not None:
                    _encode_frames_to_mp4(frames, end_ts, silent_path, work / "frames.txt", max_gap_s=3600.0)
                else:
                    _encode_frames_to_mp4(frames, end_ts, silent_path, work / "frames.txt")

                if narration is not None:
                    manifest = narration["manifest"]
                    lead_s = float(manifest.get("lead_s", 0.35))
                    seg_log_path = output_path.parent / "narration-segments.json"
                    seg_log_path.write_text(json.dumps(segments_log, indent=2) + "\n", encoding="utf-8")
                    _mux_narration(silent_path, segments_log, narration_dir, output_path, lead_s)
                    print(f"Wrote segment log: {seg_log_path}")
                else:
                    shutil.copyfile(silent_path, output_path)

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
    parser.add_argument(
        "--narration-dir",
        default=None,
        help=(
            "Directory containing narration.json, durations.json, and audio/*.mp3. "
            "When set, the tour runs in manual pace mode and each dialog is held for "
            "its narration duration; audio is muxed at detected dialog timestamps."
        ),
    )
    args = parser.parse_args(argv)
    return record_demo(
        output_path=Path(args.output),
        pace_ms=args.pace_ms,
        chrome_path=args.chrome_path,
        keep_webm=args.keep_webm,
        narration_dir=Path(args.narration_dir) if args.narration_dir else None,
    )


if __name__ == "__main__":
    sys.exit(main())
