# ADR-0009: Narrated Demo Video Pipeline & Presenter Pointer Overlays

- **Status:** Accepted
- **Date:** 2027-01-01
- **Deciders:** Jeff Soehner, Platform Engineering

## Context

The silent 58.5-second 720p walkthrough video (see [ADR-0007](0007-csp-strict-interactive-browser-console-and-ephemeral-demo-mode.md)) requires viewers to read every overlay dialog in full while it plays. At the presenter's 6-second pace the dialog copy — title, summary, problem statement, solution, and live wire evidence — cannot be fully read, and nothing on screen visually ties each dialog to the console section it describes. The demo needed (1) a narrated version that speaks each dialog aloud for Slack/Teams/slide-deck audiences, and (2) a presenter pointer that highlights the live UI region each dialog references.

## Decision

1. **Narration synthesis (`scripts/generate_narration.py`):** edge-tts (`en-US-AriaNeural`) synthesizes one MP3 per dialog segment — 13 segments total (intro, 6 stages, 4 flash dialogs, outro) — from a single manifest (`docs/videos/narration/narration.json`). Per-file caching plus exponential-backoff retries (3/6/12/20/30/45 s) survive Microsoft TTS HTTP 403 and WebSocket 1006 failures; measured clip durations are recorded in `docs/videos/narration/durations.json` (per `chroma:narrated_slide_video_edge_tts_resilience_and_sync_pipeline`).
2. **Narration-driven pacing (`scripts/record_demo_video.py --narration-dir`):** the recorder forces the browser tour into manual pace and holds each dialog for its narration length (0.35 s lead-in, 0.55 s trailing silence, +0.35 s margin), advancing between dialogs via the tour's Next control. Per-segment start offsets are written to `docs/videos/narration-segments.json`.
3. **Drift-free muxing:** ffmpeg `adelay` + `amix` places each clip at its measured offset against a real-time video timeline. In narration mode the frame-hold cap is lifted from 15 s (which previously compressed the video against the audio), and screencast frame timestamps are stamped synchronously so callback backpressure cannot stretch the recording timeline.
4. **Explicit capture frames for static holds:** with `everyNthFrame=8`, a near-static page produces too few compositor frames for small visual changes to be delivered — the recorded video froze on the pre-close dialog frame during the outro. The recorder now captures explicit `Page.captureScreenshot` frames during dialog dismissal and the outro wait, guaranteeing the post-tour forensics view reaches the video timeline.
5. **Presenter pointer overlays (product UI, not just video):** `applySpotlight()` in `static/app.js` injects a theme-colored, bouncing arrow marker (`.tour-arrow-marker` in `static/styles.css`) into the spotlighted console section in addition to the existing glow ring, and `waitForFlashReader()` ensures short flash dialogs also respect manual reading pace. The arrow and glow are visible to live console users, not only to video viewers.

## Consequences

- **Positive:** A self-contained narrated walkthrough (3:52, 5.8 MB, H.264 + AAC) plays anywhere without running code; viewers can see exactly which console section each dialog explains; the pipeline is fully reproducible (`generate_narration.py` → `record_demo_video.py --narration-dir`) with cached TTS assets committed so regeneration does not depend on the edge-tts service; no runtime dependencies are added to the product (edge-tts and Playwright are dev-only, installed in the project venv).
- **Trade-offs:** The repository grows by ~7.2 MB of committed media assets (the videos and narration audio *are* the deliverable, and the silent video is retained for bandwidth-sensitive contexts); re-recording takes ~4.5 minutes per run because each dialog must stay on screen for its full narration; TTS regeneration requires network access to Microsoft's edge-tts endpoint (mitigated by the committed MP3 cache and backoff retries).