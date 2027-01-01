# Narrated Demo Video Pipeline

`docs/videos/tls-killswitch-demo-narrated.mp4` (3:52, 5.8 MB, 1280×720 H.264 + AAC 44.1 kHz) is the
narrated companion to the silent [`tls-killswitch-demo.mp4`](tls-killswitch-demo.mp4). It speaks every
overlay dialog of the 6-stage Auto-Play Tour aloud and marks the console section each dialog explains
with a bouncing, theme-colored **arrow pointer** plus a glow **spotlight** (see
[ADR-0009](../adr/0009-narrated-demo-video-pipeline-and-presenter-pointer-overlays.md)).

![Stage 4 of the narrated tour: the guardrail dialog with its arrow pointer and spotlight on the Controls & Guardrails section](../images/demo-narrated-guardrail-tour.png)
*Stage 4 — "Isolated Canary Failure & Policy Guardrails": the purple arrow pointer and glow spotlight mark the Controls & Guardrails section the dialog references.*

## Pipeline

```mermaid
flowchart LR
    M["narration.json<br/>(13 dialog segments,<br/>text + steps)"] --> G["scripts/generate_narration.py<br/>edge-tts · en-US-AriaNeural"]
    G -->|"per-file MP3 cache<br/>+ backoff 3/6/12/20/30/45 s"| A["narration/audio/*.mp3<br/>durations.json"]
    A --> R["scripts/record_demo_video.py<br/>--narration-dir"]
    R --> T["manual-pace tour<br/>each dialog held for its narration"]
    T -->|"screencast everyNthFrame=8<br/>+ explicit CDP screenshots"| F["raw frames<br/>(timestamped)"]
    F --> E["ffmpeg concat<br/>H.264 · 1280x720 · 24 fps"]
    A -->|"adelay + amix<br/>per-segment offsets"| X["narration-segments.json"]
    X --> E
    E --> O["tls-killswitch-demo-narrated.mp4<br/>(audio muxed drift-free)"]
```

1. **Synthesize** — `generate_narration.py` reads `narration/narration.json` (one entry per dialog:
   step label, spoken summary of the dialog's title / problem / solution / wire evidence) and renders
   each entry to `narration/audio/<id>.mp3` with edge-tts. Cached MP3s are reused; failures retry with
   exponential backoff (3/6/12/20/30/45 s) to survive Microsoft TTS HTTP 403 / WebSocket 1006 errors.
   Measured clip lengths are written to `narration/durations.json`.
2. **Record** — `record_demo_video.py --narration-dir` drives the live console through the tour at
   manual pace: every dialog stays on screen for its narration length (0.35 s lead-in, 0.55 s trailing
   silence, +0.35 s margin) and the recorder advances between dialogs. Screencast frames are captured
   at `everyNthFrame=8`; because a near-static page can starve the screencast of compositor frames,
   the recorder also takes explicit `Page.captureScreenshot` frames during dialog dismissal and the
   outro wait so the post-tour forensics view always reaches the timeline.
3. **Mux** — ffmpeg builds the video from the timestamped frames (`concat` demuxer, real-time holds)
   and mixes the narration track with `adelay`/`amix` at the per-segment offsets logged in
   `narration-segments.json`, so audio and video stay drift-free.

## Segment timeline

| # | Segment | Step label | Audio |
| :- | :--- | :--- | ---: |
| 1 | `intro` | — | 16.94 s |
| 2 | `s1` | STAGE 1 / 6 | 21.46 s |
| 3 | `s2_outage` | STAGE 2 / 6 · OUTAGE | 22.34 s |
| 4 | `s2_fail1` | STAGE 2 / 6 · FAILURE 1/3 | 8.40 s |
| 5 | `s2_fail2` | STAGE 2 / 6 · FAILURE 2/3 | 6.84 s |
| 6 | `s2_autotrip` | STAGE 2 / 6 · AUTO-TRIP | 24.84 s |
| 7 | `s3` | STAGE 3 / 6 | 20.78 s |
| 8 | `s4` | STAGE 4 / 6 | 24.31 s |
| 9 | `s5_probe1` | STAGE 5 / 6 · PROBE 1/3 | 7.06 s |
| 10 | `s5_probe2` | STAGE 5 / 6 · PROBE 2/3 | 6.53 s |
| 11 | `s5_ready` | STAGE 5 / 6 · READY | 15.74 s |
| 12 | `s6` | STAGE 6 / 6 · COMPLETE | 20.14 s |
| 13 | `outro` | — | 11.90 s |

Total narration: **207.3 s**; final video: **232.6 s** (includes lead-in, trailing silences, and the
forensics outro view).

## Regenerating

```bash
# Dev-only dependencies (product runtime stays dependency-free)
uv pip install --python .venv/bin/python playwright edge-tts

# 1. (Re)synthesize narration — cached MP3s are reused unless the text changes
.venv/bin/python scripts/generate_narration.py

# 2. Re-record (~4.5 min) and mux
.venv/bin/python scripts/record_demo_video.py \
    --output docs/videos/tls-killswitch-demo-narrated.mp4 \
    --narration-dir docs/videos/narration
```

## Troubleshooting

- **edge-tts HTTP 403 / WebSocket 1006:** transient Microsoft TTS endpoint errors. The generator
  retries each clip with exponential backoff (3/6/12/20/30/45 s) and caches successful MP3s, so a
  partial outage only delays the run.
- **Video freezes on the last dialog during the outro:** a near-static page produces too few
  compositor frames for `everyNthFrame=8` to deliver small changes. The recorder now captures
  explicit `Page.captureScreenshot` frames during dialog dismissal and the outro wait
  (`frame_close_*` / `frame_outro_*` files) — keep that behavior if you modify the screencast loop.
- **Audio/video drift:** never compress frame holds below real time in narration mode (the recorder
  lifts the 15 s concat cap for this reason) and always stamp frame timestamps synchronously in the
  screencast callback.
- **Arrow pointer not visible:** the marker is injected by `applySpotlight()` into the spotlighted
  section (`.tour-arrow-marker`, theme variants `.tour-arrow-{success,failure,fallback,canary,guardrail}`
  in `static/styles.css`). Verify the section receives the `tour-spotlight` class (`position: relative`
  anchor for the arrow) and that no ancestor clips overflow.