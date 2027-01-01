# Ship-Learn-Next Plan — Ship Narrated Demos

> Source content: the narrated-demo pipeline proven on `jsoehner/tls-killswitch-lab`
> (ADR-0009, `docs/videos/NARRATION.md`, commit `618a3db`) and the captured lessons
> `chroma:narrated_slide_video_edge_tts_resilience_and_sync_pipeline` +
> `chroma:playwright_screencast_static_page_freeze_and_explicit_frame_capture`.

## Quest Overview

**Goal:** In 4–8 weeks, ship narrated demo videos for **3 repos in your fleet** — each
reproducible from a committed pipeline with verified drift-free sync. Turn the one-off
tls-killswitch-lab recording into a repeatable shipping capability.

**Why this quest:** The pipeline works and is now documented, but it has only been *used
once*. Learning = doing better, not knowing more — the skill only compounds after the
second and third repo.

**Core lessons to practice (actionable, from the source):**

1. **Narration is data.** One manifest (segment → spoken text) drives TTS, on-screen
   holds, and muxing. Changing a sentence = edit text + rerun, never re-record.
2. **Screen states must outlive their voice-over.** Hold each dialog/scene for its
   audio length + padding; automate advancement (manual pace + Next), don't hope for it.
3. **Timestamped frames + `adelay`/`amix` = drift-free sync.** Never compress frame
   holds below real time when muxing narration.
4. **Static pages starve screencasts.** `everyNthFrame=N` delivers nothing for small
   changes on a near-static page — capture explicit CDP screenshots at critical
   transitions (dialog dismissal, section scrolls, outros).
5. **Verify like a skeptical reviewer.** Timeline overlap check, OCR spot-checks per
   segment, full-frame md5 freeze detection, full-file ffmpeg decode.
6. **Automate defensively.** Multi-path dismissal (Escape → click → direct JS call)
   with state diagnostics when something "should have worked."

---

## Rep 1: One narrated demo for the next repo

**Ship Goal:** Pick the next fleet repo with a demoable flow (a UI tour, a CLI workflow,
or a CI visualization), and ship a **60–90 second narrated MP4** with its committed
regeneration pipeline. Smallest version: 4–6 narration segments, no captions, no fancy
editing — just the proven loop end-to-end on new ground.

**Artifact destination (required):** `<repo>/docs/videos/<name>-narrated.mp4` plus
`narration/` manifest, durations, segment-log JSON, and the two scripts — committed and
pushed to that repo's default branch, same layout as tls-killswitch-lab.
**Repo to pick: ______ (fill in before starting).**

**Timeline:** within 7 days.

**Success Criteria:**

- [ ] MP4 exists with video + audio streams; audio ends inside video duration
- [ ] Segment timeline JSON: zero overlaps; every segment's hold ≥ its audio length
- [ ] One OCR/frame spot-check per segment (right screen at right time)
- [ ] Full-file `ffmpeg -v error -f null -` decode exits 0
- [ ] Manifest + scripts committed & pushed; regeneration is one documented command block

**What you'll practice (from the source):**

- Manifest-driven narration + TTS caching/backoff (Lesson 1; memory: edge-tts 403/1006)
- Narration-length holds and manual-pace advancement (Lesson 2)
- `adelay`/`amix` drift-free muxing, synchronous frame timestamping (Lesson 3)
- Static-hold explicit frames + verification battery (Lessons 4–5)

**Action Steps:**

1. Pick repo + the **single** flow to narrate (one flow, not the whole product). (30 min)
2. Write `narration.json`: 4–6 segments, spoken text per screen state. (1 h)
3. Adapt the proven scripts: `scripts/generate_narration.py` +
   `scripts/record_demo_video.py --narration-dir` from tls-killswitch-lab (copy or
   parameterize). (2–4 h)
4. Install dev deps in the target repo's venv (`uv pip install --python .venv/bin/python
   playwright edge-tts`), run, mux, verify (timeline + spot-checks + decode). (1–2 h)
5. Commit + push with the regeneration command in docs. **Ship it.**

**Minimal resources (only for this rep):**

- `jsoehner/tls-killswitch-lab` scripts + `docs/videos/NARRATION.md` (the proven loop)
- Memory: `chroma:narrated_slide_video_edge_tts_resilience_and_sync_pipeline` (TTS retries)
- Chrome (system) + ffmpeg (system) — no new tools

**After shipping — reflection:**

- What actually happened? Which segment's timing was hardest?
- What worked? What didn't? (TTS failures? frame stalls? sync drift?)
- What surprised you?
- Rate this rep: ___/10
- One thing to do differently next time?

---

## Rep 2: Captions + a transcript approval gate

**Builds on:** Rep 1's pipeline + whatever timing issues it surfaced.
**New element (one):** WebVTT captions from edge-tts word boundaries + a human review
step — present the transcript for approval *before* final render (per the memory lesson),
and optionally an interactive HTML timeline player.
**Ship goal:** Rep 1's video re-shipped with a committed `.vtt` caption file (sidecar or
burned-in) + the review step documented.

## Rep 3: Reusable, parameterized tooling

**Builds on:** Reps 1–2.
**New element (one):** extraction into a shared, repo-agnostic CLI/script set (manifest
schema + per-repo adapter + one regenerate command) so any fleet repo gets a narrated
demo with ~3 lines of config.
**Ship goal:** the tooling published/installed where the fleet can consume it.

## Rep 4: CI-integrated regeneration (or a second voice/language)

**New element (one):** GitHub Actions auto-regenerates the narrated demo on UI/doc
changes (SHA-pinned actions per governance) — or add a second language/voice track.

## Rep 5: Distribution & showcase

**New element (one):** publish the demos (playlist / gallery page / README heroes across
the fleet) and measure: views, feedback, which demo drove repo traction.

---

## Remember

- This is about **doing**, not studying — 100 reps beat 100 hours.
- Each rep adds **one** new element; difficulty rises only after the previous rep ships.
- Every rep = Plan → Do → Reflect → Next. Come back after shipping to reflect and
  plan the next rep against what *actually* happened.
- Ship something real, then improve it. This is rep 1 of many — not perfection.