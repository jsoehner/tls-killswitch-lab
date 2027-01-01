"use strict";

const MAX_FEED_ITEMS = 60;
const STAGES = [
  {
    num: 1,
    theme: "success",
    spotlightId: "section-topology",
    title: "Stage 1 — Healthy TLS 1.3 Steady State",
    text: "Send a live HTTPS request to confirm the gateway negotiates TLSv1.3 with AEAD encryption and Perfect Forward Secrecy against the local OpenSSL upstream.",
    problem: "Enforcing strict TLS 1.3 protects traffic best, but real-world middleboxes or vendor patches can break TLS 1.3 unexpectedly.",
    solution: "Pre-install a tested, zero-restart TLS 1.3 kill switch so normal traffic runs on TLS 1.3 while an approved fallback is ready in milliseconds.",
  },
  {
    num: 2,
    theme: "failure",
    spotlightId: "section-metrics",
    title: "Stage 2 — Upstream TLS 1.3 Regression & Auto-Trip",
    text: "Switch the upstream to tls13_broken (TLS 1.2 only) and send requests until 3 consecutive TLS 1.3 handshake failures automatically trip the circuit breaker.",
    problem: "Upstream drops TLS 1.3 ClientHellos with TLSV1_ALERT_PROTOCOL_VERSION. Without a kill switch, every customer request fails during an outage.",
    solution: "After 3 consecutive failures, the circuit breaker atomically swaps the active SSLContext to TLS 1.2 (PFS-only ECDHE + AEAD) with zero process restart.",
  },
  {
    num: 3,
    theme: "fallback",
    spotlightId: "section-topology",
    title: "Stage 3 — Safe TLS 1.2 (PFS-Only) Fallback Traffic",
    text: "With zero process restart, send a live request to verify atomic failover onto TLSv1.2 using strict ECDHE + AEAD cipher suites (PFS verified).",
    problem: "Ad-hoc incident rollbacks often widen TLS settings too far—accidentally allowing TLS 1.0/1.1, Static RSA, CBC, or SHA-1.",
    solution: "The kill switch caps TLS bounds to TLSv1.2..TLSv1.2 with an explicit 6-suite ECDHE + AEAD allowlist so availability returns without losing forward secrecy.",
  },
  {
    num: 4,
    theme: "guardrail",
    spotlightId: "section-controls",
    title: "Stage 4 — Isolated Canary Failure & Policy Guardrails",
    text: "Run an isolated TLS 1.3 canary probe while live traffic remains safe on TLS 1.2 PFS, and observe guardrails blocking premature restores and weak ciphers.",
    problem: "Promoting traffic back too early causes protocol flapping, while unsafe downgrade overrides destroy cryptographic posture.",
    solution: "Disposable TLS 1.3 canary probes verify health safely off the live path. Premature restores (409) and weak suites raise policy blocks and log audit events.",
  },
  {
    num: 5,
    theme: "canary",
    spotlightId: "section-metrics",
    title: "Stage 5 — Upstream Remediated & 3/3 Canary Gate",
    text: "Remediate the upstream back to tls13_healthy and pass 3 consecutive isolated TLS 1.3 canary probes before promoting live traffic.",
    problem: "During rolling vendor fixes, some upstream nodes may pass TLS 1.3 while others still fail—making a single probe unreliable.",
    solution: "Require 3/3 consecutive isolated TLS 1.3 canary successes (any failure resets to 0/3) while customer traffic remains safely on TLS 1.2 PFS.",
  },
  {
    num: 6,
    theme: "success",
    spotlightId: "section-forensics",
    title: "Stage 6 — Promote TLS 1.3 & Verify SHA-256 Audit Chain",
    text: "Reintroduce TLS 1.3, send a final request over TLSv1.3, and verify the tamper-evident SHA-256 hash chain across all recorded events.",
    problem: "Plain-text logs cannot prove who changed transport security, when it changed, or whether any failed probe was deleted post-incident.",
    solution: "Promote back to TLS_1_3_STRICT atomically and verify every SHA-256 hash link from genesis to head_hash in the append-only JSONL audit log.",
  },
];

const appState = {
  authToken: "",
  authRequired: false,
  latestStatus: null,
  auditEvents: [],
  selectedAuditSeq: null,
  feedItems: [],
  liveTrafficTimer: null,
  tourRunning: false,
  tourAbortRequested: false,
  tourPaused: false,
  waitResolver: null,
  spotlightEl: null,
  overlaysEnabled: true,
  currentStage: 1,
};

function nowStamp() {
  return new Date().toLocaleTimeString([], { hour12: false });
}

function getHeaders() {
  const headers = { "Content-Type": "application/json" };
  if (appState.authToken) {
    headers["Authorization"] = "Bearer " + appState.authToken;
  }
  return headers;
}

function setBanner(text, isError) {
  const el = document.getElementById("action-banner");
  el.textContent = text;
  el.className = "banner " + (isError ? "error" : "ok");
}

function clearSpotlight() {
  if (appState.spotlightEl) {
    const arrow = appState.spotlightEl.querySelector(".tour-arrow-marker");
    if (arrow) arrow.remove();
    appState.spotlightEl.classList.remove(
      "tour-spotlight",
      "spotlight-success",
      "spotlight-failure",
      "spotlight-fallback",
      "spotlight-canary",
      "spotlight-guardrail"
    );
    appState.spotlightEl = null;
  }
}

function applySpotlight(sectionId, theme) {
  clearSpotlight();
  if (!sectionId) return;
  const el = document.getElementById(sectionId);
  if (!el) return;
  el.classList.add("tour-spotlight", "spotlight-" + (theme || "canary"));
  // Animated arrow marker showing which section the dialog points to.
  const arrow = document.createElement("div");
  arrow.className = "tour-arrow-marker tour-arrow-" + (theme || "canary");
  arrow.setAttribute("aria-hidden", "true");
  el.appendChild(arrow);
  appState.spotlightEl = el;
  el.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function setTourProgressSegments(filledCount, theme) {
  const segs = document.querySelectorAll("#tour-progress-bar .tseg");
  const modClass = theme === "canary" ? "" : (" tseg-" + theme);
  segs.forEach((seg, idx) => {
    seg.className = idx < filledCount ? ("tseg tseg-on" + modClass) : "tseg";
  });
}

function showTourDialog(opts) {
  const theme = opts.theme || "canary";
  const overlay = document.getElementById("tour-overlay");
  const dialog = document.getElementById("tour-dialog");
  const outcomePill = document.getElementById("tour-outcome-pill");
  const solutionBox = document.getElementById("tour-solution-box");
  const wireBox = document.getElementById("tour-wire-box");
  const pauseBtn = document.getElementById("btn-tour-pause");
  const nextBtn = document.getElementById("btn-tour-next");

  dialog.className = "tour-dialog dialog-theme-" + theme;
  document.getElementById("tour-step-pill").textContent = opts.stepLabel || "LIVE DEMO";
  outcomePill.textContent = opts.outcomeLabel || "INFO";
  outcomePill.className = "dialog-outcome outcome-" + theme;

  document.getElementById("tour-dialog-title").textContent = opts.title || "";
  document.getElementById("tour-dialog-summary").textContent = opts.summary || "";
  document.getElementById("tour-problem-text").textContent = opts.problem || "";
  document.getElementById("tour-solution-text").textContent = opts.solution || "";

  if (theme === "fallback") {
    solutionBox.className = "callout-box callout-solution solution-fallback";
  } else if (theme === "canary") {
    solutionBox.className = "callout-box callout-solution solution-canary";
  } else if (theme === "guardrail") {
    solutionBox.className = "callout-box callout-solution solution-guardrail";
  } else {
    solutionBox.className = "callout-box callout-solution";
  }

  if (opts.wireEvidence) {
    wireBox.className = "tour-wire-box wire-" + (opts.wireVariant || "ok");
    document.getElementById("tour-wire-text").textContent = opts.wireEvidence;
  } else {
    wireBox.className = "tour-wire-box hidden";
    document.getElementById("tour-wire-text").textContent = "";
  }

  if (opts.showTourControls) {
    pauseBtn.classList.remove("hidden");
    pauseBtn.textContent = appState.tourPaused ? "Resume" : "Pause";
    nextBtn.textContent = opts.nextLabel || "Next Step →";
  } else {
    pauseBtn.classList.add("hidden");
    nextBtn.textContent = opts.nextLabel || "Got It";
  }

  const filled = typeof opts.progressSegments === "number" ? opts.progressSegments : 6;
  setTourProgressSegments(filled, theme);
  document.getElementById("tour-countdown").textContent =
    opts.countdownText || (opts.showTourControls ? "Ready" : "Manual action overlay");

  overlay.classList.remove("hidden");
  applySpotlight(opts.spotlightId, theme);
}

function hideTourDialog() {
  document.getElementById("tour-overlay").classList.add("hidden");
  clearSpotlight();
}

function getTourPaceMs() {
  const sel = document.getElementById("tour-pace");
  const parsed = Number(sel ? sel.value : "6000");
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 6000;
}

function resolveCurrentWait() {
  if (appState.waitResolver) {
    const fn = appState.waitResolver;
    appState.waitResolver = null;
    fn();
  }
}

function waitForReader(theme, customLabel) {
  return new Promise((resolve) => {
    let settled = false;
    let timerId = null;

    const finish = () => {
      if (settled) return;
      settled = true;
      if (timerId !== null) clearInterval(timerId);
      if (appState.waitResolver === finish) appState.waitResolver = null;
      resolve();
    };

    appState.waitResolver = finish;

    const countdownEl = document.getElementById("tour-countdown");
    const totalMs = getTourPaceMs();

    if (totalMs === 0) {
      setTourProgressSegments(6, theme);
      countdownEl.textContent = customLabel || "Manual pace — click Next Step when ready";
      return;
    }

    let remainingMs = totalMs;
    const updateDisplay = () => {
      if (appState.tourAbortRequested) {
        finish();
        return;
      }
      const curPace = getTourPaceMs();
      if (curPace === 0) {
        setTourProgressSegments(6, theme);
        countdownEl.textContent = "Manual pace — click Next Step when ready";
        return;
      }
      if (appState.tourPaused) {
        countdownEl.textContent = "Paused — click Resume or Next Step";
        return;
      }
      const ratio = Math.max(0, Math.min(1, 1 - remainingMs / Math.max(1, totalMs)));
      const segCount = Math.max(1, Math.min(6, Math.ceil(ratio * 6)));
      setTourProgressSegments(segCount, theme);
      const secs = Math.max(1, Math.ceil(remainingMs / 1000));
      countdownEl.textContent = "Auto-advancing in " + secs + "s (click Pause to hold)";
    };

    updateDisplay();
    timerId = setInterval(() => {
      if (appState.tourAbortRequested) {
        finish();
        return;
      }
      if (getTourPaceMs() === 0) {
        updateDisplay();
        return;
      }
      if (!appState.tourPaused) {
        remainingMs -= 250;
        if (remainingMs <= 0) {
          setTourProgressSegments(6, theme);
          finish();
          return;
        }
      }
      updateDisplay();
    }, 250);
  });
}

// Transitional status dialogs (failure/probe progress) are short in timed mode
// but must respect the reader in manual (pace 0) mode so narration can hold them.
async function waitForFlashReader(theme, manualLabel) {
  if (getTourPaceMs() === 0) {
    await waitForReader(theme, manualLabel || "Manual pace — click Next Step when ready");
    return;
  }
  await new Promise((r) => setTimeout(r, Math.max(950, Math.round(getTourPaceMs() * 0.45))));
}

function maybeShowManualOverlay(opts) {
  if (!appState.overlaysEnabled || appState.tourRunning) return;
  showTourDialog({
    ...opts,
    showTourControls: false,
    progressSegments: 6,
    nextLabel: "Dismiss",
  });
}

function pushFeed(kind, statusLabel, statusClass, detail) {
  appState.feedItems.unshift({
    time: nowStamp(),
    kind,
    statusLabel,
    statusClass,
    detail,
  });
  if (appState.feedItems.length > MAX_FEED_ITEMS) {
    appState.feedItems.length = MAX_FEED_ITEMS;
  }
  renderFeed();
}

function renderFeed() {
  const container = document.getElementById("wire-feed");
  container.textContent = "";
  if (appState.feedItems.length === 0) {
    const empty = document.createElement("div");
    empty.className = "feed-empty muted";
    empty.textContent = "No wire events yet. Click \"Send Single TLS Request\" or \"Auto-Play 6-Stage Tour\".";
    container.appendChild(empty);
    return;
  }

  for (const item of appState.feedItems) {
    const card = document.createElement("div");
    card.className = "feed-item";

    const head = document.createElement("div");
    head.className = "feed-item-head";

    const badges = document.createElement("div");
    badges.className = "feed-badges";

    const kindTag = document.createElement("span");
    kindTag.className = "tag tag-info";
    kindTag.textContent = item.kind;
    badges.appendChild(kindTag);

    const statusTag = document.createElement("span");
    statusTag.className = "tag " + item.statusClass;
    statusTag.textContent = item.statusLabel;
    badges.appendChild(statusTag);

    const timeEl = document.createElement("span");
    timeEl.className = "feed-time";
    timeEl.textContent = item.time;

    head.appendChild(badges);
    head.appendChild(timeEl);

    const detail = document.createElement("div");
    detail.className = "feed-detail";
    detail.textContent = item.detail;

    card.appendChild(head);
    card.appendChild(detail);
    container.appendChild(card);
  }
}

function updateBadge(state) {
  const badge = document.getElementById("state-badge");
  badge.textContent = state;
  if (state === "TLS13_ENFORCED") {
    badge.className = "badge badge-ok";
  } else if (state === "FALLBACK_TLS12_PFS") {
    badge.className = "badge badge-warn";
  } else {
    badge.className = "badge badge-info";
  }
}

function updateSegmentedMeter(elementId, count, fillClass) {
  const segs = document.querySelectorAll("#" + elementId + " .seg");
  segs.forEach((seg, idx) => {
    seg.className = idx < count ? ("seg " + fillClass) : "seg";
  });
}

function updateTopology(status) {
  const isFallback = status.state === "FALLBACK_TLS12_PFS";
  const isCanary = status.state === "CANARY_PROBING_TLS13";
  const upstreamBroken = status.upstream_mode === "tls13_broken";

  const nodeCtx = document.getElementById("node-ctx");
  const nodeUpstream = document.getElementById("node-upstream");
  const nodeCanary = document.getElementById("node-canary");
  const linkGwCtx = document.getElementById("link-gw-ctx");
  const linkCtxUp = document.getElementById("link-ctx-up");
  const linkCanaryUp = document.getElementById("link-canary-up");
  const wireLabel = document.getElementById("label-wire-proto");
  const legend = document.getElementById("flow-legend");

  nodeCtx.setAttribute("class", isFallback ? "topo-node node-tls12" : "topo-node node-tls13");
  nodeUpstream.setAttribute("class", upstreamBroken ? "topo-node node-error" : "topo-node node-tls13");
  nodeCanary.setAttribute(
    "class",
    (isCanary || status.consecutive_canary_passes > 0) ? "topo-node node-canary" : "topo-node"
  );

  if (isFallback) {
    linkGwCtx.setAttribute("class", "topo-link link-tls12");
    linkGwCtx.setAttribute("marker-end", "url(#arrow-amber)");
    linkCtxUp.setAttribute("class", "topo-link link-tls12");
    linkCtxUp.setAttribute("marker-end", "url(#arrow-amber)");
    wireLabel.textContent = "TLS 1.2 (PFS AEAD)";
    legend.textContent = "Active Path: TLS 1.2 PFS Fallback";
  } else if (upstreamBroken) {
    linkGwCtx.setAttribute("class", "topo-link link-error");
    linkGwCtx.setAttribute("marker-end", "url(#arrow-red)");
    linkCtxUp.setAttribute("class", "topo-link link-error");
    linkCtxUp.setAttribute("marker-end", "url(#arrow-red)");
    wireLabel.textContent = "TLS 1.3 FAIL";
    legend.textContent = "Active Path: Upstream TLS 1.3 Errors";
  } else {
    linkGwCtx.setAttribute("class", "topo-link link-tls13");
    linkGwCtx.setAttribute("marker-end", "url(#arrow-green)");
    linkCtxUp.setAttribute("class", "topo-link link-tls13");
    linkCtxUp.setAttribute("marker-end", "url(#arrow-green)");
    wireLabel.textContent = "TLS 1.3 AEAD";
    legend.textContent = "Active Path: TLS 1.3 Strict";
  }

  if (isCanary || status.consecutive_canary_passes > 0) {
    linkCanaryUp.setAttribute("class", "topo-link link-canary");
    linkCanaryUp.setAttribute("marker-end", "url(#arrow-blue)");
  } else {
    linkCanaryUp.setAttribute("class", "topo-link link-idle");
    linkCanaryUp.setAttribute("marker-end", "url(#arrow-muted)");
  }

  document.getElementById("svg-ctx-profile").textContent = status.ssl_policy.profile;
  document.getElementById("svg-ctx-gen").textContent =
    "Gen #" + status.ssl_policy.generation + " · " +
    status.ssl_policy.minimum_version + ".." + status.ssl_policy.maximum_version;
  document.getElementById("svg-upstream-mode").textContent =
    upstreamBroken ? "Broken (TLS 1.2 PFS only)" : "Healthy (TLS 1.3 + 1.2 PFS)";
  document.getElementById("svg-flags-state").textContent =
    "kill-switch: " + String(status.kill_switch_enabled);
  document.getElementById("svg-audit-state").textContent =
    (status.audit_chain.valid ? "VALID" : "TAMPERED") + " (" + status.audit_chain.total_events + ")";
  document.getElementById("svg-canary-count").textContent =
    status.consecutive_canary_passes + " / " + status.canary_required_passes + " passes";
}

function deriveStage(status) {
  if (appState.tourRunning) {
    return appState.currentStage;
  }
  if (status.state === "TLS13_ENFORCED") {
    if (status.upstream_mode === "tls13_broken") return 2;
    if (status.counters && status.counters.reintroductions_total > 0) return 6;
    return 1;
  }
  if (status.state === "FALLBACK_TLS12_PFS" || status.state === "CANARY_PROBING_TLS13") {
    if (status.upstream_mode === "tls13_healthy") {
      return status.ready_to_reintroduce ? 6 : 5;
    }
    if (status.counters && status.counters.canary_failures_total > 0) return 4;
    return 3;
  }
  return 1;
}

function renderStepper(stageNum) {
  appState.currentStage = stageNum;
  const items = document.querySelectorAll("#stepper .step");
  items.forEach((el) => {
    const n = Number(el.dataset.stage);
    if (n < stageNum) {
      el.className = "step done";
    } else if (n === stageNum) {
      el.className = "step active";
    } else {
      el.className = "step";
    }
  });
  const info = STAGES[Math.max(0, Math.min(STAGES.length - 1, stageNum - 1))];
  document.getElementById("narrator-title").textContent = info.title;
  document.getElementById("narrator-text").textContent = info.text;
}

function renderStatus(status) {
  appState.latestStatus = status;
  appState.authRequired = Boolean(status.auth_required);

  const authBtn = document.getElementById("btn-auth-toggle");
  if (appState.authRequired && !appState.authToken) {
    authBtn.className = "btn btn-warning btn-sm";
    authBtn.textContent = "Unlock Auth Token";
  } else {
    authBtn.className = "btn btn-secondary btn-sm";
    authBtn.textContent = appState.authToken ? "Auth Token Set" : "Auth Token";
  }

  updateBadge(status.state);
  updateTopology(status);
  renderStepper(deriveStage(status));

  document.getElementById("metric-profile").textContent = status.ssl_policy.profile;
  document.getElementById("metric-gen").textContent =
    "Gen #" + status.ssl_policy.generation +
    " (" + status.ssl_policy.minimum_version + ".." + status.ssl_policy.maximum_version + ")";

  if (status.last_telemetry) {
    document.getElementById("metric-proto").textContent =
      status.last_telemetry.protocol + (status.last_telemetry.pfs_verified ? " (PFS ✓)" : " (NON-PFS)");
    document.getElementById("metric-cipher").textContent = status.last_telemetry.cipher_name;
  } else {
    document.getElementById("metric-proto").textContent = "No request yet";
    document.getElementById("metric-cipher").textContent = "Click 'Send Single TLS Request'";
  }

  document.getElementById("metric-upstream").textContent =
    status.upstream_mode === "tls13_healthy" ? "Healthy (TLS 1.3)" : "Broken (TLS 1.2 only)";
  document.getElementById("metric-failures").textContent =
    "Failures: " + status.consecutive_failures + " / " + status.auto_trip_threshold;
  updateSegmentedMeter(
    "failure-meter",
    Math.min(3, status.consecutive_failures),
    status.consecutive_failures >= status.auto_trip_threshold ? "fill-red" : "fill-amber"
  );

  document.getElementById("metric-canary").textContent =
    status.consecutive_canary_passes + " / " + status.canary_required_passes +
    (status.ready_to_reintroduce ? " (Ready)" : "");
  updateSegmentedMeter(
    "canary-meter",
    Math.min(3, status.consecutive_canary_passes),
    "fill-green"
  );

  const auditValid = Boolean(status.audit_chain.valid);
  document.getElementById("metric-audit-health").textContent =
    "Audit: " + (auditValid ? "VALID" : "TAMPERED") + " (" + status.audit_chain.total_events + ")";

  const headPill = document.getElementById("audit-head-pill");
  headPill.className = auditValid ? "pill pill-ok" : "pill pill-err";
  headPill.textContent =
    "Chain: " + (auditValid ? "VALID" : "TAMPERED") + " · " + status.audit_chain.head_hash.slice(0, 10) + "…";

  if (status.flags_document) {
    document.getElementById("flags-json").textContent = JSON.stringify(status.flags_document, null, 2);
  }
  const backend = (status.flag_provider && status.flag_provider.provider_backend) || "unknown";
  document.getElementById("flags-backend-badge").textContent = "Provider: " + backend;
  document.getElementById("flags-path-label").textContent =
    (status.flag_provider && status.flag_provider.flags_path) || "";
}

function eventMatchesFilter(ev, filterVal) {
  if (filterVal === "ALL") return true;
  if (filterVal === "KILLSWITCH_TRIPPED") return ev.event_type.startsWith("KILLSWITCH_TRIPPED");
  if (filterVal === "CANARY_PROBE") return ev.event_type.startsWith("CANARY_PROBE");
  if (filterVal === "TLS13_REINTRODUCED") return ev.event_type.startsWith("TLS13_REINTRODUCED");
  return ev.event_type === filterVal;
}

function openAuditInspector(ev) {
  appState.selectedAuditSeq = ev.seq;
  document.getElementById("inspector-title").textContent =
    "Audit Event #" + ev.seq + " — " + ev.event_type;
  document.getElementById("inspector-chain").textContent =
    "prev_hash: " + ev.prev_hash + "  →  event_hash: " + ev.event_hash;
  document.getElementById("inspector-json").textContent = JSON.stringify(ev, null, 2);
  document.getElementById("audit-inspector").classList.remove("hidden");
  renderAudit(appState.auditEvents);
}

function renderAudit(events) {
  appState.auditEvents = events;
  const filterVal = document.getElementById("audit-filter").value;
  const tbody = document.getElementById("audit-body");
  tbody.textContent = "";
  const filtered = events.filter((ev) => eventMatchesFilter(ev, filterVal)).slice().reverse();

  if (filtered.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 7;
    td.className = "muted";
    td.textContent = "No audit events match the current filter.";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const ev of filtered) {
    const tr = document.createElement("tr");
    tr.className = ev.seq === appState.selectedAuditSeq ? "audit-row selected" : "audit-row";
    tr.addEventListener("click", () => openAuditInspector(ev));

    const cells = [
      String(ev.seq),
      ev.event_type,
      ev.previous_state + " -> " + ev.new_state,
      ev.negotiated_protocol ? (ev.negotiated_protocol + " / " + ev.cipher_suite) : "—",
      ev.actor,
      ev.reason,
      ev.event_hash.slice(0, 14) + "…",
    ];
    cells.forEach((value, idx) => {
      const td = document.createElement("td");
      if (idx === 1 || idx === 6) {
        const code = document.createElement("code");
        code.textContent = value;
        td.appendChild(code);
      } else {
        td.textContent = value;
      }
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  }
}

async function refreshMetrics() {
  const res = await fetch("/metrics");
  const text = await res.text();
  document.getElementById("metrics-text").textContent = text;
}

async function refreshAll() {
  const [statusRes, auditRes] = await Promise.all([
    fetch("/api/v1/status"),
    fetch("/api/v1/audit?limit=100", { headers: getHeaders() }),
  ]);
  const status = await statusRes.json();
  renderStatus(status);

  if (!auditRes.ok) {
    if (auditRes.status === 401) {
      document.getElementById("auth-bar").classList.remove("hidden");
      setBanner("Audit endpoint requires a Bearer token. Enter TLS_KILLSWITCH_ADMIN_TOKEN above.", true);
    }
    if (!document.getElementById("panel-metrics").classList.contains("hidden")) {
      await refreshMetrics();
    }
    return;
  }

  const audit = await auditRes.json();
  renderAudit(audit.events);

  if (!document.getElementById("panel-metrics").classList.contains("hidden")) {
    await refreshMetrics();
  }
}

async function postAction(url, body, onResult) {
  const res = await fetch(url, {
    method: "POST",
    headers: getHeaders(),
    body: JSON.stringify(body || {}),
  });
  const data = await res.json();
  if (res.status === 401) {
    document.getElementById("auth-bar").classList.remove("hidden");
    setBanner(data.error || "Unauthorized. Enter your Bearer token above.", true);
    pushFeed("AUTH", "401", "tag-err", "Mutation blocked until valid Bearer token is supplied.");
    maybeShowManualOverlay({
      stepLabel: "AUTH REQUIRED",
      outcomeLabel: "401 BLOCKED",
      theme: "failure",
      title: "Bearer Token Required",
      summary: "This server protects mutating POST endpoints with TLS_KILLSWITCH_ADMIN_TOKEN.",
      problem: "An unauthenticated caller tried to modify live TLS transport security settings.",
      solution: "Enter your Bearer token in the header bar above (stored in browser memory only).",
      wireEvidence: data.error || "HTTP 401 Unauthorized",
      wireVariant: "fail",
      spotlightId: "section-controls",
    });
    return { ok: false, data };
  }
  if (!res.ok) {
    const msg = data.error || "Action failed.";
    setBanner(msg, true);
    if (onResult) {
      onResult(false, data);
    } else {
      pushFeed("API", "ERROR", "tag-err", msg);
    }
    if (data.status) {
      renderStatus(data.status);
    }
    await refreshAll();
    return { ok: false, data };
  }

  if (onResult) {
    onResult(true, data);
  }
  if (data.status) {
    renderStatus(data.status);
  }
  await refreshAll();
  return { ok: true, data };
}

function stopLiveTraffic() {
  if (appState.liveTrafficTimer !== null) {
    clearInterval(appState.liveTrafficTimer);
    appState.liveTrafficTimer = null;
  }
  const btn = document.getElementById("btn-live-traffic");
  btn.textContent = "Start Live Traffic (1 req/s)";
  btn.className = "btn btn-secondary";
}

function sendLiveRequest() {
  return postAction("/api/v1/request", {}, (ok, d) => {
    if (!ok) return;
    const r = d.request;
    if (r.ok) {
      const msg = r.protocol + " | " + r.cipher_name + " | PFS=" + r.pfs_verified + " | " + r.latency_ms + "ms";
      setBanner("OK: " + msg, false);
      const is13 = r.protocol === "TLSv1.3";
      pushFeed("REQUEST", is13 ? "OK 1.3" : "OK 1.2", is13 ? "tag-ok" : "tag-warn", msg);
      maybeShowManualOverlay({
        stepLabel: is13 ? "STAGE 1 / 6" : "STAGE 3 / 6",
        outcomeLabel: is13 ? "TLS 1.3 SUCCESS" : "SAFE FALLBACK",
        theme: is13 ? "success" : "fallback",
        title: is13 ? "Live TLS 1.3 Request Succeeded" : "Live Traffic Protected on TLS 1.2 (PFS)",
        summary: is13
          ? "Real OpenSSL handshake completed over strict TLS 1.3 with AEAD encryption."
          : "Zero-restart hot-swap kept traffic flowing over TLS 1.2 with Perfect Forward Secrecy.",
        problem: is13
          ? "Middleboxes or vendor regressions can unexpectedly break strict TLS 1.3 connections."
          : "Upstream currently cannot speak TLS 1.3, so strict TLS 1.3 would cause an outage.",
        solution: is13
          ? "The kill switch stands by armed and audited, ready to fail over in milliseconds if errors appear."
          : "TLS 1.2 fallback is pinned to ECDHE + AEAD only—no TLS 1.0/1.1, Static RSA, CBC, or SHA-1.",
        wireEvidence: "[NEGOTIATED] " + msg,
        wireVariant: is13 ? "ok" : "warn",
        spotlightId: "section-topology",
      });
    } else {
      const tag = r.auto_tripped ? "AUTO-TRIP" : "FAIL";
      const msg = (r.auto_tripped ? "[AUTO-TRIPPED -> TLS 1.2 PFS] " : "") + r.error;
      setBanner("FAILED (" + r.state + "): " + msg, true);
      pushFeed("REQUEST", tag, "tag-err", msg);
      const s = d.status || {};
      maybeShowManualOverlay({
        stepLabel: "STAGE 2 / 6",
        outcomeLabel: r.auto_tripped ? "AUTO-TRIPPED" : "HANDSHAKE FAIL",
        theme: r.auto_tripped ? "fallback" : "failure",
        title: r.auto_tripped
          ? "Circuit Breaker Tripped -> Swapped to TLS 1.2 PFS"
          : "TLS 1.3 Handshake Rejected (" + (s.consecutive_failures || "?") + "/" + (s.auto_trip_threshold || 3) + ")",
        summary: r.auto_tripped
          ? "The failure threshold was reached. Live SSLContext was atomically swapped with zero restart."
          : "The upstream refused the TLS 1.3 ClientHello; failure counter incremented toward auto-trip.",
        problem: "Without an automatic kill switch, every client request keeps failing until operators rebuild and restart.",
        solution: r.auto_tripped
          ? "Next request immediately succeeds on TLS 1.2 PFS (ECDHE + AEAD) while audit logs capture the trip event."
          : "Keep sending requests—at 3/3 consecutive failures the circuit breaker automatically engages safe TLS 1.2 PFS fallback.",
        wireEvidence: "[ERROR] " + r.error,
        wireVariant: r.auto_tripped ? "warn" : "fail",
        spotlightId: "section-metrics",
      });
    }
  });
}

function breakUpstream() {
  return postAction("/api/v1/upstream/mode", { mode: "tls13_broken" }, (ok) => {
    if (!ok) return;
    const msg = "Upstream switched to tls13_broken (TLS 1.2 PFS only). Send 3 requests to auto-trip.";
    setBanner(msg, false);
    pushFeed("UPSTREAM", "BROKEN", "tag-err", msg);
    maybeShowManualOverlay({
      stepLabel: "STAGE 2 / 6",
      outcomeLabel: "OUTAGE INJECTED",
      theme: "failure",
      title: "Upstream Regressed to TLS 1.2 Only",
      summary: "Simulates a middlebox, WAF, or vendor firmware update that suddenly rejects TLS 1.3.",
      problem: "Strict TLS 1.3 clients will receive TLSV1_ALERT_PROTOCOL_VERSION alerts and drop traffic.",
      solution: "Send 3 live requests to watch the circuit breaker auto-trip to safe TLS 1.2 (PFS) fallback.",
      wireEvidence: "Upstream mode -> tls13_broken (accepts TLSv1.2 PFS only)",
      wireVariant: "fail",
      spotlightId: "section-topology",
    });
  });
}

function healUpstream() {
  return postAction("/api/v1/upstream/mode", { mode: "tls13_healthy" }, (ok) => {
    if (!ok) return;
    const msg = "Upstream remediated (tls13_healthy). Run 3 isolated TLS 1.3 canary probes before restoring.";
    setBanner(msg, false);
    pushFeed("UPSTREAM", "HEALTHY", "tag-ok", msg);
    maybeShowManualOverlay({
      stepLabel: "STAGE 5 / 6",
      outcomeLabel: "UPSTREAM PATCHED",
      theme: "canary",
      title: "Upstream Supports TLS 1.3 Again",
      summary: "The simulated vendor outage is fixed, but live traffic stays protected on TLS 1.2 PFS for now.",
      problem: "Flipping production traffic back immediately risks flapping if only some upstream nodes are patched.",
      solution: "Run 3 consecutive isolated TLS 1.3 canary probes (0 impact on live TLS 1.2 traffic) to unlock promotion.",
      wireEvidence: "Upstream mode -> tls13_healthy (ready for canary probing)",
      wireVariant: "ok",
      spotlightId: "section-metrics",
    });
  });
}

function manualTrip() {
  const reason = document.getElementById("trip-reason").value.trim() || "Manual fallback triggered from browser console.";
  const ticketId = document.getElementById("trip-ticket").value.trim() || "INC-DEMO";
  return postAction(
    "/api/v1/killswitch/trip",
    { reason, ticket_id: ticketId },
    (ok, d) => {
      if (!ok) return;
      const msg = "Kill switch ENGAGED -> " + d.result.profile + " (gen #" + d.result.generation + ", ticket=" + ticketId + ")";
      setBanner(msg, false);
      pushFeed("TRIP", "MANUAL", "tag-warn", msg);
      maybeShowManualOverlay({
        stepLabel: "MANUAL OVERRIDE",
        outcomeLabel: "FALLBACK ACTIVE",
        theme: "fallback",
        title: "Manual Kill Switch Engaged",
        summary: "An operator switched live traffic to TLS_1_2_PFS_FALLBACK without restarting the service.",
        problem: "Waiting for automated failure thresholds or container redeploys extends incident impact.",
        solution: "Atomic SSLContext swap (gen #" + d.result.generation + ") logged with ticket " + ticketId + " in the SHA-256 audit chain.",
        wireEvidence: msg,
        wireVariant: "warn",
        spotlightId: "section-topology",
      });
    }
  );
}

function runCanaryProbe() {
  return postAction("/api/v1/killswitch/probe", {}, (ok, d) => {
    if (!ok) return;
    const p = d.probe;
    const msg =
      (p.protocol || "no handshake") + " | passes=" + p.consecutive_passes + "/" + p.required_passes +
      " | " + p.latency_ms + "ms" + (p.error ? " | err=" + p.error : "");
    setBanner("Canary probe OK=" + p.ok + " | " + msg, !p.ok);
    pushFeed("CANARY", p.ok ? "PASS" : "FAIL", p.ok ? "tag-ok" : "tag-err", msg);
    maybeShowManualOverlay({
      stepLabel: p.ok ? "STAGE 5 / 6" : "STAGE 4 / 6",
      outcomeLabel: p.ok ? ("CANARY " + p.consecutive_passes + "/" + p.required_passes + " PASS") : "CANARY FAILED",
      theme: p.ok ? (p.ready_to_reintroduce ? "success" : "canary") : "failure",
      title: p.ok
        ? (p.ready_to_reintroduce ? "3/3 Canary Gate Satisfied!" : "Isolated TLS 1.3 Canary Passed")
        : "Isolated TLS 1.3 Canary Failed (Live Traffic Safe)",
      summary: p.ok
        ? "Disposable TLS 1.3 probe succeeded without touching live TLS 1.2 traffic."
        : "The upstream still failed TLS 1.3. Counter reset to 0/" + p.required_passes + ", protecting production.",
      problem: p.ok
        ? "A single green probe does not prove all rolling upstream nodes are healthy."
        : "Testing recovery with real customer traffic would cause outages and protocol flapping.",
      solution: p.ok
        ? (p.ready_to_reintroduce ? "Click 'Reintroduce TLS 1.3' to safely promote live traffic back." : "Run remaining isolated probes until 3/3 pass consecutively.")
        : "Live traffic stayed on TLS 1.2 PFS while the failed probe was recorded in the audit log.",
      wireEvidence: "[CANARY] " + msg,
      wireVariant: p.ok ? "ok" : "fail",
      spotlightId: "section-metrics",
    });
  });
}

function restoreTls13(customReason) {
  const reason = customReason || "Reintroduced TLS 1.3 after passing isolated canary probes.";
  return postAction("/api/v1/killswitch/restore", { reason, ticket_id: "CHG-DEMO" }, (ok, d) => {
    if (!ok) {
      pushFeed("GUARD", "BLOCKED", "tag-err", d.error || "Premature restore blocked by canary gate.");
      maybeShowManualOverlay({
        stepLabel: "STAGE 4 / 6",
        outcomeLabel: "RESTORE BLOCKED",
        theme: "guardrail",
        title: "Premature TLS 1.3 Restore Blocked",
        summary: "Policy prevented promoting live traffic off TLS 1.2 PFS before canary checks passed.",
        problem: "Restoring TLS 1.3 while upstream is still broken immediately restarts the outage.",
        solution: "Gate promotion on 3/3 consecutive isolated TLS 1.3 canary passes. Violation logged to SHA-256 audit chain.",
        wireEvidence: "HTTP 409 Conflict — " + (d.error || "Canary gate not satisfied."),
        wireVariant: "guardrail",
        spotlightId: "section-controls",
      });
      return;
    }
    const msg = "TLS 1.3 REINTRODUCED -> " + d.result.profile + " (gen #" + d.result.generation + ")";
    setBanner(msg, false);
    pushFeed("RESTORE", "TLS 1.3", "tag-ok", msg);
    maybeShowManualOverlay({
      stepLabel: "STAGE 6 / 6",
      outcomeLabel: "TLS 1.3 RESTORED",
      theme: "success",
      title: "TLS 1.3 Safely Reintroduced",
      summary: "Canary gate passed and live SSLContext atomically returned to TLS_1_3_STRICT.",
      problem: "Teams often forget to turn off emergency fallbacks, leaving systems downgraded permanently.",
      solution: "Zero-restart promotion restores TLS 1.3 and logs the full recovery chain to the tamper-evident audit log.",
      wireEvidence: msg,
      wireVariant: "ok",
      spotlightId: "section-forensics",
    });
  });
}

function testGuardrail(scenario) {
  return postAction("/api/v1/policy/test-guardrail", { scenario }, (ok, d) => {
    if (!ok) return;
    const g = d.guardrail;
    const msg = "Guardrail '" + g.scenario + "' BLOCKED=" + g.blocked + ": " + g.reason;
    setBanner(msg, false);
    pushFeed("GUARD", "BLOCKED", "tag-warn", msg);
    maybeShowManualOverlay({
      stepLabel: "GUARDRAIL TEST",
      outcomeLabel: "DOWNGRADE BLOCKED",
      theme: "guardrail",
      title: "Unsafe Cipher / Protocol Rejected (" + g.scenario + ")",
      summary: "Executed real validate_transport_policy() check—weak configuration was stopped before touching OpenSSL.",
      problem: "Under incident pressure, unsafe TLS rollbacks often slip in TLS 1.0/1.1, Static RSA, CBC, SHA-1, or RC4.",
      solution: "Hard policy guardrails raise SecurityPolicyViolation and record POLICY_VIOLATION_BLOCKED in the audit log.",
      wireEvidence: g.reason,
      wireVariant: "guardrail",
      spotlightId: "section-controls",
    });
  });
}

function resetDemoSession() {
  stopLiveTraffic();
  appState.tourAbortRequested = true;
  return postAction("/api/v1/demo/reset", {}, (ok, d) => {
    if (!ok) return;
    appState.selectedAuditSeq = null;
    document.getElementById("audit-inspector").classList.add("hidden");
    const msg = "Session reset to TLS_1_3_STRICT (gen #" + d.reset.generation + "). Audit hash chain preserved.";
    setBanner(msg, false);
    pushFeed("RESET", "OK", "tag-info", msg);
  });
}

async function runAutoPlayTour() {
  const btn = document.getElementById("btn-autoplay");
  if (appState.tourRunning) {
    appState.tourAbortRequested = true;
    resolveCurrentWait();
    btn.textContent = "Stopping…";
    return;
  }

  stopLiveTraffic();
  appState.tourRunning = true;
  appState.tourAbortRequested = false;
  appState.tourPaused = false;
  btn.textContent = "Stop Tour";
  btn.className = "btn btn-danger btn-sm";

  try {
    // Stage 1: Clean reset & healthy TLS 1.3 baseline
    renderStepper(1);
    const rst = await resetDemoSession();
    appState.tourAbortRequested = false;
    if (!rst.ok) return;

    const req1 = await sendLiveRequest();
    const r1 = req1.ok ? req1.data.request : {};
    showTourDialog({
      stepLabel: "STAGE 1 / 6",
      outcomeLabel: "TLS 1.3 HEALTHY",
      theme: "success",
      title: "Healthy TLS 1.3 Steady State",
      summary: "We reset to a clean baseline and sent a real HTTPS request over TCP/OpenSSL to our local upstream.",
      problem: "Strict TLS 1.3 delivers top speed and privacy, but third-party middleboxes or vendor bugs can break it without warning.",
      solution: "Pre-installing a governed kill switch lets teams fail back in milliseconds while keeping security floors enforced.",
      wireEvidence: r1.ok
        ? ("[NEGOTIATED] " + r1.protocol + " | " + r1.cipher_name + " | PFS=" + r1.pfs_verified + " | " + r1.latency_ms + "ms")
        : (r1.error || "Baseline request failed"),
      wireVariant: "ok",
      spotlightId: "section-topology",
      showTourControls: true,
    });
    await waitForReader("success");
    if (appState.tourAbortRequested) return;

    // Stage 2a: Inject upstream TLS 1.3 outage
    renderStepper(2);
    await breakUpstream();
    showTourDialog({
      stepLabel: "STAGE 2 / 6 · OUTAGE",
      outcomeLabel: "REGRESSION INJECTED",
      theme: "failure",
      title: "Upstream Regressed to TLS 1.2 Only",
      summary: "We simulated a vendor patch or middlebox that suddenly refuses TLS 1.3 ClientHellos.",
      problem: "Every strict TLS 1.3 request will now fail with TLSV1_ALERT_PROTOCOL_VERSION—causing a customer-facing outage.",
      solution: "Watch next as 3 consecutive real handshake failures automatically trip the circuit breaker with zero restart.",
      wireEvidence: "Upstream mode -> tls13_broken (TLS 1.3 disabled; TLS 1.2 PFS still works)",
      wireVariant: "fail",
      spotlightId: "section-controls",
      showTourControls: true,
    });
    await waitForReader("failure");
    if (appState.tourAbortRequested) return;

    // Stage 2b: Send 3 real failing TLS 1.3 requests until auto-trip fires
    const errors = [];
    let tripped = false;
    for (let i = 1; i <= 3; i += 1) {
      if (appState.tourAbortRequested) return;
      const failRes = await sendLiveRequest();
      const rf = failRes.ok ? failRes.data.request : {};
      errors.push("Attempt " + i + ": " + (rf.error || "failed"));
      if (rf.auto_tripped) tripped = true;

      if (i < 3) {
        showTourDialog({
          stepLabel: "STAGE 2 / 6 · FAILURE " + i + "/3",
          outcomeLabel: "TLS 1.3 FAILED",
          theme: "failure",
          title: "Real TLS 1.3 Handshake Error (" + i + " of 3)",
          summary: "The gateway attempted strict TLS 1.3 and the upstream immediately rejected it.",
          problem: "Customers see failed requests! Without automation, ops would be paged to rebuild and redeploy containers.",
          solution: "The circuit breaker counts failures (" + i + "/3). On failure #3 it swaps to safe TLS 1.2 PFS automatically.",
          wireEvidence: errors.join("\n"),
          wireVariant: "fail",
          spotlightId: "section-metrics",
          showTourControls: true,
          progressSegments: i * 2,
          countdownText: "Collecting failure " + i + "/3…",
        });
        await waitForFlashReader("failure", "Collecting failure " + i + "/3…");
      }
    }
    if (appState.tourAbortRequested) return;

    showTourDialog({
      stepLabel: "STAGE 2 / 6 · AUTO-TRIP",
      outcomeLabel: tripped ? "AUTO-TRIPPED!" : "FALLBACK ENGAGED",
      theme: "fallback",
      title: "Circuit Breaker Tripped -> Zero-Restart Fallback",
      summary: "After 3 real TLS 1.3 failures, DynamicSslContextManager atomically swapped to TLS_1_2_PFS_FALLBACK.",
      problem: "A naive rollback or container restart takes minutes and often accidentally allows TLS 1.0/1.1 or Static RSA.",
      solution: "Zero restarts, zero weak ciphers. Bounds are pinned to TLSv1.2..TLSv1.2 with ECDHE + AEAD only.",
      wireEvidence: errors.join("\n") + "\n-> [STATE] TLS13_ENFORCED -> FALLBACK_TLS12_PFS",
      wireVariant: "warn",
      spotlightId: "section-feed",
      showTourControls: true,
    });
    await waitForReader("fallback");
    if (appState.tourAbortRequested) return;

    // Stage 3: Prove safe TLS 1.2 (PFS) fallback traffic succeeds
    renderStepper(3);
    const req3 = await sendLiveRequest();
    const r3 = req3.ok ? req3.data.request : {};
    showTourDialog({
      stepLabel: "STAGE 3 / 6",
      outcomeLabel: "TLS 1.2 PFS OK",
      theme: "fallback",
      title: "Availability Restored on Strict TLS 1.2 (PFS)",
      summary: "The very next live request succeeds immediately against the same broken upstream—zero process restart.",
      problem: "During TLS 1.3 incidents, leaving maximum_version=TLSv1.3 still sends broken TLS 1.3 ClientHellos.",
      solution: "Capping max_version to TLSv1.2 with our 6-suite ECDHE + AEAD allowlist restores uptime while keeping PFS=true.",
      wireEvidence: "[NEGOTIATED] " + r3.protocol + " | " + r3.cipher_name + " | PFS=" + r3.pfs_verified + " | " + r3.latency_ms + "ms",
      wireVariant: "warn",
      spotlightId: "section-topology",
      showTourControls: true,
    });
    await waitForReader("fallback");
    if (appState.tourAbortRequested) return;

    // Stage 4: Failing canary + blocked premature restore + blocked static RSA downgrade
    renderStepper(4);
    const pFailRes = await runCanaryProbe();
    const pFail = pFailRes.ok ? pFailRes.data.probe : {};
    const prematureRes = await restoreTls13("Premature restore attempt during guided tour.");
    const guardRes = await testGuardrail("static_rsa");
    const guardMsg = guardRes.ok ? guardRes.data.guardrail.reason : "Downgrade blocked.";

    showTourDialog({
      stepLabel: "STAGE 4 / 6",
      outcomeLabel: "GUARDRAILS BLOCKED",
      theme: "guardrail",
      title: "Premature Restore & Weak Ciphers Blocked",
      summary: "We tested 3 real safety checks while live customer traffic kept running safely on TLS 1.2 PFS.",
      problem: "Promoting back early causes flapping outages; rolling back to Static RSA loses Perfect Forward Secrecy.",
      solution: "Isolated canary failed (0/3), premature restore returned HTTP 409, and static_rsa was blocked by policy.",
      wireEvidence:
        "[CANARY] OK=" + pFail.ok + " (passes=" + pFail.consecutive_passes + "/" + pFail.required_passes + ")\n" +
        "[RESTORE] HTTP 409 — " + ((prematureRes.data && prematureRes.data.error) || "Blocked by canary gate") + "\n" +
        "[GUARD] static_rsa -> " + guardMsg,
      wireVariant: "guardrail",
      spotlightId: "section-controls",
      showTourControls: true,
    });
    await waitForReader("guardrail");
    if (appState.tourAbortRequested) return;

    // Stage 5: Heal upstream and pass 3/3 isolated TLS 1.3 canary probes
    renderStepper(5);
    await healUpstream();
    const probeLines = [];
    for (let i = 1; i <= 3; i += 1) {
      if (appState.tourAbortRequested) return;
      const pRes = await runCanaryProbe();
      const p = pRes.ok ? pRes.data.probe : {};
      probeLines.push("Probe " + i + ": OK=" + p.ok + " | " + p.protocol + " | passes=" + p.consecutive_passes + "/" + p.required_passes);
      if (i < 3) {
        showTourDialog({
          stepLabel: "STAGE 5 / 6 · PROBE " + i + "/3",
          outcomeLabel: "CANARY " + i + "/3 PASS",
          theme: "canary",
          title: "Verifying Recovery Safely Off Live Traffic",
          summary: "Upstream is patched! Disposable TLS 1.3 probes check stability while live traffic stays on TLS 1.2 PFS.",
          problem: "Testing recovery with real user traffic exposes customers if only some upstream nodes are patched.",
          solution: "Require 3 consecutive passing probes (any failure resets to 0/3) before unlocking TLS 1.3 promotion.",
          wireEvidence: probeLines.join("\n"),
          wireVariant: "ok",
          spotlightId: "section-metrics",
          showTourControls: true,
          progressSegments: i * 2,
          countdownText: "Running isolated probe " + i + "/3…",
        });
        await waitForFlashReader("canary", "Running isolated probe " + i + "/3…");
      }
    }
    if (appState.tourAbortRequested) return;

    showTourDialog({
      stepLabel: "STAGE 5 / 6 · READY",
      outcomeLabel: "3/3 CANARY PASSED",
      theme: "canary",
      title: "3/3 Isolated TLS 1.3 Canary Probes Passed",
      summary: "All consecutive canary probes succeeded with zero exposure to live TLS 1.2 traffic.",
      problem: "Rolling back to TLS 1.2 without a recovery gate leaves organizations stuck on fallback indefinitely.",
      solution: "The 3/3 canary gate is now satisfied—TLS 1.3 promotion is authorized and ready for Stage 6.",
      wireEvidence: probeLines.join("\n"),
      wireVariant: "ok",
      spotlightId: "section-metrics",
      showTourControls: true,
    });
    await waitForReader("canary");
    if (appState.tourAbortRequested) return;

    // Stage 6: Promote back to TLS 1.3 and verify SHA-256 audit hash chain
    renderStepper(6);
    await restoreTls13("Upstream remediated and 3/3 isolated TLS 1.3 canary probes passed.");
    const req6 = await sendLiveRequest();
    const r6 = req6.ok ? req6.data.request : {};
    const chain = (req6.ok && req6.data.status && req6.data.status.audit_chain) || {};

    setBanner("Auto-Play 6-Stage Tour completed! SHA-256 audit chain verified VALID.", false);
    showTourDialog({
      stepLabel: "STAGE 6 / 6 · COMPLETE",
      outcomeLabel: "ALL STAGES PASSED",
      theme: "success",
      title: "TLS 1.3 Restored & Audit Hash Chain Verified",
      summary: "Live traffic is back on strict TLS 1.3 with zero restarts, zero weak ciphers, and tamper-evident proof.",
      problem: "Without cryptographic audit chaining, incident reviews cannot prove logs weren't altered or deleted.",
      solution: "Every trip, failure, canary probe, and policy block is linked via SHA-256 from genesis to head_hash.",
      wireEvidence:
        "[NEGOTIATED] " + r6.protocol + " | " + r6.cipher_name + " | PFS=" + r6.pfs_verified + "\n" +
        "[AUDIT CHAIN] VALID=" + chain.valid + " | events=" + chain.total_events + " | head=" + String(chain.head_hash || "").slice(0, 18) + "…",
      wireVariant: "ok",
      spotlightId: "section-forensics",
      showTourControls: false,
      countdownText: "Tour complete — click any audit row to inspect hashes",
      progressSegments: 6,
      nextLabel: "Finish & Explore",
    });
  } finally {
    appState.tourRunning = false;
    appState.tourAbortRequested = false;
    appState.tourPaused = false;
    resolveCurrentWait();
    btn.textContent = "Auto-Play 6-Stage Tour";
    btn.className = "btn btn-primary btn-sm";
    await refreshAll();
  }
}

async function runNextGuidedStep() {
  const s = appState.latestStatus;
  if (!s) return;
  if (s.state === "TLS13_ENFORCED" && s.upstream_mode === "tls13_healthy") {
    if (!s.last_telemetry) {
      await sendLiveRequest();
    } else {
      await breakUpstream();
    }
    return;
  }
  if (s.state === "TLS13_ENFORCED" && s.upstream_mode === "tls13_broken") {
    await sendLiveRequest();
    return;
  }
  if (s.state === "FALLBACK_TLS12_PFS" && s.upstream_mode === "tls13_broken") {
    if (!s.last_telemetry || s.last_telemetry.protocol !== "TLSv1.2") {
      await sendLiveRequest();
    } else if (s.counters.canary_failures_total === 0) {
      await runCanaryProbe();
    } else if (s.counters.policy_blocks_total === 0) {
      await restoreTls13("Premature restore guardrail demonstration.");
    } else {
      await healUpstream();
    }
    return;
  }
  if (s.state === "FALLBACK_TLS12_PFS" && s.upstream_mode === "tls13_healthy") {
    if (!s.ready_to_reintroduce) {
      await runCanaryProbe();
    } else {
      await restoreTls13();
    }
  }
}

// Wire overlay dialog controls
document.getElementById("btn-tour-close").addEventListener("click", () => {
  if (appState.tourRunning) {
    appState.tourAbortRequested = true;
    resolveCurrentWait();
  }
  hideTourDialog();
});

document.getElementById("btn-tour-pause").addEventListener("click", () => {
  if (!appState.tourRunning) return;
  appState.tourPaused = !appState.tourPaused;
  document.getElementById("btn-tour-pause").textContent = appState.tourPaused ? "Resume" : "Pause";
  if (appState.tourPaused) {
    document.getElementById("tour-countdown").textContent = "Paused — click Resume or Next Step";
  }
});

document.getElementById("btn-tour-next").addEventListener("click", () => {
  if (appState.tourRunning) {
    appState.tourPaused = false;
    document.getElementById("btn-tour-pause").textContent = "Pause";
    resolveCurrentWait();
  } else {
    hideTourDialog();
  }
});

document.getElementById("btn-overlay-toggle").addEventListener("click", () => {
  appState.overlaysEnabled = !appState.overlaysEnabled;
  const btn = document.getElementById("btn-overlay-toggle");
  btn.textContent = appState.overlaysEnabled ? "Overlays: ON" : "Overlays: OFF";
  btn.setAttribute("aria-pressed", appState.overlaysEnabled ? "true" : "false");
  btn.className = appState.overlaysEnabled ? "btn btn-secondary btn-sm btn-overlay-on" : "btn btn-secondary btn-sm";
  if (!appState.overlaysEnabled && !appState.tourRunning) {
    hideTourDialog();
  }
});

// Clickable stepper items open stage explanation overlay
document.querySelectorAll("#stepper .step").forEach((el) => {
  el.addEventListener("click", () => {
    const stageNum = Number(el.dataset.stage);
    const info = STAGES[stageNum - 1];
    if (!info || appState.tourRunning) return;
    showTourDialog({
      stepLabel: "STAGE " + info.num + " / 6",
      outcomeLabel: "STAGE GUIDE",
      theme: info.theme,
      title: info.title,
      summary: info.text,
      problem: info.problem,
      solution: info.solution,
      spotlightId: info.spotlightId,
      showTourControls: false,
      progressSegments: stageNum,
      countdownText: "Click any stage above or run Auto-Play 6-Stage Tour",
      nextLabel: "Close Guide",
    });
  });
});

// Keyboard shortcuts for presenter convenience
document.addEventListener("keydown", (ev) => {
  const overlayHidden = document.getElementById("tour-overlay").classList.contains("hidden");
  if (overlayHidden) return;
  const tag = (ev.target && ev.target.tagName) ? ev.target.tagName.toLowerCase() : "";
  const inForm = tag === "input" || tag === "select" || tag === "textarea";
  if (ev.key === "Escape") {
    if (appState.tourRunning) {
      appState.tourAbortRequested = true;
      resolveCurrentWait();
    }
    hideTourDialog();
  } else if (ev.key === "ArrowRight" && !inForm && appState.tourRunning) {
    ev.preventDefault();
    appState.tourPaused = false;
    document.getElementById("btn-tour-pause").textContent = "Pause";
    resolveCurrentWait();
  } else if (ev.key === " " && !inForm && tag !== "button" && appState.tourRunning) {
    ev.preventDefault();
    appState.tourPaused = !appState.tourPaused;
    document.getElementById("btn-tour-pause").textContent = appState.tourPaused ? "Resume" : "Pause";
  }
});

// Wire controls
document.getElementById("btn-request").addEventListener("click", sendLiveRequest);
document.getElementById("btn-break-upstream").addEventListener("click", breakUpstream);
document.getElementById("btn-heal-upstream").addEventListener("click", healUpstream);
document.getElementById("btn-trip").addEventListener("click", manualTrip);
document.getElementById("btn-probe").addEventListener("click", runCanaryProbe);
document.getElementById("btn-restore").addEventListener("click", () => restoreTls13());
document.getElementById("btn-premature-restore").addEventListener("click", () =>
  restoreTls13("Testing premature restore policy block.")
);
document.getElementById("btn-reset").addEventListener("click", resetDemoSession);
document.getElementById("btn-autoplay").addEventListener("click", runAutoPlayTour);
document.getElementById("btn-next-step").addEventListener("click", runNextGuidedStep);

document.getElementById("btn-live-traffic").addEventListener("click", () => {
  const btn = document.getElementById("btn-live-traffic");
  if (appState.liveTrafficTimer !== null) {
    stopLiveTraffic();
    return;
  }
  sendLiveRequest();
  appState.liveTrafficTimer = setInterval(sendLiveRequest, 1000);
  btn.textContent = "Stop Live Traffic";
  btn.className = "btn btn-live-active";
});

document.querySelectorAll(".btn-guard[data-scenario]").forEach((btn) => {
  btn.addEventListener("click", () => testGuardrail(btn.dataset.scenario));
});

document.getElementById("btn-clear-feed").addEventListener("click", () => {
  appState.feedItems = [];
  renderFeed();
});

document.getElementById("btn-refresh").addEventListener("click", refreshAll);
document.getElementById("btn-refresh-metrics").addEventListener("click", refreshMetrics);
document.getElementById("audit-filter").addEventListener("change", () => renderAudit(appState.auditEvents));
document.getElementById("btn-close-inspector").addEventListener("click", () => {
  appState.selectedAuditSeq = null;
  document.getElementById("audit-inspector").classList.add("hidden");
  renderAudit(appState.auditEvents);
});

// Auth bar (memory-only Bearer token)
document.getElementById("btn-auth-toggle").addEventListener("click", () => {
  document.getElementById("auth-bar").classList.toggle("hidden");
});
document.getElementById("btn-auth-save").addEventListener("click", () => {
  appState.authToken = document.getElementById("auth-token-input").value.trim();
  document.getElementById("auth-status").textContent = appState.authToken ? "Token active (in memory)" : "Not set";
  document.getElementById("auth-bar").classList.add("hidden");
  if (appState.latestStatus) renderStatus(appState.latestStatus);
});
document.getElementById("btn-auth-clear").addEventListener("click", () => {
  appState.authToken = "";
  document.getElementById("auth-token-input").value = "";
  document.getElementById("auth-status").textContent = "Not set";
  if (appState.latestStatus) renderStatus(appState.latestStatus);
});

// Tabs
document.querySelectorAll(".tab[data-tab]").forEach((tab) => {
  tab.addEventListener("click", async () => {
    const targetId = tab.dataset.tab;
    document.querySelectorAll(".tab[data-tab]").forEach((t) => {
      const active = t === tab;
      t.className = active ? "tab active" : "tab";
      t.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("hidden", panel.id !== targetId);
    });
    if (targetId === "panel-metrics") {
      await refreshMetrics();
    }
  });
});

refreshAll();
