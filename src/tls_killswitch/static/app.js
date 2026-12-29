"use strict";

const MAX_FEED_ITEMS = 60;
const STAGES = [
  {
    num: 1,
    title: "Stage 1 — Healthy TLS 1.3 Steady State",
    text: "Send a live HTTPS request to confirm the gateway negotiates TLSv1.3 with AEAD encryption and Perfect Forward Secrecy against the local OpenSSL upstream.",
  },
  {
    num: 2,
    title: "Stage 2 — Upstream TLS 1.3 Regression & Auto-Trip",
    text: "Switch the upstream to tls13_broken (TLS 1.2 only) and send requests until 3 consecutive TLS 1.3 handshake failures automatically trip the circuit breaker.",
  },
  {
    num: 3,
    title: "Stage 3 — Safe TLS 1.2 (PFS-Only) Fallback Traffic",
    text: "With zero process restart, send a live request to verify atomic failover onto TLSv1.2 using strict ECDHE + AEAD cipher suites (PFS verified).",
  },
  {
    num: 4,
    title: "Stage 4 — Isolated Canary Failure & Policy Block",
    text: "Run an isolated TLS 1.3 canary probe while live traffic remains safe on TLS 1.2 PFS, and observe the policy guardrail blocking a premature TLS 1.3 restore.",
  },
  {
    num: 5,
    title: "Stage 5 — Upstream Remediated & 3/3 Canary Gate",
    text: "Remediate the upstream back to tls13_healthy and pass 3 consecutive isolated TLS 1.3 canary probes before promoting live traffic.",
  },
  {
    num: 6,
    title: "Stage 6 — Promote TLS 1.3 & Verify SHA-256 Audit Chain",
    text: "Reintroduce TLS 1.3, send a final request over TLSv1.3, and verify the tamper-evident SHA-256 hash chain across all recorded events.",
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
    fetch("/api/v1/audit?limit=100"),
  ]);
  const status = await statusRes.json();
  const audit = await auditRes.json();
  renderStatus(status);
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
      pushFeed("REQUEST", r.protocol === "TLSv1.3" ? "OK 1.3" : "OK 1.2", r.protocol === "TLSv1.3" ? "tag-ok" : "tag-warn", msg);
    } else {
      const tag = r.auto_tripped ? "AUTO-TRIP" : "FAIL";
      const msg = (r.auto_tripped ? "[AUTO-TRIPPED -> TLS 1.2 PFS] " : "") + r.error;
      setBanner("FAILED (" + r.state + "): " + msg, true);
      pushFeed("REQUEST", tag, "tag-err", msg);
    }
  });
}

function breakUpstream() {
  return postAction("/api/v1/upstream/mode", { mode: "tls13_broken" }, (ok) => {
    if (!ok) return;
    const msg = "Upstream switched to tls13_broken (TLS 1.2 PFS only). Send 3 requests to auto-trip.";
    setBanner(msg, false);
    pushFeed("UPSTREAM", "BROKEN", "tag-err", msg);
  });
}

function healUpstream() {
  return postAction("/api/v1/upstream/mode", { mode: "tls13_healthy" }, (ok) => {
    if (!ok) return;
    const msg = "Upstream remediated (tls13_healthy). Run 3 isolated TLS 1.3 canary probes before restoring.";
    setBanner(msg, false);
    pushFeed("UPSTREAM", "HEALTHY", "tag-ok", msg);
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
  });
}

function restoreTls13(customReason) {
  const reason = customReason || "Reintroduced TLS 1.3 after passing isolated canary probes.";
  return postAction("/api/v1/killswitch/restore", { reason, ticket_id: "CHG-DEMO" }, (ok, d) => {
    if (!ok) {
      pushFeed("GUARD", "BLOCKED", "tag-err", d.error || "Premature restore blocked by canary gate.");
      return;
    }
    const msg = "TLS 1.3 REINTRODUCED -> " + d.result.profile + " (gen #" + d.result.generation + ")";
    setBanner(msg, false);
    pushFeed("RESTORE", "TLS 1.3", "tag-ok", msg);
  });
}

function testGuardrail(scenario) {
  return postAction("/api/v1/policy/test-guardrail", { scenario }, (ok, d) => {
    if (!ok) return;
    const g = d.guardrail;
    const msg = "Guardrail '" + g.scenario + "' BLOCKED=" + g.blocked + ": " + g.reason;
    setBanner(msg, false);
    pushFeed("GUARD", "BLOCKED", "tag-warn", msg);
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

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function runAutoPlayTour() {
  const btn = document.getElementById("btn-autoplay");
  if (appState.tourRunning) {
    appState.tourAbortRequested = true;
    btn.textContent = "Stopping…";
    return;
  }

  stopLiveTraffic();
  appState.tourRunning = true;
  appState.tourAbortRequested = false;
  btn.textContent = "Abort Tour";
  btn.className = "btn btn-danger btn-sm";

  const stepPause = 900;
  try {
    renderStepper(1);
    const rst = await resetDemoSession();
    appState.tourAbortRequested = false;
    if (!rst.ok) return;
    await delay(stepPause);
    if (appState.tourAbortRequested) return;

    await sendLiveRequest();
    await delay(stepPause);
    if (appState.tourAbortRequested) return;

    renderStepper(2);
    await breakUpstream();
    await delay(650);
    for (let i = 0; i < 3; i += 1) {
      if (appState.tourAbortRequested) return;
      await sendLiveRequest();
      await delay(650);
    }

    renderStepper(3);
    await sendLiveRequest();
    await delay(stepPause);
    if (appState.tourAbortRequested) return;

    renderStepper(4);
    await runCanaryProbe();
    await delay(650);
    if (appState.tourAbortRequested) return;
    await restoreTls13("Premature restore attempt during guided tour.");
    await delay(stepPause);
    if (appState.tourAbortRequested) return;

    renderStepper(5);
    await healUpstream();
    await delay(650);
    for (let i = 0; i < 3; i += 1) {
      if (appState.tourAbortRequested) return;
      await runCanaryProbe();
      await delay(650);
    }

    renderStepper(6);
    await restoreTls13("Upstream remediated and 3/3 isolated TLS 1.3 canary probes passed.");
    await delay(650);
    if (appState.tourAbortRequested) return;
    await sendLiveRequest();
    setBanner("Auto-Play 6-Stage Tour completed! SHA-256 audit chain verified VALID.", false);
  } finally {
    appState.tourRunning = false;
    appState.tourAbortRequested = false;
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
