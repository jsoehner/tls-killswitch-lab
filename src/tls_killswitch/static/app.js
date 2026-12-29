"use strict";

function setBanner(text, isError) {
  const el = document.getElementById("action-banner");
  el.textContent = text;
  el.className = "banner " + (isError ? "error" : "ok");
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

function renderStatus(status) {
  updateBadge(status.state);
  document.getElementById("metric-profile").textContent = status.ssl_policy.profile;
  document.getElementById("metric-gen").textContent =
    "Context generation: #" + status.ssl_policy.generation +
    " (" + status.ssl_policy.minimum_version + ".." + status.ssl_policy.maximum_version + ")";

  if (status.last_telemetry) {
    document.getElementById("metric-proto").textContent =
      status.last_telemetry.protocol + (status.last_telemetry.pfs_verified ? " (PFS ✓)" : " (NON-PFS)");
    document.getElementById("metric-cipher").textContent = status.last_telemetry.cipher_name;
  } else {
    document.getElementById("metric-proto").textContent = "No request yet";
    document.getElementById("metric-cipher").textContent = "Click 'Send Live TLS Request'";
  }

  document.getElementById("metric-upstream").textContent =
    status.upstream_mode === "tls13_healthy" ? "Healthy (TLS 1.3)" : "Broken (TLS 1.2 only)";
  document.getElementById("metric-failures").textContent =
    "Consecutive failures: " + status.consecutive_failures + " / " + status.auto_trip_threshold;

  document.getElementById("metric-canary").textContent =
    status.consecutive_canary_passes + " / " + status.canary_required_passes +
    (status.ready_to_reintroduce ? " (Ready)" : "");
  document.getElementById("metric-audit-health").textContent =
    "Audit chain: " + (status.audit_chain.valid ? "VALID" : "TAMPERED") +
    " (" + status.audit_chain.total_events + " events)";
}

function renderAudit(events) {
  const tbody = document.getElementById("audit-body");
  tbody.innerHTML = "";
  const reversed = events.slice().reverse();
  if (reversed.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 7;
    td.className = "muted";
    td.textContent = "No audit events recorded yet.";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const ev of reversed) {
    const tr = document.createElement("tr");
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

async function refreshAll() {
  const [statusRes, auditRes] = await Promise.all([
    fetch("/api/v1/status"),
    fetch("/api/v1/audit?limit=30"),
  ]);
  const status = await statusRes.json();
  const audit = await auditRes.json();
  renderStatus(status);
  renderAudit(audit.events);
}

async function postAction(url, body, onMessage) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  const data = await res.json();
  if (!res.ok) {
    setBanner(data.error || "Action failed.", true);
  } else {
    setBanner(onMessage(data), false);
  }
  await refreshAll();
}

document.getElementById("btn-request").addEventListener("click", () =>
  postAction("/api/v1/request", {}, (d) => {
    const r = d.request;
    if (r.ok) {
      return "OK: " + r.protocol + " | " + r.cipher_name + " | PFS=" + r.pfs_verified + " | " + r.latency_ms + "ms";
    }
    return "FAILED (" + r.state + ")" + (r.auto_tripped ? " [AUTO-TRIPPED TO TLS 1.2 PFS!]" : "") + ": " + r.error;
  })
);

document.getElementById("btn-break-upstream").addEventListener("click", () =>
  postAction("/api/v1/upstream/mode", { mode: "tls13_broken" }, () =>
    "Upstream switched to tls13_broken (TLS 1.2 PFS only). Send 3 requests to trigger auto-trip."
  )
);

document.getElementById("btn-heal-upstream").addEventListener("click", () =>
  postAction("/api/v1/upstream/mode", { mode: "tls13_healthy" }, () =>
    "Upstream remediated (tls13_healthy). Run 3 isolated TLS 1.3 canary probes before restoring."
  )
);

document.getElementById("btn-trip").addEventListener("click", () =>
  postAction("/api/v1/killswitch/trip", { reason: "Manual fallback triggered from dashboard." }, (d) =>
    "Kill switch ENGAGED -> " + d.result.profile + " (gen #" + d.result.generation + ")"
  )
);

document.getElementById("btn-probe").addEventListener("click", () =>
  postAction("/api/v1/killswitch/probe", {}, (d) => {
    const p = d.probe;
    return "Canary probe OK=" + p.ok + " | " + (p.protocol || "no handshake") +
      " | passes=" + p.consecutive_passes + "/" + p.required_passes +
      (p.error ? " | err=" + p.error : "");
  })
);

document.getElementById("btn-restore").addEventListener("click", () =>
  postAction("/api/v1/killswitch/restore", { reason: "Reintroduced after passing canary probes." }, (d) =>
    "TLS 1.3 REINTRODUCED -> " + d.result.profile + " (gen #" + d.result.generation + ")"
  )
);

document.getElementById("btn-refresh").addEventListener("click", refreshAll);

refreshAll();
