from __future__ import annotations

import html

_DEFAULT_VERSION = "0.4.0"


def _resolve_version(version: str | None) -> str:
    if version is not None:
        return version
    try:
        import smartscript_depot

        resolved = getattr(smartscript_depot, "__version__", None)
        if isinstance(resolved, str) and resolved.strip():
            return resolved
    except (ImportError, AttributeError):
        return _DEFAULT_VERSION
    return _DEFAULT_VERSION


_STUDIO_CSS = """
:root {
  --bg-canvas: #070b14;
  --bg-surface: rgba(15, 23, 42, 0.72);
  --bg-elevated: rgba(30, 41, 59, 0.65);
  --border-hairline: rgba(148, 163, 184, 0.18);
  --border-glow: rgba(56, 189, 248, 0.35);
  --text-primary: #f1f5f9;
  --text-secondary: #94a3b8;
  --text-muted: #64748b;
  --gear-s0: #22d3ee;
  --gear-s1: #a78bfa;
  --gear-s2: #34d399;
  --gear-s3: #fbbf24;
  --danger: #f87171;
  --font-sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body {
  height: 100%;
  background: radial-gradient(circle at 18% 12%, #0f172a 0%, var(--bg-canvas) 62%);
  color: var(--text-primary);
  font-family: var(--font-sans);
  font-size: 13px;
  overflow: hidden;
}
.app-shell {
  display: grid;
  grid-template-rows: 56px 1fr;
  height: 100vh;
}
.header-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 0 16px;
  background: var(--bg-surface);
  backdrop-filter: blur(12px);
  border-bottom: 1px solid var(--border-hairline);
}
.brand-group {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}
.brand-title {
  font-size: 15px;
  font-weight: 600;
  letter-spacing: 0.01em;
  white-space: nowrap;
}
.version-badge {
  font-family: var(--font-mono);
  font-size: 11px;
  padding: 2px 8px;
  border-radius: 999px;
  background: rgba(34, 211, 238, 0.14);
  color: var(--gear-s0);
  border: 1px solid rgba(34, 211, 238, 0.35);
}
.sse-status {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--text-secondary);
  padding: 3px 10px;
  border-radius: 999px;
  background: rgba(15, 23, 42, 0.8);
  border: 1px solid var(--border-hairline);
}
.sse-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--gear-s3);
  box-shadow: 0 0 8px var(--gear-s3);
}
.sse-dot.connected {
  background: var(--gear-s2);
  box-shadow: 0 0 8px var(--gear-s2);
}
.cap-pills {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  justify-content: flex-end;
}
.cap-pill {
  font-family: var(--font-mono);
  font-size: 10px;
  padding: 2px 7px;
  border-radius: 999px;
  border: 1px solid var(--border-hairline);
  color: var(--text-muted);
  background: rgba(15, 23, 42, 0.55);
}
.cap-pill.available {
  color: var(--gear-s2);
  border-color: rgba(52, 211, 153, 0.4);
  background: rgba(52, 211, 153, 0.1);
}
.main-grid {
  display: grid;
  grid-template-columns: 280px 1fr 360px;
  min-height: 0;
  height: 100%;
}
.panel {
  display: flex;
  flex-direction: column;
  min-height: 0;
  background: var(--bg-surface);
  backdrop-filter: blur(10px);
  border-right: 1px solid var(--border-hairline);
}
.panel:last-child { border-right: none; border-left: 1px solid var(--border-hairline); }
.panel-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 10px 12px;
  border-bottom: 1px solid var(--border-hairline);
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--text-secondary);
}
.search-wrap { padding: 10px 12px; border-bottom: 1px solid var(--border-hairline); }
.search-input {
  width: 100%;
  padding: 7px 10px;
  border-radius: 8px;
  border: 1px solid var(--border-hairline);
  background: rgba(7, 11, 20, 0.8);
  color: var(--text-primary);
  font-family: var(--font-mono);
  font-size: 12px;
  outline: none;
}
.search-input:focus { border-color: var(--gear-s0); }
.pack-list {
  flex: 1;
  overflow-y: auto;
  padding: 8px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.pack-card {
  padding: 10px;
  border-radius: 10px;
  border: 1px solid var(--border-hairline);
  background: rgba(15, 23, 42, 0.55);
  cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease;
}
.pack-card:hover { border-color: var(--border-glow); background: var(--bg-elevated); }
.pack-card.active {
  border-color: var(--gear-s0);
  background: rgba(34, 211, 238, 0.1);
}
.pack-uri {
  font-family: var(--font-mono);
  font-size: 12px;
  font-weight: 600;
  color: var(--text-primary);
  word-break: break-all;
}
.pack-meta {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  margin-top: 6px;
}
.pill {
  font-family: var(--font-mono);
  font-size: 10px;
  padding: 2px 6px;
  border-radius: 999px;
  border: 1px solid var(--border-hairline);
  color: var(--text-secondary);
}
.gear-S0 { color: var(--gear-s0); border-color: rgba(34, 211, 238, 0.45); background: rgba(34, 211, 238, 0.1); }
.gear-S1 { color: var(--gear-s1); border-color: rgba(167, 139, 250, 0.45); background: rgba(167, 139, 250, 0.1); }
.gear-S2 { color: var(--gear-s2); border-color: rgba(52, 211, 153, 0.45); background: rgba(52, 211, 153, 0.1); }
.gear-S3 { color: var(--gear-s3); border-color: rgba(251, 191, 36, 0.45); background: rgba(251, 191, 36, 0.1); }
.effect-pill { color: #cbd5e1; background: rgba(51, 65, 85, 0.45); }
.center-workspace {
  display: flex;
  flex-direction: column;
  min-height: 0;
  min-width: 0;
  background: transparent;
}
.toolbar {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  padding: 8px 12px;
  border-bottom: 1px solid var(--border-hairline);
  background: rgba(15, 23, 42, 0.6);
}
.btn {
  padding: 6px 10px;
  border-radius: 7px;
  border: 1px solid var(--border-hairline);
  background: rgba(30, 41, 59, 0.75);
  color: var(--text-primary);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
}
.btn:hover { border-color: var(--gear-s0); }
.btn.primary {
  background: rgba(34, 211, 238, 0.18);
  border-color: rgba(34, 211, 238, 0.5);
  color: var(--gear-s0);
}
.btn.live {
  background: rgba(52, 211, 153, 0.16);
  border-color: rgba(52, 211, 153, 0.5);
  color: var(--gear-s2);
}
.toolbar-spacer { flex: 1; }
.tabs-bar {
  display: flex;
  gap: 4px;
  padding: 6px 12px 0;
  border-bottom: 1px solid var(--border-hairline);
  background: rgba(15, 23, 42, 0.4);
}
.tab-btn {
  padding: 7px 12px;
  border: 1px solid transparent;
  border-bottom: none;
  border-radius: 8px 8px 0 0;
  background: transparent;
  color: var(--text-secondary);
  font-size: 12px;
  cursor: pointer;
}
.tab-btn.active {
  background: rgba(7, 11, 20, 0.85);
  border-color: var(--border-hairline);
  color: var(--gear-s0);
}
.view-stage {
  position: relative;
  flex: 1;
  min-height: 0;
  overflow: hidden;
}
.view-pane {
  display: none;
  width: 100%;
  height: 100%;
}
.view-pane.active { display: flex; flex-direction: column; }
.dag-svg {
  width: 100%;
  height: 100%;
  cursor: grab;
  user-select: none;
  background:
    radial-gradient(circle, rgba(148, 163, 184, 0.12) 1px, transparent 1px);
  background-size: 24px 24px;
}
.dag-svg:active { cursor: grabbing; }
.node-inspector {
  position: absolute;
  right: 12px;
  bottom: 12px;
  width: 280px;
  max-height: 240px;
  overflow-y: auto;
  padding: 12px;
  border-radius: 10px;
  border: 1px solid var(--border-glow);
  background: rgba(7, 11, 20, 0.92);
  backdrop-filter: blur(12px);
  display: none;
}
.node-inspector.open { display: block; }
.code-pre, .manifest-editor {
  flex: 1;
  width: 100%;
  height: 100%;
  padding: 14px;
  border: none;
  background: rgba(7, 11, 20, 0.85);
  color: var(--text-primary);
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.5;
  overflow: auto;
  white-space: pre;
  resize: none;
  outline: none;
}
.right-split {
  display: grid;
  grid-template-rows: 1fr 1fr;
  min-height: 0;
  height: 100%;
}
.sub-panel {
  display: flex;
  flex-direction: column;
  min-height: 0;
  border-bottom: 1px solid var(--border-hairline);
}
.sub-panel:last-child { border-bottom: none; }
.timeline-list {
  flex: 1;
  overflow-y: auto;
  padding: 8px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.event-row {
  padding: 7px 9px;
  border-radius: 8px;
  border: 1px solid var(--border-hairline);
  background: rgba(15, 23, 42, 0.6);
  font-family: var(--font-mono);
  font-size: 11px;
  cursor: pointer;
}
.event-row:hover { border-color: var(--gear-s0); }
.event-row.selected { border-color: var(--gear-s3); background: rgba(251, 191, 36, 0.1); }
.inspector-body {
  flex: 1;
  overflow-y: auto;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.badge-row { display: flex; gap: 6px; flex-wrap: wrap; }
.json-box {
  padding: 10px;
  border-radius: 8px;
  background: rgba(7, 11, 20, 0.85);
  border: 1px solid var(--border-hairline);
  font-family: var(--font-mono);
  font-size: 11px;
  white-space: pre-wrap;
  word-break: break-word;
}
"""

_STUDIO_JS = """
(() => {
  "use strict";
  const SVG_NS = ["http:", "", "www.w3.org", "2000", "svg"].join("/");
  const CAP_KEYS = [
    "visualize", "optimizer", "verification", "calibration",
    "ledger", "runtime_async", "causal", "evolution"
  ];
  const GEAR_COLORS = {
    S0: "#22d3ee",
    S1: "#a78bfa",
    S2: "#34d399",
    S3: "#fbbf24"
  };

  const state = {
    packs: [],
    selectedPackId: null,
    packDetail: null,
    selectedNodeId: null,
    activeStepNodeId: null,
    panX: 24,
    panY: 24,
    scale: 1,
    dragging: false,
    dragStartX: 0,
    dragStartY: 0,
    events: []
  };

  const el = (id) => document.getElementById(id);

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function makeSvg(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, String(v)));
    }
    return node;
  }

  async function apiJson(url, options) {
    const resp = await fetch(url, options);
    const data = await resp.json().catch(() => ({ error: "invalid_json" }));
    if (!resp.ok) {
      const msg = data.detail || data.error || ("HTTP " + resp.status);
      throw new Error(msg);
    }
    return data;
  }

  async function loadHealth() {
    const container = el("cap-pills");
    container.replaceChildren();
    try {
      const data = await apiJson("/api/health");
      const caps = data.capabilities || {};
      CAP_KEYS.forEach((key) => {
        const info = caps[key];
        const ok = info === true || (info && info.available === true);
        const pill = makeEl("span", "cap-pill" + (ok ? " available" : ""), key);
        container.appendChild(pill);
      });
    } catch (_err) {
      CAP_KEYS.forEach((key) => {
        container.appendChild(makeEl("span", "cap-pill", key));
      });
    }
  }

  function renderPackList() {
    const query = (el("pack-search").value || "").trim().toLowerCase();
    const list = el("pack-list");
    list.replaceChildren();
    const filtered = state.packs.filter((p) => {
      const uri = String(p.uri || p.pack_id || p.id || "").toLowerCase();
      return !query || uri.includes(query);
    });
    if (filtered.length === 0) {
      list.appendChild(makeEl("div", "pill", "No matching packs"));
      return;
    }
    filtered.forEach((pack) => {
      const packId = pack.pack_id || pack.id || pack.uri;
      const card = makeEl(
        "div",
        "pack-card" + (state.selectedPackId === packId ? " active" : "")
      );
      card.appendChild(makeEl("div", "pack-uri", pack.uri || packId));
      const meta = makeEl("div", "pack-meta");
      if (pack.version) meta.appendChild(makeEl("span", "pill", "v" + pack.version));
      const gears = Array.isArray(pack.gears)
        ? pack.gears
        : (pack.gear ? [pack.gear] : []);
      gears.forEach((g) => meta.appendChild(makeEl("span", "pill gear-" + g, g)));
      const effects = Array.isArray(pack.effects) ? pack.effects : [];
      effects.forEach((ef) => meta.appendChild(makeEl("span", "pill effect-pill", ef)));
      card.appendChild(meta);
      card.addEventListener("click", () => selectPack(packId));
      list.appendChild(card);
    });
  }

  async function loadPacks() {
    try {
      const data = await apiJson("/api/packs");
      state.packs = Array.isArray(data) ? data : (data.packs || []);
      renderPackList();
      if (!state.selectedPackId && state.packs.length > 0) {
        const first = state.packs[0];
        await selectPack(first.pack_id || first.id || first.uri);
      }
    } catch (err) {
      renderInspector({ error: err.message }, "Pack Load Error");
    }
  }

  async function selectPack(packId) {
    state.selectedPackId = packId;
    state.selectedNodeId = null;
    el("node-inspector").classList.remove("open");
    renderPackList();
    try {
      const detail = await apiJson("/api/packs/" + encodeURIComponent(packId));
      state.packDetail = detail;
      el("ascii-view").textContent = detail.ascii_tree || detail.ascii || "(no ASCII tree)";
      el("mermaid-view").textContent = detail.mermaid || "(no Mermaid graph)";
      const manifestObj = detail.manifest || detail.pack || detail;
      el("manifest-editor").value = JSON.stringify(manifestObj, null, 2);
      resetView();
      renderDag();
    } catch (err) {
      renderInspector({ error: err.message }, "Inspect Error");
    }
  }

  function applyTransform() {
    const vp = el("dag-viewport");
    if (vp) {
      vp.setAttribute(
        "transform",
        "translate(" + state.panX + "," + state.panY + ") scale(" + state.scale + ")"
      );
    }
  }

  function resetView() {
    state.panX = 28;
    state.panY = 28;
    state.scale = 1;
    applyTransform();
  }

  function renderNodeInspector(node) {
    const box = el("node-inspector");
    box.replaceChildren();
    if (!node) {
      box.classList.remove("open");
      return;
    }
    box.classList.add("open");
    box.appendChild(makeEl("div", "pack-uri", node.label || node.id || "node"));
    const badges = makeEl("div", "pack-meta");
    if (node.gear) badges.appendChild(makeEl("span", "pill gear-" + node.gear, node.gear));
    if (node.kind) badges.appendChild(makeEl("span", "pill", node.kind));
    if (state.activeStepNodeId === node.id) {
      badges.appendChild(makeEl("span", "pill gear-S3", "ACTIVE STEP"));
    }
    box.appendChild(badges);
    const pre = makeEl("pre", "json-box", JSON.stringify(node, null, 2));
    pre.style.marginTop = "8px";
    box.appendChild(pre);
  }

  function renderDag() {
    const svg = el("dag-svg");
    svg.replaceChildren();
    const vp = makeSvg("g", { id: "dag-viewport" });
    svg.appendChild(vp);
    applyTransform();

    const graph = (state.packDetail && state.packDetail.graph) || {};
    const nodes = Array.isArray(graph.nodes) ? graph.nodes : [];
    const edges = Array.isArray(graph.edges) ? graph.edges : [];
    const nodeMap = new Map();
    nodes.forEach((n, idx) => {
      const x = typeof n.x === "number" ? n.x : 40 + (idx % 3) * 240;
      const y = typeof n.y === "number" ? n.y : 40 + Math.floor(idx / 3) * 120;
      nodeMap.set(n.id, { ...n, _x: x, _y: y, _w: n.width || 190, _h: n.height || 76 });
    });

    edges.forEach((edge) => {
      const src = nodeMap.get(edge.source || edge.from);
      const dst = nodeMap.get(edge.target || edge.to);
      if (!src || !dst) return;
      const x1 = src._x + src._w;
      const y1 = src._y + src._h / 2;
      const x2 = dst._x;
      const y2 = dst._y + dst._h / 2;
      const dx = Math.max(40, Math.abs(x2 - x1) * 0.5);
      const d = "M " + x1 + " " + y1 + " C " + (x1 + dx) + " " + y1 + ", "
        + (x2 - dx) + " " + y2 + ", " + x2 + " " + y2;
      const isFallback = edge.kind === "fallback" || edge.dashed === true;
      const path = makeSvg("path", {
        d,
        fill: "none",
        stroke: isFallback ? "#fbbf24" : "#38bdf8",
        "stroke-width": isFallback ? "1.8" : "2",
        "stroke-opacity": "0.75"
      });
      if (isFallback) path.setAttribute("stroke-dasharray", "6 4");
      vp.appendChild(path);
    });

    nodeMap.forEach((node) => {
      const gear = node.gear || "S0";
      const accent = GEAR_COLORS[gear] || "#22d3ee";
      const isHighlighted = state.activeStepNodeId === node.id || state.selectedNodeId === node.id;
      const g = makeSvg("g", {
        transform: "translate(" + node._x + "," + node._y + ")",
        style: "cursor:pointer"
      });
      g.appendChild(makeSvg("rect", {
        width: node._w,
        height: node._h,
        rx: 10,
        fill: "rgba(15, 23, 42, 0.92)",
        stroke: isHighlighted ? "#fbbf24" : accent,
        "stroke-width": isHighlighted ? "2.6" : "1.4"
      }));
      const title = makeSvg("text", {
        x: 12,
        y: 24,
        fill: "#f1f5f9",
        "font-size": "12",
        "font-weight": "600"
      });
      title.textContent = String(node.label || node.id || "step").slice(0, 22);
      g.appendChild(title);

      const sub = makeSvg("text", {
        x: 12,
        y: 44,
        fill: accent,
        "font-size": "10"
      });
      const kindLabel = node.kind || node.combinator || "step";
      sub.textContent = gear + " | " + kindLabel;
      g.appendChild(sub);

      const effs = Array.isArray(node.effects) ? node.effects.join(", ") : "";
      if (effs) {
        const effText = makeSvg("text", {
          x: 12,
          y: 62,
          fill: "#94a3b8",
          "font-size": "10"
        });
        effText.textContent = effs.slice(0, 26);
        g.appendChild(effText);
      }

      g.addEventListener("click", (ev) => {
        ev.stopPropagation();
        state.selectedNodeId = node.id;
        renderDag();
        renderNodeInspector(node);
      });
      vp.appendChild(g);
    });
  }

  function currentPayload(extra) {
    const payload = { ...(extra || {}) };
    if (state.selectedPackId) payload.pack_id = state.selectedPackId;
    const raw = (el("manifest-editor").value || "").trim();
    if (raw) {
      try {
        payload.manifest = JSON.parse(raw);
      } catch (_err) {
        // Keep pack_id fallback if user is mid-edit.
      }
    }
    return payload;
  }

  function renderInspector(data, heading) {
    const body = el("inspector-body");
    body.replaceChildren();
    body.appendChild(makeEl("div", "pack-uri", heading || "Result"));
    const badges = makeEl("div", "badge-row");
    if (data && data.available === false) {
      badges.appendChild(makeEl("span", "pill gear-S3", "Capability Unavailable"));
    }
    const receipt = (data && data.receipt) || data || {};
    if (receipt.hmac_verified === true || receipt.signature_valid === true) {
      badges.appendChild(makeEl("span", "pill gear-S2", "HMAC Verified"));
    }
    const verdict = receipt.verdict || (data && data.verdict);
    if (verdict) {
      const vText = typeof verdict === "string" ? verdict : (verdict.verdict || verdict.status || "verdict");
      badges.appendChild(makeEl("span", "pill gear-S1", String(vText)));
    }
    const elapsed = receipt.elapsed_ms ?? (data && data.elapsed_ms);
    if (typeof elapsed === "number") {
      badges.appendChild(makeEl("span", "pill gear-S0", elapsed.toFixed(1) + " ms"));
    }
    body.appendChild(badges);
    body.appendChild(makeEl("pre", "json-box", JSON.stringify(data, null, 2)));
  }

  async function runAction(endpoint, extra, label) {
    try {
      const res = await apiJson(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(currentPayload(extra))
      });
      renderInspector(res, label);
    } catch (err) {
      renderInspector({ error: err.message }, label + " Failed");
    }
  }

  function appendEvent(type, payload) {
    const entry = {
      type,
      payload,
      ts: new Date().toISOString().slice(11, 19)
    };
    state.events.unshift(entry);
    if (state.events.length > 100) state.events.pop();
    const list = el("timeline-list");
    const row = makeEl("div", "event-row");
    const stepId = payload && (payload.node_id || payload.step_id || payload.step);
    const label = "[" + entry.ts + "] " + type + (stepId ? " :: " + stepId : "");
    row.textContent = label;
    row.addEventListener("click", () => {
      if (stepId) {
        state.activeStepNodeId = stepId;
        renderDag();
      }
      renderInspector(payload, "Event: " + type);
    });
    list.prepend(row);
  }

  function connectSSE() {
    const dot = el("sse-dot");
    const label = el("sse-label");
    const es = new EventSource("/api/events");
    es.onopen = () => {
      dot.classList.add("connected");
      label.textContent = "Connected";
    };
    es.onerror = () => {
      dot.classList.remove("connected");
      label.textContent = "Reconnecting";
    };
    ["step_start", "step_done", "verdict", "receipt_signed", "heartbeat"].forEach((evType) => {
      es.addEventListener(evType, (ev) => {
        let parsed = {};
        try {
          parsed = JSON.parse(ev.data || "{}");
        } catch (_err) {
          parsed = { raw: ev.data };
        }
        if (evType !== "heartbeat") appendEvent(evType, parsed);
      });
    });
  }

  function wireEvents() {
    el("pack-search").addEventListener("input", renderPackList);
    el("btn-run-s0").addEventListener("click", () =>
      runAction("/api/execute", { dry_run: true, mode: "dry_run" }, "S0 Dry-Run")
    );
    el("btn-run-live").addEventListener("click", () =>
      runAction("/api/execute", { dry_run: false, mode: "live" }, "Live Run")
    );
    el("btn-inspect").addEventListener("click", () => {
      if (state.selectedPackId) selectPack(state.selectedPackId);
    });
    el("btn-optimize").addEventListener("click", () =>
      runAction("/api/optimize", {}, "Optimize")
    );
    el("btn-verify").addEventListener("click", () =>
      runAction("/api/verify", {}, "Verify")
    );
    el("btn-zoom-in").addEventListener("click", () => {
      state.scale = Math.min(3, state.scale * 1.2);
      applyTransform();
    });
    el("btn-zoom-out").addEventListener("click", () => {
      state.scale = Math.max(0.3, state.scale / 1.2);
      applyTransform();
    });
    el("btn-zoom-reset").addEventListener("click", resetView);
    el("btn-clear-events").addEventListener("click", () => {
      state.events = [];
      state.activeStepNodeId = null;
      el("timeline-list").replaceChildren();
      renderDag();
    });

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-tab");
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".view-pane").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        const pane = el("pane-" + target);
        if (pane) pane.classList.add("active");
      });
    });

    const svg = el("dag-svg");
    svg.addEventListener("pointerdown", (ev) => {
      state.dragging = true;
      state.dragStartX = ev.clientX - state.panX;
      state.dragStartY = ev.clientY - state.panY;
    });
    window.addEventListener("pointermove", (ev) => {
      if (!state.dragging) return;
      state.panX = ev.clientX - state.dragStartX;
      state.panY = ev.clientY - state.dragStartY;
      applyTransform();
    });
    window.addEventListener("pointerup", () => { state.dragging = false; });
    svg.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      const factor = ev.deltaY < 0 ? 1.1 : 0.9;
      state.scale = Math.max(0.3, Math.min(3, state.scale * factor));
      applyTransform();
    }, { passive: false });
  }

  wireEvents();
  loadHealth();
  loadPacks();
  connectSSE();
})();
"""


def render_studio_html(
    *,
    title: str = "SmartScript Depot — Cognitive Algebra Studio",
    version: str | None = None,
) -> str:
    """Render the self-contained, zero-CDN Obsidian Cognitive Algebra Studio HTML."""
    safe_title = html.escape(title, quote=True)
    safe_version = html.escape(_resolve_version(version), quote=True)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{safe_title}</title>
<style>{_STUDIO_CSS}</style>
</head>
<body>
<div class="app-shell">
  <header class="header-bar">
    <div class="brand-group">
      <span class="brand-title">{safe_title}</span>
      <span class="version-badge">v{safe_version}</span>
      <span class="sse-status">
        <span id="sse-dot" class="sse-dot"></span>
        <span id="sse-label">Reconnecting</span>
      </span>
    </div>
    <div id="cap-pills" class="cap-pills"></div>
  </header>
  <main class="main-grid">
    <aside class="panel">
      <div class="panel-header"><span>depot:// Pack Explorer</span></div>
      <div class="search-wrap">
        <input id="pack-search" class="search-input" type="search" placeholder="Filter depot:// packs...">
      </div>
      <div id="pack-list" class="pack-list"></div>
    </aside>
    <section class="center-workspace">
      <div class="toolbar">
        <button id="btn-run-s0" class="btn primary" type="button">Run (S0 Dry-Run)</button>
        <button id="btn-run-live" class="btn live" type="button">Run (Live)</button>
        <button id="btn-inspect" class="btn" type="button">Inspect</button>
        <button id="btn-optimize" class="btn" type="button">Optimize</button>
        <button id="btn-verify" class="btn" type="button">Verify</button>
        <span class="toolbar-spacer"></span>
        <button id="btn-zoom-in" class="btn" type="button">Zoom +</button>
        <button id="btn-zoom-out" class="btn" type="button">Zoom -</button>
        <button id="btn-zoom-reset" class="btn" type="button">Reset View</button>
      </div>
      <div class="tabs-bar">
        <button class="tab-btn active" data-tab="dag" type="button">DAG Canvas</button>
        <button class="tab-btn" data-tab="ascii" type="button">ASCII Tree</button>
        <button class="tab-btn" data-tab="mermaid" type="button">Mermaid</button>
        <button class="tab-btn" data-tab="manifest" type="button">Manifest JSON</button>
      </div>
      <div class="view-stage">
        <div id="pane-dag" class="view-pane active">
          <svg id="dag-svg" class="dag-svg"></svg>
          <div id="node-inspector" class="node-inspector"></div>
        </div>
        <div id="pane-ascii" class="view-pane">
          <pre id="ascii-view" class="code-pre"></pre>
        </div>
        <div id="pane-mermaid" class="view-pane">
          <pre id="mermaid-view" class="code-pre"></pre>
        </div>
        <div id="pane-manifest" class="view-pane">
          <textarea id="manifest-editor" class="manifest-editor" spellcheck="false"></textarea>
        </div>
      </div>
    </section>
    <aside class="panel right-split">
      <div class="sub-panel">
        <div class="panel-header">
          <span>Live SSE Event Timeline</span>
          <button id="btn-clear-events" class="btn" type="button">Clear</button>
        </div>
        <div id="timeline-list" class="timeline-list"></div>
      </div>
      <div class="sub-panel">
        <div class="panel-header"><span>Receipt / Optimization / Verification Inspector</span></div>
        <div id="inspector-body" class="inspector-body"></div>
      </div>
    </aside>
  </main>
</div>
<script>{_STUDIO_JS}</script>
</body>
</html>
"""
