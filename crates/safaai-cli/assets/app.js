// Safaai local dashboard. Talks only to the local Safaai process that served this page.
// SECURITY: file names come from the user's disk and may be hostile ("<img onerror=…>.pdf"), so every
// piece of data is rendered with textContent / DOM APIs — never innerHTML.
(() => {
  "use strict";

  // ---------- session token (from the link printed in the terminal) ----------
  let token = "";
  const fromHash = new URLSearchParams(location.hash.slice(1)).get("token");
  if (fromHash) {
    token = fromHash;
    try { sessionStorage.setItem("safaai-token", token); } catch (_) { /* storage may be blocked */ }
    history.replaceState(null, "", location.pathname); // keep the token out of the address bar
  } else {
    try { token = sessionStorage.getItem("safaai-token") || ""; } catch (_) { token = ""; }
  }

  // ---------- helpers ----------
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...children) => {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else if (k === "kc") node.style.setProperty("--kc", v);
      else node.setAttribute(k, v);
    }
    for (const c of children) if (c != null) node.append(c);
    return node;
  };

  const fmtBytes = (n) => {
    n = Number(n) || 0;
    if (n < 1024) return `${n} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
    return `${n.toFixed(n >= 100 ? 0 : 1)} ${units[i]}`;
  };
  const plural = (n, one, many) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
  const sepOf = (p) => (p.includes("\\") ? "\\" : "/");
  const baseName = (p) => p.split(/[\\/]/).filter(Boolean).pop() || p;
  const relTo = (root, p) => {
    if (!p) return "";
    const r = root.replace(/[\\/]+$/, "");
    if (p.toLowerCase().startsWith(r.toLowerCase()) && p.length > r.length) return p.slice(r.length + 1);
    return p;
  };
  const dirOf = (rel) => {
    const parts = rel.split(/[\\/]/);
    parts.pop();
    return parts.join(sepOf(rel));
  };

  const toastEl = $("toast");
  let toastTimer;
  const toast = (msg, isError = false) => {
    toastEl.textContent = msg;
    toastEl.classList.toggle("error", isError);
    toastEl.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toastEl.hidden = true; }, isError ? 7000 : 3500);
  };

  async function api(path, body = {}) {
    let res;
    try {
      res = await fetch(`/api/${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Safaai-Token": token },
        body: JSON.stringify(body),
        cache: "no-store",
        credentials: "omit",
      });
    } catch (_) {
      throw new Error("Lost connection to Safaai. Is it still running in the terminal?");
    }
    let data = {};
    try { data = await res.json(); } catch (_) { /* empty body */ }
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  // ---------- action kinds ----------
  const KINDS = {
    quarantine_duplicate:          { label: "Duplicate",       color: "var(--k-dup)" },
    quarantine_extracted_archive:  { label: "Extracted zip",   color: "var(--k-zip)" },
    quarantine_superseded_version: { label: "Older version",   color: "var(--k-old)" },
    quarantine_stale_installer:    { label: "Stale installer", color: "var(--k-stale)" },
    clean_rebuildable_cache:       { label: "Build cache",     color: "var(--k-cache)" },
    compress_lossless:             { label: "Compress",        color: "var(--k-zipc)" },
    organize_into_group:           { label: "Organize",        color: "var(--k-org)" },
  };
  const kindOf = (a) => (a.kind && a.kind.type) || "organize_into_group";
  const savedBytes = (a) => {
    const t = kindOf(a);
    if (t === "compress_lossless") return Number(a.kind.savings_bytes) || 0;
    if (t === "organize_into_group") return 0;
    return Number(a.file_size) || 0;
  };

  // ---------- state ----------
  const state = {
    info: null,
    folder: "",
    plan: null,
    preview: null,
    evac: false,
    disabled: new Set(),
    filter: "all",
    query: "",
    shown: 200,
    lastRun: null,
  };
  const PAGE = 200;

  const busy = (title, folder, hint) => {
    $("scanning-title").textContent = title;
    $("scanning-folder").textContent = folder;
    $("scanning-hint").textContent = hint;
    show("scanning");
  };

  const sections = ["start", "scanning", "results", "done"];
  const show = (id) => {
    for (const s of sections) $(s).hidden = s !== id;
    $("applybar").hidden = id !== "results";
  };

  // ---------- startup ----------
  async function init() {
    if (!token) {
      show("start");
      toast("Open the dashboard using the link printed by `safaai ui` in your terminal.", true);
      $("scan-btn").disabled = true;
      return;
    }
    try {
      state.info = await api("info");
    } catch (e) {
      toast(e.message, true);
      return;
    }
    $("version").textContent = `v${state.info.version}`;
    if (state.info.elevated) {
      $("elevated-banner").hidden = false;
      $("apply-btn").disabled = true;
    }
    const chips = $("suggestions");
    const seen = new Set();
    const addChip = (p, note) => {
      if (!p || seen.has(p.toLowerCase())) return;
      seen.add(p.toLowerCase());
      chips.append(el("button", {
        class: "chip", type: "button", title: p,
        onclick: () => { $("folder").value = p; scan(p); },
      }, baseName(p), note ? el("small", { text: note }) : null));
    };
    if (state.info.last_folder) addChip(state.info.last_folder, "last cleaned");
    for (const p of state.info.suggested_folders || []) addChip(p);

    const policy = state.info.policy || {};
    if (policy.managed) {
      $("policy-banner").hidden = false;
      $("policy-rules").replaceChildren(...(policy.rules || []).map((r) => el("li", { text: r })));
    }
    if (policy.allow_free_space === false) {
      const free = document.querySelector('input[name="mode"][value="free"]');
      free.disabled = true;
      free.closest(".mode-opt").title = "Turned off by your organization";
      state.freeLocked = true;
    }
    $("folder").focus();
  }

  // ---------- folder browser ----------
  let browsePath = null;
  async function browse(path) {
    const list = $("browse-list");
    list.replaceChildren(el("li", { class: "muted small", text: "Loading…" }));
    try {
      const data = await api("browse", { path: path || null });
      browsePath = data.path;
      $("browse-path").textContent = data.path || "This computer";
      $("browse-up").disabled = !data.path;
      $("browse-up").dataset.parent = data.parent || "";
      const use = $("browse-use");
      use.disabled = !data.path || data.protected;
      use.textContent = data.protected ? "Protected system folder" : "Scan this folder";
      list.replaceChildren();
      if (!data.entries.length) list.append(el("li", { class: "muted small", text: "No sub-folders here." }));
      for (const entry of data.entries) {
        list.append(el("li", {}, el("button", {
          type: "button",
          onclick: () => browse(entry.path),
          ondblclick: () => { $("browser").close(); $("folder").value = entry.path; scan(entry.path); },
        }, folderIcon(), entry.name)));
      }
    } catch (e) {
      list.replaceChildren(el("li", { class: "muted small", text: e.message }));
    }
  }
  const folderIcon = () => {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "ico");
    svg.setAttribute("aria-hidden", "true");
    const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
    p.setAttribute("d", "M3 6h7l2 2h9v11H3z");
    svg.append(p);
    return svg;
  };

  // ---------- receipts ----------
  function saveFile(name, text, type) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = el("a", { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  async function downloadReceipt(runId, asJson) {
    try {
      const { receipt, markdown } = await api("receipt", { folder: state.folder, run_id: runId || null });
      const base = `safaai-receipt-${receipt.run_id}`;
      if (asJson) saveFile(`${base}.json`, JSON.stringify(receipt, null, 2), "application/json");
      else saveFile(`${base}.md`, markdown, "text/markdown");
      const label = { verified: "Receipt verified ✓", modified: "Warning: this run's journal was edited after sealing", unsealed: "Receipt saved (older run, not sealed)" };
      toast(label[receipt.integrity] || "Receipt saved", receipt.integrity === "modified");
    } catch (e) {
      toast(e.message, true);
    }
  }

  // ---------- scan ----------
  async function scan(folder) {
    folder = (folder || "").trim().replace(/^["']|["']$/g, "");
    if (!folder) return;
    state.folder = folder;
    busy("Scanning…", folder, "Comparing sizes and fingerprints first, so most files are never read.");
    try {
      const data = await api("scan", {
        folder,
        stale_days: Number($("stale-days").value) || 30,
        group: $("group").checked,
      });
      state.plan = data.plan;
      state.preview = data.preview;
      state.evac = !!data.evac_available;
      state.folder = data.plan.target_root;
      state.disabled = new Set();
      state.filter = "all";
      state.query = "";
      state.shown = PAGE;
      $("search").value = "";
      $("history-btn").disabled = false;
      renderResults();
      show("results");
      // Nothing to do: hide the apply bar and say so plainly.
      $("applybar").hidden = !(state.plan.actions || []).length;
    } catch (e) {
      show("start");
      toast(e.message, true);
    }
  }

  function groupTotals(actions) {
    const g = {};
    for (const a of actions) {
      const t = kindOf(a);
      g[t] = g[t] || { count: 0, bytes: 0 };
      g[t].count++;
      g[t].bytes += savedBytes(a);
    }
    return g;
  }

  function renderResults() {
    const plan = state.plan;
    const actions = plan.actions || [];
    const totals = groupTotals(actions);
    const reclaim = actions.reduce((s, a) => s + savedBytes(a), 0);

    $("total-bytes").textContent = fmtBytes(reclaim);
    const stats = plan.stats || {};
    $("summary-sub").textContent =
      `${plural(actions.length, "suggested change", "suggested changes")} in ${plan.target_root} · ` +
      `${plural(stats.eligible_files || 0, "file", "files")} checked in ${((stats.scan_duration_ms || 0) / 1000).toFixed(1)} s`;

    // meter + legend
    const meter = $("meter");
    const legend = $("legend");
    meter.replaceChildren();
    legend.replaceChildren();
    for (const [type, k] of Object.entries(KINDS)) {
      const t = totals[type];
      if (!t || t.bytes <= 0) continue;
      const seg = el("span", { title: `${k.label}: ${fmtBytes(t.bytes)}` });
      seg.style.background = k.color;
      seg.style.flexGrow = String(t.bytes);
      meter.append(seg);
      const dot = el("span", { class: "dot" });
      dot.style.background = k.color;
      legend.append(el("li", {}, dot, `${k.label} · ${fmtBytes(t.bytes)}`));
    }
    if (!meter.children.length) meter.append(el("span"));

    // category filter cards
    const cats = $("cats");
    cats.replaceChildren();
    const addCat = (type, label, count, bytes, color) => {
      cats.append(el("button", {
        class: "cat", type: "button", role: "tab", kc: color,
        "aria-selected": String(state.filter === type),
        onclick: () => { state.filter = type; state.shown = PAGE; renderResults(); },
      },
      el("div", { class: "cat-label", text: label }),
      el("div", { class: "cat-bytes", text: bytes > 0 ? fmtBytes(bytes) : "—" }),
      el("div", { class: "cat-count", text: plural(count, "item", "items") })));
    };
    addCat("all", "Everything", actions.length, reclaim, "var(--accent)");
    for (const [type, k] of Object.entries(KINDS)) {
      const t = totals[type];
      if (t) addCat(type, k.label, t.count, t.bytes, k.color);
    }

    $("free-hint").textContent = state.freeLocked
      ? "Turned off by your organization"
      : state.evac
        ? "Moves removed items to your roomier second drive"
        : "Recycle Bin — empty it to free the space";

    renderRows();
    renderSelection();
  }

  function filtered() {
    const q = state.query.toLowerCase();
    return (state.plan.actions || []).filter((a) =>
      (state.filter === "all" || kindOf(a) === state.filter) &&
      (!q || a.source_path.toLowerCase().includes(q) || (a.reason || "").toLowerCase().includes(q)));
  }

  function detailFor(a, root) {
    const k = a.kind || {};
    switch (kindOf(a)) {
      case "quarantine_duplicate": return `Identical copy kept: ${relTo(root, k.keeper_path)}`;
      case "quarantine_extracted_archive": return `Already extracted to ${relTo(root, k.extracted_dir)}`;
      case "quarantine_superseded_version": return `Newer version kept: ${relTo(root, k.newer_path)}`;
      case "clean_rebuildable_cache": return k.cache_kind || a.reason;
      case "organize_into_group": return `Move into ${k.category}${sepOf(root)}`;
      case "compress_lossless": return k.transparent_ntfs
        ? "Compressed in place by Windows — same name, opens normally"
        : "Stored as a verified .zip — restored exactly by Undo";
      default: return a.reason;
    }
  }

  function renderRows() {
    const root = state.plan.target_root;
    const list = filtered();
    const rows = $("rows");
    rows.replaceChildren();
    for (const a of list.slice(0, state.shown)) {
      const type = kindOf(a);
      const k = KINDS[type] || KINDS.organize_into_group;
      const rel = relTo(root, a.source_path);
      const off = state.disabled.has(a.seq);
      const cb = el("input", {
        type: "checkbox", "aria-label": `Include ${baseName(rel)}`,
        onchange: (ev) => {
          if (ev.target.checked) state.disabled.delete(a.seq); else state.disabled.add(a.seq);
          ev.target.closest(".row").classList.toggle("off", !ev.target.checked);
          renderSelection();
        },
      });
      cb.checked = !off;
      const where = dirOf(rel);
      rows.append(el("div", { class: `row${off ? " off" : ""}`, role: "row" },
        el("span", { class: "c-check", role: "cell" }, cb),
        el("span", { role: "cell" },
          el("div", { class: "f-name", text: baseName(rel) }),
          where ? el("div", { class: "f-where", text: where }) : null,
          el("div", { class: "f-why", text: detailFor(a, root) })),
        el("span", { class: "c-kind", role: "cell" }, el("span", { class: "badge", kc: k.color, text: k.label })),
        el("span", { class: "c-size", role: "cell", text: savedBytes(a) > 0 ? fmtBytes(savedBytes(a)) : fmtBytes(a.file_size) })));
    }
    $("empty").hidden = list.length > 0;
    $("empty").textContent = (state.plan.actions || []).length
      ? "Nothing matches this filter."
      : "This folder is already tidy — nothing to clean. ✨";
    $("show-more").hidden = list.length <= state.shown;
    $("show-more").textContent = `Show ${Math.min(PAGE, list.length - state.shown).toLocaleString()} more`;
  }

  function selectedActions() {
    return (state.plan.actions || []).filter((a) => !state.disabled.has(a.seq));
  }

  function renderSelection() {
    const sel = selectedActions();
    $("sel-count").textContent = plural(sel.length, "change", "changes");
    $("sel-bytes").textContent = `${fmtBytes(sel.reduce((s, a) => s + savedBytes(a), 0))} reclaimable`;
    $("apply-btn").disabled = sel.length === 0 || (state.info && state.info.elevated);
  }

  // ---------- apply ----------
  function openConfirm() {
    const sel = selectedActions();
    if (!sel.length) return;
    const free = document.querySelector('input[name="mode"]:checked').value === "free";
    const totals = groupTotals(sel);
    $("confirm-body").textContent = free
      ? (state.evac
        ? "Removed items will move to your second drive (still undoable)."
        : "Removed items go to the Recycle Bin. Empty it afterwards to free the space; Safaai can restore them until then.")
      : "Removed items go to Safaai's private quarantine for 30 days. One click restores everything.";
    const list = $("confirm-list");
    list.replaceChildren();
    for (const [type, k] of Object.entries(KINDS)) {
      const t = totals[type];
      if (!t) continue;
      list.append(el("li", { text: `${k.label}: ${plural(t.count, "item", "items")}${t.bytes ? ` · ${fmtBytes(t.bytes)}` : ""}` }));
    }
    $("confirm").showModal();
  }

  async function apply() {
    const free = document.querySelector('input[name="mode"]:checked').value === "free";
    $("apply-btn").disabled = true;
    busy("Applying changes…", state.plan.target_root, "Each file is re-checked right before it moves.");
    try {
      const rep = await api("apply", {
        folder: state.plan.target_root,
        disabled_seqs: [...state.disabled],
        free_space: free,
      });
      state.lastRun = rep.run_id;
      renderDone(rep);
    } catch (e) {
      show("results");
      toast(e.message, true);
    } finally {
      renderSelection();
    }
  }

  function renderDone(rep) {
    $("done-title").textContent = rep.actions_applied > 0 ? "Cleanup complete" : "Nothing needed changing";
    const freed = rep.physical_drive_bytes_freed || 0;
    $("done-sub").textContent = rep.recycled_directly
      ? "Items are in the Recycle Bin — empty it to free the space. Undo can bring them back until then."
      : rep.evacuated_to_drive
        ? `Removed items were moved to ${rep.evacuated_to_drive}. Undo is available.`
        : "Removed items are in Safaai's private 30-day quarantine. Undo is available.";
    const stats = $("done-stats");
    stats.replaceChildren(
      stat(fmtBytes(rep.bytes_cleaned), "cleaned from this folder"),
      stat(fmtBytes(freed), "freed on this drive right now"),
      stat(rep.actions_applied.toLocaleString(), "changes applied"),
      stat(rep.files_organized.toLocaleString(), "files organized"),
      stat(rep.files_compressed.toLocaleString(), "files compressed"),
      stat(rep.actions_skipped.toLocaleString(), "skipped (changed or locked)"));
    const w = $("done-warnings");
    w.replaceChildren(...(rep.warnings || []).slice(0, 20).map((m) => el("li", { text: m })));
    $("done-undo").hidden = !(rep.actions_applied > 0);
    $("done-receipt").hidden = !(rep.actions_applied > 0);
    $("done-undo").disabled = !!(state.info && state.info.elevated);
    show("done");
  }

  const stat = (value, label) => el("div", { class: "stat" }, el("b", { text: value }), el("span", { text: label }));

  async function undo(runId) {
    if ($("history").open) $("history").close();
    busy("Restoring…", state.folder, "Every item is verified before it goes back.");
    try {
      const rep = await api("undo", { folder: state.folder, run_id: runId || null });
      $("done-title").textContent = "Restored";
      $("done-sub").textContent = `Run ${rep.run_id} was undone.`;
      $("done-stats").replaceChildren(
        stat(rep.operations_restored.toLocaleString(), "items restored"),
        stat(fmtBytes(rep.bytes_restored), "restored"),
        stat(rep.files_decompressed.toLocaleString(), "files decompressed"),
        stat(rep.failed_operations.toLocaleString(), "could not be restored"));
      $("done-warnings").replaceChildren(...(rep.warnings || []).slice(0, 20).map((m) => el("li", { text: m })));
      $("done-undo").hidden = true;
      show("done");
      toast(rep.failed_operations ? "Undo finished with warnings" : "Everything was restored");
    } catch (e) {
      show(state.plan ? "results" : "start");
      toast(e.message, true);
    }
  }

  // ---------- history ----------
  async function loadHistory() {
    $("history-folder").textContent = state.folder;
    const ul = $("runs");
    ul.replaceChildren(el("li", { class: "muted", text: "Loading…" }));
    try {
      const { runs } = await api("history", { folder: state.folder });
      ul.replaceChildren();
      if (!runs.length) ul.append(el("li", { class: "muted", text: "No cleanups yet for this folder." }));
      for (const r of runs) {
        const undoable = ["applied", "applying", "partially_undone"].includes(r.status);
        const when = new Date(r.created_at);
        ul.append(el("li", { class: "run" },
          el("div", { class: "run-top" },
            el("strong", { text: isNaN(when) ? r.run_id : when.toLocaleString() }),
            el("span", { class: `status ${r.status}`, text: r.status.replace(/_/g, " ") })),
          el("span", { class: "muted small", text: `${fmtBytes(r.bytes_cleaned)} · ${plural(r.files_affected, "change", "changes")} · ${r.run_id}` }),
          el("div", { class: "run-actions" },
            undoable ? el("button", {
              class: "btn btn-ghost btn-sm", type: "button",
              disabled: state.info && state.info.elevated ? "" : null,
              onclick: () => undo(r.run_id),
            }, "Undo this run") : null,
            r.status !== "empty" ? el("button", {
              class: "btn btn-ghost btn-sm", type: "button", title: "Sealed record of this run (Markdown)",
              onclick: () => downloadReceipt(r.run_id, false),
            }, "Receipt") : null,
            r.status !== "empty" ? el("button", {
              class: "btn btn-ghost btn-sm", type: "button", title: "Machine-verifiable receipt (JSON)",
              onclick: () => downloadReceipt(r.run_id, true),
            }, "JSON") : null)));
      }
    } catch (e) {
      ul.replaceChildren(el("li", { class: "muted", text: e.message }));
    }
  }

  // ---------- wiring ----------
  $("scan-form").addEventListener("submit", (ev) => { ev.preventDefault(); scan($("folder").value); });
  $("rescan-btn").addEventListener("click", () => scan(state.folder));
  $("done-again").addEventListener("click", () => scan(state.folder));
  $("change-btn").addEventListener("click", () => { show("start"); $("folder").focus(); });
  $("search").addEventListener("input", (ev) => { state.query = ev.target.value; state.shown = PAGE; renderRows(); });
  $("show-more").addEventListener("click", () => { state.shown += PAGE; renderRows(); });
  $("select-all").addEventListener("click", () => { for (const a of filtered()) state.disabled.delete(a.seq); renderRows(); renderSelection(); });
  $("select-none").addEventListener("click", () => { for (const a of filtered()) state.disabled.add(a.seq); renderRows(); renderSelection(); });
  $("apply-btn").addEventListener("click", openConfirm);
  $("confirm").addEventListener("close", () => { if ($("confirm").returnValue === "go") apply(); });
  $("done-undo").addEventListener("click", () => undo(state.lastRun));
  $("done-receipt").addEventListener("click", () => downloadReceipt(state.lastRun, false));
  $("browse-btn").addEventListener("click", () => {
    $("browser").showModal();
    const typed = $("folder").value.trim();
    browse(typed || null);
  });
  $("browser-close").addEventListener("click", () => $("browser").close());
  $("browse-up").addEventListener("click", (ev) => browse(ev.currentTarget.dataset.parent || null));
  $("browse-use").addEventListener("click", () => {
    if (!browsePath) return;
    $("browser").close();
    $("folder").value = browsePath;
    scan(browsePath);
  });
  $("history-btn").addEventListener("click", () => { $("history").showModal(); loadHistory(); });
  $("history-close").addEventListener("click", () => $("history").close());
  $("quit-btn").addEventListener("click", async () => {
    try { await api("shutdown"); } catch (_) { /* already gone */ }
    $("stopped").hidden = false;
  });

  init();
})();
