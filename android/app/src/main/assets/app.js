(() => {
  "use strict";

  const bridge = window.AndroidBridge;
  const $ = (id) => document.getElementById(id);

  const st = {
    adapters: [],
    devices: [],
    selectedKey: null,
    search: "",
    running: false,
    verifyingAll: false,
    verifyingKey: "",
    wasBusy: false,
    pollTimer: null,
    defaults: [],
  };

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  let toastTimer = null;
  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 2200);
  }

  function parseJson(raw, fallback) {
    try { return JSON.parse(raw); } catch { return fallback; }
  }

  function selectedAdapter() {
    const id = $("adapterSelect").value;
    return st.adapters.find((a) => a.id === id) || st.adapters[0] || null;
  }

  function renderAdapterMeta() {
    const a = selectedAdapter();
    if (!a) {
      $("adapterMeta").textContent = "No active Wi-Fi or Ethernet interface";
      return;
    }
    const kind = a.is_ethernet ? "Ethernet" : a.is_wifi ? "Wi-Fi" : "LAN";
    $("adapterMeta").textContent = a.ip
      ? `${kind} · ${a.ip} /${a.prefixlen}${a.mac ? ` · ${a.mac}` : ""}`
      : `${kind} · No IPv4 yet (connect DHCP or set static IP in Settings)`;
  }

  function loadAdapters() {
    const data = parseJson(bridge.getAdapters(), { adapters: [] });
    st.adapters = data.adapters || [];
    const sel = $("adapterSelect");
    const prev = sel.value;
    sel.innerHTML = "";
    if (!st.adapters.length) {
      const o = document.createElement("option");
      o.value = "";
      o.textContent = "No Wi-Fi / Ethernet connected";
      sel.appendChild(o);
    } else {
      for (const a of st.adapters) {
        const o = document.createElement("option");
        o.value = a.id;
        o.textContent = a.ip ? `${a.description} — ${a.ip}` : `${a.description}`;
        sel.appendChild(o);
      }
      if (prev && st.adapters.some((x) => x.id === prev)) sel.value = prev;
    }
    renderAdapterMeta();
  }
  window.__refreshAdapters = loadAdapters;

  function matchesSearch(d) {
    const q = st.search.trim().toLowerCase();
    if (!q) return true;
    return [
      d.ip, d.mac, d.vendor, d.station_name, d.product_name, d.device_type,
      d.ams_net_id, d.note,
      (d.sources || []).join(" "),
      (d.port_labels || []).map((p) => `${p.port} ${p.label}`).join(" "),
    ].join(" ").toLowerCase().includes(q);
  }

  function renderList() {
    const list = st.devices.filter(matchesSearch);
    $("countPill").textContent = st.search.trim() ? `${list.length}/${st.devices.length}` : String(st.devices.length);

    const wrap = $("deviceList");
    if (!list.length) {
      wrap.innerHTML = "";
      $("emptyState").classList.remove("hidden");
      $("emptyTitle").textContent = st.devices.length ? "No matching devices" : "No devices found yet";
      $("emptyDesc").innerHTML = st.devices.length
        ? "Clear or adjust the search box to show all IPs."
        : "Connect to Wi-Fi or a USB-C Ethernet adapter and tap <strong>Quick Find</strong>. All active IPs appear together here sorted by IP address.";
      return;
    }
    $("emptyState").classList.add("hidden");

    wrap.innerHTML = list.map((d) => {
      const title = d.station_name || d.product_name || d.vendor || "Unknown Device";
      const subParts = [
        d.station_name || d.product_name ? d.vendor : "",
        d.device_type,
        d.ams_net_id ? `AMS ${d.ams_net_id}` : "",
        d.note ? `Note: ${d.note}` : "",
      ].filter(Boolean);
      const ping = d.ping_ms !== null && d.ping_ms !== undefined ? `${d.ping_ms} ms` : "";
      const tags = (d.port_labels && d.port_labels.length)
        ? d.port_labels.slice(0, 4).map((p) => `<span class="tag mono ${p.category !== "Device" ? "ind" : ""}">${esc(p.port)} ${esc(p.label.split(" ")[0])}</span>`).join("") +
          (d.port_labels.length > 4 ? `<span class="tag">+${d.port_labels.length - 4}</span>` : "")
        : (d.sources || []).slice(0, 3).map((s) => `<span class="tag">${esc(s)}</span>`).join("");

      return `
        <div class="dev-card" data-key="${esc(d.key)}">
          <div class="dev-top">
            <span class="dev-ip mono">${esc(d.ip || "—")}</span>
            <span class="dev-ping mono">${esc(ping)}</span>
          </div>
          <div class="dev-sub">${esc(title)}${subParts.length ? ` · ${esc(subParts.join(" · "))}` : ""}</div>
          ${d.mac ? `<div class="dev-mac mono">${esc(d.mac)}</div>` : ""}
          <div class="dev-tags">${tags}</div>
        </div>
      `;
    }).join("");
  }

  function renderDetail() {
    if (!st.selectedKey) {
      $("detailSheet").classList.add("hidden");
      $("sheetBackdrop").classList.add("hidden");
      return;
    }
    const d = st.devices.find((x) => x.key === st.selectedKey);
    if (!d) {
      st.selectedKey = null;
      $("detailSheet").classList.add("hidden");
      $("sheetBackdrop").classList.add("hidden");
      return;
    }
    $("sheetBackdrop").classList.remove("hidden");
    $("detailSheet").classList.remove("hidden");

    $("dIp").textContent = d.ip || "(No IP)";
    $("dVendor").textContent = d.vendor || "Unknown Vendor";
    $("btnCopyMac").disabled = !d.mac;
    $("btnVerifyOne").disabled = !d.ip || st.running || st.verifyingAll || st.verifyingKey === d.key;
    $("btnVerifyOne").textContent = st.verifyingKey === d.key ? "Checking…" : "Verify Ports";

    const hasWeb = (d.open_ports || []).includes(80) || (d.open_ports || []).includes(443);
    $("btnOpenWeb").classList.toggle("hidden", !hasWeb || !d.ip);

    const rows = [
      ["MAC Address", d.mac ? `<span class="mono">${esc(d.mac)}</span>` : "Restricted / N/A"],
      ["Name / Model", esc(d.station_name || d.product_name || "—")],
      ["Device Type", esc(d.device_type || "—")],
      ["AMS Net ID", esc(d.ams_net_id || "—")],
      ["Serial / Rev", esc([d.serial, d.revision ? `Rev ${d.revision}` : ""].filter(Boolean).join(" · ") || "—")],
      ["Ping / RTT", d.ping_ms !== null && d.ping_ms !== undefined ? `${esc(d.ping_ms)} ms` : "—"],
      ["Discovered Via", esc((d.sources || []).join(", ") || "—")],
      ["Seen", esc(`${d.first_seen || "—"} → ${d.last_seen || "—"}`)],
    ];
    $("dSpecs").innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("");

    $("dPorts").innerHTML = (d.port_labels && d.port_labels.length)
      ? d.port_labels.map((p) => `<span class="tag mono ${p.category !== "Device" ? "ind" : ""}">${esc(p.port)} — ${esc(p.label)}</span>`).join("")
      : `<span class="muted">${d.verified_at ? "No common industrial ports responded." : "Tap Verify Ports to check 29 TCP ports."}</span>`;

    if (document.activeElement !== $("dNote")) $("dNote").value = d.note || "";
    $("dNoteStatus").textContent = d.note ? "Saved" : "";
  }

  function poll() {
    const data = parseJson(bridge.getState(), null);
    if (!data) return;
    st.devices = data.devices || [];
    st.running = Boolean(data.running);
    st.verifyingAll = Boolean(data.verifying_all);
    st.verifyingKey = data.verifying_key || "";

    const busy = st.running || st.verifyingAll;
    $("phaseText").textContent = data.error ? `Error: ${data.error}` : (data.phase || "Ready");
    $("statsText").textContent = `${(data.elapsed_sec || 0).toFixed(1)}s · TX ${data.packets_sent || 0}`;
    $("progressBar").style.width = `${Math.max(0, Math.min(100, data.progress || 0))}%`;
    $("phaseDot").className = "dot " + (data.error ? "err" : (busy || st.verifyingKey ? "active" : ""));

    $("btnQuick").disabled = busy;
    $("btnWatch").disabled = busy;
    $("btnCustomToggle").disabled = busy;
    $("btnCustomRun").disabled = busy;
    $("btnVerifyAll").disabled = busy || !st.devices.length;
    $("adapterSelect").disabled = busy;
    $("btnStop").classList.toggle("hidden", !busy);

    const n = $("noticeBar");
    if (data.notice) {
      n.textContent = data.notice;
      n.classList.remove("hidden");
    } else {
      n.classList.add("hidden");
    }

    renderList();
    if (st.selectedKey) renderDetail();

    if (st.wasBusy && !busy) {
      toast(data.error ? data.error : `Done — ${st.devices.length} device(s)`);
    }
    st.wasBusy = busy;

    clearTimeout(st.pollTimer);
    if (busy || st.verifyingKey) {
      st.pollTimer = setTimeout(poll, 320);
    }
  }

  function startScan(mode) {
    const a = selectedAdapter();
    if (!a || !a.id) { toast("Connect Wi-Fi or USB-C Ethernet first"); return; }
    const range = mode === "custom" ? $("customInput").value.trim() : "";
    if (mode === "custom" && !range) { toast("Enter a CIDR or IP range"); $("customInput").focus(); return; }
    const res = parseJson(bridge.startScan(a.id, mode, range), { ok: false });
    if (!res.ok) { toast(res.error || "Could not start scan"); return; }
    st.wasBusy = true;
    poll();
  }

  function closeAllSheets() {
    st.selectedKey = null;
    ["detailSheet", "sheetBackdrop", "refSheet", "refBackdrop", "infoSheet", "infoBackdrop", "expSheet", "expBackdrop"].forEach((id) => {
      $(id).classList.add("hidden");
    });
  }

  function renderRefs() {
    const q = $("refSearch").value.trim().toLowerCase();
    const list = st.defaults.filter((r) => !q || `${r.brand} ${r.models} ${r.ip} ${r.protocols}`.toLowerCase().includes(q));
    $("refList").innerHTML = list.map((r) => {
      const firstIp = (r.ip.match(/\d+\.\d+\.\d+\.\d+/) || [""])[0];
      return `
        <div class="ref-row">
          <div>
            <strong>${esc(r.brand)}</strong>
            <div class="ref-sub">${esc(r.models)} · ${esc(r.protocols)}</div>
          </div>
          ${firstIp ? `<button class="ref-ip mono" type="button" data-copy-ip="${esc(firstIp)}">${esc(firstIp)}</button>` : ""}
        </div>
      `;
    }).join("");
  }

  function applyTheme(t) {
    const next = t === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("max_ip_finder_theme", next);
    $("iconSun").classList.toggle("hidden", next === "light");
    $("iconMoon").classList.toggle("hidden", next === "dark");
    bridge.setThemeBar(next);
  }

  window.__handleAndroidBack = () => {
    const anyOpen = ["detailSheet", "refSheet", "infoSheet", "expSheet"].some((id) => !$(id).classList.contains("hidden"));
    if (anyOpen) { closeAllSheets(); return true; }
    return false;
  };

  function bind() {
    $("btnRefresh").addEventListener("click", loadAdapters);
    $("adapterSelect").addEventListener("change", renderAdapterMeta);
    $("btnQuick").addEventListener("click", () => startScan("quick"));
    $("btnWatch").addEventListener("click", () => startScan("watch"));
    $("btnCustomToggle").addEventListener("click", () => $("customRow").classList.toggle("hidden"));
    $("btnCustomRun").addEventListener("click", () => startScan("custom"));
    $("btnStop").addEventListener("click", () => { bridge.stopScan(); poll(); });

    $("searchInput").addEventListener("input", (e) => {
      st.search = e.target.value;
      $("btnClearSearch").classList.toggle("hidden", !st.search);
      renderList();
    });
    $("btnClearSearch").addEventListener("click", () => {
      st.search = "";
      $("searchInput").value = "";
      $("btnClearSearch").classList.add("hidden");
      renderList();
    });

    $("deviceList").addEventListener("click", (e) => {
      const card = e.target.closest(".dev-card[data-key]");
      if (!card) return;
      st.selectedKey = card.dataset.key;
      renderDetail();
    });

    $("btnVerifyAll").addEventListener("click", () => {
      const a = selectedAdapter();
      const res = parseJson(bridge.verifyAll(a ? a.id : ""), { ok: false });
      if (!res.ok) toast(res.error || "Cannot verify");
      else { st.wasBusy = true; poll(); }
    });
    $("btnClear").addEventListener("click", () => { bridge.clearDevices(); closeAllSheets(); poll(); toast("Cleared"); });

    $("btnExport").addEventListener("click", () => {
      if (!st.devices.length) { toast("No devices to share"); return; }
      $("expBackdrop").classList.remove("hidden");
      $("expSheet").classList.remove("hidden");
    });
    $("btnExpCsv").addEventListener("click", () => { closeAllSheets(); bridge.exportFile("csv"); });
    $("btnExpJson").addEventListener("click", () => { closeAllSheets(); bridge.exportFile("json"); });

    $("btnCopyIp").addEventListener("click", () => {
      const d = st.devices.find((x) => x.key === st.selectedKey);
      if (d && d.ip) bridge.copyText(d.ip, "IP");
    });
    $("btnCopyMac").addEventListener("click", () => {
      const d = st.devices.find((x) => x.key === st.selectedKey);
      if (d && d.mac) bridge.copyText(d.mac, "MAC");
    });
    $("btnVerifyOne").addEventListener("click", () => {
      if (!st.selectedKey) return;
      const a = selectedAdapter();
      const res = parseJson(bridge.verifyDevice(st.selectedKey, a ? a.id : ""), { ok: false });
      if (!res.ok) toast(res.error || "Cannot verify");
      else poll();
    });
    $("btnOpenWeb").addEventListener("click", () => {
      const d = st.devices.find((x) => x.key === st.selectedKey);
      if (!d || !d.ip) return;
      const proto = (d.open_ports || []).includes(443) && !(d.open_ports || []).includes(80) ? "https" : "http";
      bridge.openUrl(`${proto}://${d.ip}/`);
    });
    $("btnSaveNote").addEventListener("click", () => {
      if (!st.selectedKey) return;
      bridge.setNote(st.selectedKey, $("dNote").value);
      $("dNoteStatus").textContent = "Saved ✓";
      poll();
    });

    $("btnRef").addEventListener("click", () => {
      if (!st.defaults.length) {
        st.defaults = parseJson(bridge.getReference(), { factory_defaults: [] }).factory_defaults || [];
      }
      renderRefs();
      $("refBackdrop").classList.remove("hidden");
      $("refSheet").classList.remove("hidden");
    });
    $("refSearch").addEventListener("input", renderRefs);
    $("refList").addEventListener("click", (e) => {
      const b = e.target.closest("[data-copy-ip]");
      if (b) bridge.copyText(b.dataset.copyIp, "default IP");
    });

    $("btnInfo").addEventListener("click", () => {
      const info = parseJson(bridge.getAppInfo(), {});
      if (info.model) $("infoModel").textContent = `v${info.version} · ${info.model} (Android API ${info.sdk_int})`;
      $("infoBackdrop").classList.remove("hidden");
      $("infoSheet").classList.remove("hidden");
    });

    $("btnTheme").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      applyTheme(cur === "dark" ? "light" : "dark");
    });

    ["btnCloseSheet", "sheetBackdrop", "btnCloseRef", "refBackdrop", "btnCloseInfo", "infoBackdrop", "btnCloseExp", "expBackdrop"].forEach((id) => {
      $(id).addEventListener("click", closeAllSheets);
    });
  }

  applyTheme(localStorage.getItem("max_ip_finder_theme") || "dark");
  bind();
  loadAdapters();
  poll();
})();
