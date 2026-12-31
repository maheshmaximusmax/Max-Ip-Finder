(() => {
  "use strict";

  const COPY_SVG = `<svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="5" width="8.5" height="8.5" rx="1.2"/><path d="M11 5V3.5A1.2 1.2 0 0 0 9.8 2.3H3.5A1.2 1.2 0 0 0 2.3 3.5v6.3A1.2 1.2 0 0 0 3.5 11H5"/></svg>`;
  const CHECK_SVG = `<svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 8.5l3.2 3.2L13 4.8"/></svg>`;

  const appState = {
    appInfo: { name: "Max Ip Finder", version: "1.2.0", is_admin: false, is_desktop: false },
    npcap: { ready: false, installed: false, restricted: false, mode_label: "Checking…", detail: "" },
    adapters: [],
    devices: [],
    selectedKey: null,
    search: "",
    sortBy: "ip",
    sortDir: 1,
    cmdMode: "netsh",
    pollTimer: null,
    wasBusy: false,
    verifyingKey: "",
    verifyingAll: false,
    running: false,
    notice: "",
    ouiCount: 0,
    referenceLoaded: false,
    referenceDefaults: [],
    drawerSig: "",
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "").replace(/[&<>"']/g, (ch) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    }[ch]));
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 2300);
  }

  async function copyText(text, label, btnEl) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    if (btnEl) {
      btnEl.classList.add("copied");
      btnEl.innerHTML = CHECK_SVG;
      setTimeout(() => {
        btnEl.classList.remove("copied");
        btnEl.innerHTML = COPY_SVG;
      }, 1200);
    }
    showToast(`Copied ${label}: ${text.length > 44 ? text.slice(0, 44) + "…" : text}`);
  }

  function getSelectedAdapter() {
    const id = $("adapterSelect").value;
    return appState.adapters.find((a) => a.id === id) || appState.adapters[0] || null;
  }

  function renderAdapterSpecs() {
    const ad = getSelectedAdapter();
    const box = $("adapterSpecs");
    if (!ad) {
      box.innerHTML = `<span class="spec-link down">No network adapter detected</span>`;
      return;
    }
    const statusCls = ad.is_up ? "up" : "down";
    const statusTxt = ad.is_up ? (ad.speed_mbps ? `Link Up · ${ad.speed_mbps} Mbps` : "Link Up") : "Disconnected";
    const kind = ad.is_wifi ? "Wi-Fi" : ad.is_virtual ? "Virtual" : "Wired Ethernet";
    box.innerHTML = `
      <span class="spec-link ${statusCls}"><span class="spec-dot"></span>${esc(statusTxt)}</span>
      <span>${esc(kind)}</span>
      <span>IP: ${esc(ad.ip || "None")}</span>
      <span>MAC: ${esc(ad.mac || "—")}</span>
    `;
  }

  function renderDriverUI() {
    const np = appState.npcap;
    const isMac = Boolean(appState.appInfo.is_macos);
    const btn = $("btnDriverStatus");
    const txt = $("driverStatusText");
    txt.textContent = np.mode_label || "Standard Mode";
    btn.className = "mode-btn " + (np.ready ? "ok" : "warn");

    $("sbEngine").textContent = np.ready
      ? (isMac ? "Engine: libpcap Layer 2" : "Engine: Npcap Layer 2")
      : (np.restricted ? "Engine: Admin Required (L2)" : (isMac ? "Engine: Standard macOS" : "Engine: Standard Windows"));
    $("sbPriv").textContent = appState.appInfo.is_admin ? "Administrator" : "Standard User";
    $("sbVersion").textContent = `${appState.appInfo.name || "Max Ip Finder"} v${appState.appInfo.version || "1.2.0"}`;
    if (appState.ouiCount) $("sbOui").textContent = `OUI DB: ${appState.ouiCount} prefixes`;

    const summary = $("driverSummaryBox");
    summary.className = "driver-summary " + (np.ready ? "ok" : "warn");
    summary.innerHTML = isMac
      ? `<strong>${esc(np.mode_label)}</strong><br/>${esc(np.detail || "")}<br/><span class="muted">Privilege: ${appState.appInfo.is_admin ? "Administrator (root)" : "Standard User"} · Backend: macOS built-in libpcap · Capture interfaces: ${np.physical_count ?? 0}</span>`
      : `<strong>${esc(np.mode_label)}</strong><br/>${esc(np.detail || "")}<br/><span class="muted">Privilege: ${appState.appInfo.is_admin ? "Administrator" : "Standard User"} · Npcap installed: ${np.installed ? "Yes" : "No"} · Capture adapters: ${np.physical_count ?? 0}</span>`;

    $("driverColHeader").innerHTML = isMac
      ? `Layer 2 Mode<br/><small>(Admin / ChmodBPF)</small>`
      : `Layer 2 Mode<br/><small>(With Npcap)</small>`;
    $("driverNoteText").innerHTML = isMac
      ? `macOS already includes <strong>libpcap</strong> — no Npcap install is needed. For cross-subnet scanning or PROFINET DCP, either click <strong>Restart as Administrator</strong> (uses macOS password/Touch ID prompt) or install Wireshark's <code>ChmodBPF</code> helper.`
      : `Npcap is third-party software whose free license does not allow bundling inside other installers. If you need cross-subnet scanning on a laptop, install Npcap from <strong>npcap.com</strong> with <em>"Install Npcap in WinPcap API-compatible Mode"</em> enabled.`;

    $("btnOpenNpcapSite").classList.toggle("hidden", isMac);
    $("btnRelaunchAdmin").classList.toggle("hidden", !np.restricted || appState.appInfo.is_admin);
  }

  function renderNoticeBar(conflicts) {
    const bar = $("noticeBar");
    const content = $("noticeContent");
    const actions = $("noticeActions");

    if (conflicts.length > 0) {
      const sample = conflicts[0];
      const sub = sample.subnet || {};
      bar.className = "notice-bar alert";
      content.innerHTML = `<strong>Subnet conflict:</strong> <code>${esc(sample.ip)}</code>${conflicts.length > 1 ? ` (+${conflicts.length - 1} more)` : ""} overlaps active adapter <strong>${esc(sub.conflict_adapter)}</strong> (<code>${esc(sub.conflict_ip)}</code>). Disable ${esc(sub.conflict_adapter)} before connecting over Ethernet.`;
      actions.innerHTML = "";
      return;
    }

    if (appState.notice) {
      bar.className = "notice-bar info";
      content.textContent = appState.notice;
      actions.innerHTML = !appState.npcap.ready
        ? `<button class="btn btn-surface btn-sm" type="button" id="btnNoticeDriver">Details</button>`
        : "";
      const b = $("btnNoticeDriver");
      if (b) b.addEventListener("click", openDriverModal);
      return;
    }

    if (appState.npcap.restricted) {
      bar.className = "notice-bar";
      const isMac = Boolean(appState.appInfo.is_macos);
      content.innerHTML = isMac
        ? `<strong>Cross-subnet Layer 2 needs Administrator rights.</strong> macOS built-in libpcap requires root (or ChmodBPF). Same-subnet discovery works right now.`
        : `<strong>Cross-subnet Layer 2 needs Administrator rights.</strong> Npcap is installed with Admin-only access. Same-subnet discovery works right now.`;
      actions.innerHTML = `<button class="btn btn-accent btn-sm" type="button" id="btnNoticeAdmin">Restart as Admin</button><button class="btn btn-quiet btn-sm" type="button" id="btnNoticeInfo">Info</button>`;
      $("btnNoticeAdmin").addEventListener("click", relaunchAdmin);
      $("btnNoticeInfo").addEventListener("click", openDriverModal);
      return;
    }

    bar.className = "notice-bar hidden";
    content.innerHTML = "";
    actions.innerHTML = "";
  }

  async function loadAppInfoAndRefMeta() {
    try {
      const [infoRes, refRes] = await Promise.all([fetch("/api/app-info"), fetch("/api/reference")]);
      appState.appInfo = await infoRes.json();
      const refData = await refRes.json();
      appState.referenceDefaults = refData.factory_defaults || [];
      appState.ouiCount = refData.oui_count || 0;
      appState.referenceLoaded = true;
      const portCount = (refData.ports || []).length;
      $("refSubtitle").textContent = `${appState.ouiCount} verified OUIs · ${portCount} TCP probe ports · Click any IP to copy`;
      const dpc = $("driverPortCount");
      if (dpc && portCount) dpc.textContent = String(portCount);
      renderDriverUI();
    } catch {
      // Non-fatal during initial boot
    }
  }

  async function loadAdapters() {
    try {
      const res = await fetch("/api/adapters");
      const data = await res.json();
      appState.npcap = data.npcap || appState.npcap;
      appState.adapters = data.adapters || [];

      const sel = $("adapterSelect");
      const prev = sel.value;
      sel.innerHTML = "";
      for (const ad of appState.adapters) {
        const opt = document.createElement("option");
        opt.value = ad.id;
        const link = ad.is_up ? "UP" : "DOWN";
        const kind = ad.is_wifi ? "Wi-Fi" : ad.is_virtual ? "Virtual" : "Ethernet";
        const ipTxt = ad.ip ? ` · ${ad.ip}` : " · No IP";
        opt.textContent = `[${link}] ${ad.name} (${kind}) — ${ad.description}${ipTxt}`;
        sel.appendChild(opt);
      }
      if (prev && appState.adapters.some((a) => a.id === prev)) {
        sel.value = prev;
      }
      renderAdapterSpecs();
      renderDriverUI();
      renderNoticeBar(appState.devices.filter((d) => (d.subnet || {}).status === "conflict"));
    } catch {
      showToast("Failed to list network adapters");
    }
  }

  function updateControls(busy) {
    ["btnQuick", "btnFull192", "btnWatch", "btnCustomToggle", "btnCustomStart", "adapterSelect", "btnVerifyAll"].forEach((id) => {
      $(id).disabled = busy;
    });
    $("btnStop").classList.toggle("hidden", !busy);
  }

  function matchesSearch(dev) {
    const q = appState.search.trim().toLowerCase();
    if (!q) return true;
    const hay = [
      dev.ip,
      dev.mac,
      dev.mac_type,
      dev.vendor,
      dev.manufacturer,
      dev.model_name,
      dev.friendly_name,
      dev.station_name,
      dev.product_name,
      dev.device_type,
      dev.hostname,
      dev.netbios_name,
      dev.workgroup,
      dev.mdns_name,
      dev.http_title,
      dev.server_banner,
      dev.ssh_banner,
      dev.os_hint,
      (dev.roles || []).join(" "),
      dev.ams_net_id,
      dev.note,
      (dev.sources || []).join(" "),
      (dev.port_labels || []).map((p) => `${p.port} ${p.label}`).join(" "),
    ].join(" ").toLowerCase();
    return hay.includes(q);
  }

  function ipToNum(ip) {
    if (!ip) return 0xffffffff;
    const parts = ip.split(".").map((n) => parseInt(n, 10));
    if (parts.length !== 4 || parts.some(Number.isNaN)) return 0xfffffffe;
    return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
  }

  function sortDevices(list) {
    const dir = appState.sortDir;
    const key = appState.sortBy;
    return [...list].sort((a, b) => {
      if (key === "ip") return (ipToNum(a.ip) - ipToNum(b.ip)) * dir || String(a.mac || "").localeCompare(String(b.mac || ""));
      if (key === "ping") {
        const pa = a.ping_ms === null || a.ping_ms === undefined ? 999999 : a.ping_ms;
        const pb = b.ping_ms === null || b.ping_ms === undefined ? 999999 : b.ping_ms;
        return (pa - pb) * dir || (ipToNum(a.ip) - ipToNum(b.ip));
      }
      if (key === "status") {
        const rank = { conflict: 0, no_pc_ip: 1, different_subnet: 2, ready: 3, no_ip: 4 };
        const sa = rank[(a.subnet || {}).status] ?? 5;
        const sb = rank[(b.subnet || {}).status] ?? 5;
        return (sa - sb) * dir || (ipToNum(a.ip) - ipToNum(b.ip));
      }
      const va = String(a[key] || "").toLowerCase();
      const vb = String(b[key] || "").toLowerCase();
      if (va < vb) return -1 * dir;
      if (va > vb) return 1 * dir;
      return ipToNum(a.ip) - ipToNum(b.ip);
    });
  }

  function subnetPill(dev) {
    if (!dev.ip) return `<span class="sub-pill sub-no_ip">No IP</span>`;
    const sub = dev.subnet || {};
    if (sub.status === "conflict") {
      return `<span class="sub-pill sub-conflict" title="Overlaps ${esc(sub.conflict_adapter)} (${esc(sub.conflict_ip)})">Conflict · ${esc(sub.conflict_adapter)}</span>`;
    }
    if (sub.status === "ready") return `<span class="sub-pill sub-ready">Same Subnet</span>`;
    if (sub.status === "no_pc_ip") return `<span class="sub-pill sub-no_pc_ip">PC No IP</span>`;
    return `<span class="sub-pill sub-different_subnet">Diff Subnet</span>`;
  }

  function updateSortIndicators() {
    document.querySelectorAll("#devicesTable th[data-sort]").forEach((th) => {
      const ind = th.querySelector(".sort-ind");
      if (!ind) return;
      ind.textContent = th.dataset.sort === appState.sortBy ? (appState.sortDir === 1 ? "▲" : "▼") : "";
    });
  }

  function rowHtml(d) {
    const ipDisp = d.ip || "—";
    const macDisp = d.mac || "—";
    const roleBadges = (d.roles || []).map((r) => `<span class="role-badge role-${esc(r.toLowerCase())}">${esc(r)}</span>`).join("");
    const primaryCandidates = [
      d.friendly_name || d.station_name || d.product_name,
      d.hostname || d.netbios_name || d.mdns_name,
      d.http_title,
    ].filter(Boolean);
    const mainDetail = primaryCandidates[0] || (d.sources || []).slice(0, 2).join(", ");
    const subParts = [];
    if (d.model_name && d.model_name !== mainDetail) subParts.push(d.model_name);
    if (d.device_type && d.device_type !== mainDetail) subParts.push(d.device_type);
    if (d.hostname && d.hostname !== mainDetail) subParts.push(d.hostname);
    if (d.workgroup) subParts.push(`WG ${d.workgroup}`);
    if (d.ams_net_id) subParts.push(`AMS ${d.ams_net_id}`);
    if (d.http_title && d.http_title !== mainDetail) subParts.push(`"${d.http_title.slice(0, 38)}"`);
    if (d.os_hint) subParts.push(d.os_hint.split(" / ")[0]);
    if (!subParts.length && d.mac_type && d.mac_type.startsWith("Private")) {
      subParts.push("iOS / Android / Win privacy MAC");
    }
    if (d.note) subParts.push(d.note);
    const subDetail = subParts.slice(0, 3).join(" · ");

    const vendorDisp = d.vendor || "Unknown";
    const macTag = (d.mac_type && d.mac_type.startsWith("Private") && vendorDisp !== "Randomized / Private MAC")
      ? `<div class="vendor-sub">Private MAC</div>`
      : (d.manufacturer && d.manufacturer !== vendorDisp ? `<div class="vendor-sub">${esc(d.manufacturer)}</div>` : "");

    const portsHtml = (d.port_labels && d.port_labels.length)
      ? d.port_labels.slice(0, 3).map((p) => `<span class="ptag ${p.category !== "Device" ? "ind" : ""}">${esc(p.port)} ${esc(p.label.split(" ")[0])}</span>`).join("") +
        (d.port_labels.length > 3 ? `<span class="ptag src">+${d.port_labels.length - 3}</span>` : "")
      : (d.sources || []).slice(0, 2).map((s) => `<span class="ptag src">${esc(s)}</span>`).join("");

    const verifying = appState.verifyingKey === d.key;
    const pingTxt = d.ping_ms === null || d.ping_ms === undefined
      ? `<span class="ping-val ping-none">—</span>`
      : `<span class="ping-val ${d.ping_ms <= 5 ? "ping-fast" : ""}" title="${d.ttl ? `TTL ${esc(d.ttl)}${d.os_hint ? ` · ${esc(d.os_hint)}` : ""}` : ""}">${esc(d.ping_ms)} ms</span>`;

    return `
      <td class="col-ip">
        <div class="cell-copy">
          <span class="ip-val ${d.ip ? "" : "ip-none"}">${esc(ipDisp)}</span>
          ${d.ip ? `<button class="copy-ico" type="button" data-copy="${esc(d.ip)}" data-label="IP" title="Copy IP">${COPY_SVG}</button>` : ""}
        </div>
        ${roleBadges ? `<div class="role-row">${roleBadges}</div>` : ""}
      </td>
      <td class="col-mac">
        <div class="cell-copy">
          <span class="mac-val">${esc(macDisp)}</span>
          ${d.mac ? `<button class="copy-ico" type="button" data-copy="${esc(d.mac)}" data-label="MAC" title="Copy MAC">${COPY_SVG}</button>` : ""}
        </div>
      </td>
      <td class="col-vendor ${d.is_industrial_oui ? "vendor-known" : "vendor-unk"}">${esc(vendorDisp)}${macTag}</td>
      <td class="col-details">
        <div class="detail-primary">${esc(mainDetail)}${d.note ? `<span class="note-pip" title="${esc(d.note)}">●</span>` : ""}</div>
        ${subDetail ? `<div class="detail-secondary">${esc(subDetail)}</div>` : ""}
      </td>
      <td class="col-ports"><div class="port-wrap">${portsHtml}</div></td>
      <td class="col-ping">${pingTxt}</td>
      <td class="col-subnet">${subnetPill(d)}</td>
      <td class="col-act">
        <button class="btn btn-surface btn-sm" type="button" data-verify="${esc(d.key)}" ${verifying || !d.ip || appState.running ? "disabled" : ""}>
          ${verifying ? "…" : (d.verified_at ? "Re-scan" : "Verify")}
        </button>
      </td>
    `;
  }

  function rowSignature(d) {
    return [
      d.ip, d.mac, d.mac_type, d.vendor, d.manufacturer, d.model_name, d.friendly_name,
      d.category, d.station_name, d.product_name, d.device_type,
      d.hostname, d.netbios_name, d.workgroup, d.mdns_name,
      d.http_title, d.server_banner, d.ssh_banner, d.ttl, d.os_hint,
      (d.roles || []).join(","),
      d.ams_net_id, d.note, d.ping_ms, d.verified_at,
      (d.open_ports || []).join(","),
      (d.sources || []).join(","),
      (d.subnet || {}).status,
      (d.subnet || {}).conflict_adapter,
      appState.verifyingKey === d.key ? "1" : "0",
      appState.running ? "R" : "I",
    ].join("|");
  }

  function renderCountsAndTable() {
    const devs = appState.devices;
    const conflicts = devs.filter((d) => (d.subnet || {}).status === "conflict");
    const verifiedCount = devs.filter((d) => d.verified_at).length;

    const filtered = sortDevices(devs.filter(matchesSearch));
    const countText = appState.search.trim()
      ? `${filtered.length} of ${devs.length}`
      : `${devs.length} found`;
    $("deviceCountBadge").textContent = countText;
    $("sbCounts").textContent = `${devs.length} device${devs.length === 1 ? "" : "s"} · ${verifiedCount} verified`;

    renderNoticeBar(conflicts);
    updateSortIndicators();

    const tbody = $("devicesBody");

    if (filtered.length === 0) {
      tbody.innerHTML = "";
      $("emptyState").classList.remove("hidden");
      if (devs.length > 0) {
        $("emptyTitle").textContent = "No matching devices";
        $("emptyDesc").textContent = "Clear or adjust the search box to show all discovered IPs.";
      } else {
        $("emptyTitle").textContent = "No devices listed";
        $("emptyDesc").innerHTML = "Select the Ethernet interface connected to your control panel and click <strong>Quick Find</strong>. Click any discovered row to inspect ports, vendor details, and PC IP commands.";
      }
      return;
    }

    $("emptyState").classList.add("hidden");

    // Keyed DOM reconciliation to prevent hover/scroll jitter during live scans
    const existing = new Map();
    Array.from(tbody.children).forEach((tr) => existing.set(tr.dataset.key, tr));
    const desiredKeys = new Set(filtered.map((d) => d.key));

    for (const [k, tr] of existing) {
      if (!desiredKeys.has(k)) tr.remove();
    }

    filtered.forEach((d, idx) => {
      let tr = existing.get(d.key);
      const sig = rowSignature(d);
      if (!tr) {
        tr = document.createElement("tr");
        tr.dataset.key = d.key;
        tr.dataset.sig = sig;
        tr.innerHTML = rowHtml(d);
      } else if (tr.dataset.sig !== sig) {
        tr.dataset.sig = sig;
        tr.innerHTML = rowHtml(d);
      }
      tr.classList.toggle("selected", appState.selectedKey === d.key);
      const currentAt = tbody.children[idx];
      if (currentAt !== tr) {
        tbody.insertBefore(tr, currentAt || null);
      }
    });
  }

  function buildAdapterCommands(dev) {
    const ad = getSelectedAdapter();
    const isMac = Boolean(appState.appInfo.is_macos);
    const adName = ad ? ad.name : (isMac ? "en0" : "Ethernet");
    const serviceName = ad ? (ad.service_name || ad.description || ad.name) : "Ethernet";
    const sub = dev.subnet || {};
    const suggestIp = sub.suggested_pc_ip || "192.168.1.100";
    const suggestMask = sub.suggested_mask || "255.255.255.0";
    const prefixLen = sub.suggested_prefixlen || (suggestMask === "255.255.0.0" ? 16 : 24);

    $("cmdModeTabs").classList.toggle("hidden", isMac);
    if (isMac) {
      $("setCmdLabel").textContent = "Assign Static IP (macOS Terminal)";
      $("dhcpCmdLabel").textContent = "Restore DHCP (macOS Terminal)";
      if (!dev.ip) {
        return {
          hint: "This device has no IPv4 address assigned yet. Use vendor commissioning software to assign one.",
          setCmd: "# Waiting for device IP assignment",
          dhcpCmd: `sudo networksetup -setdhcp "${serviceName}"`,
        };
      }
      const hint = sub.same_subnet && sub.status !== "conflict"
        ? `Your interface <strong>${esc(serviceName)}</strong> (<code>${esc(adName)}</code>) is already on the same subnet as <code>${esc(dev.ip)}</code>.`
        : `Assign static IP <code>${esc(suggestIp)}</code> mask <code>${esc(suggestMask)}</code> on <strong>${esc(serviceName)}</strong>:`;
      return {
        hint,
        setCmd: `sudo networksetup -setmanual "${serviceName}" ${suggestIp} ${suggestMask}`,
        dhcpCmd: `sudo networksetup -setdhcp "${serviceName}"`,
      };
    }

    $("setCmdLabel").textContent = "Assign Static IP (run as Admin)";
    $("dhcpCmdLabel").textContent = "Restore DHCP (run as Admin)";
    if (!dev.ip) {
      return {
        hint: "This device has no IPv4 address assigned yet. Use vendor commissioning software (e.g. Proneta / TIA Portal for PROFINET DCP) to assign one.",
        setCmd: "# Waiting for device IP assignment",
        dhcpCmd: appState.cmdMode === "ps"
          ? `Set-NetIPInterface -InterfaceAlias "${adName}" -Dhcp Enabled`
          : `netsh interface ipv4 set address name="${adName}" dhcp`,
      };
    }

    const hint = sub.same_subnet && sub.status !== "conflict"
      ? `Your interface <strong>${esc(adName)}</strong> is already on the same subnet as <code>${esc(dev.ip)}</code>.`
      : `Assign static IP <code>${esc(suggestIp)}</code> mask <code>${esc(suggestMask)}</code> (no gateway) on <strong>${esc(adName)}</strong>:`;

    if (appState.cmdMode === "ps") {
      return {
        hint,
        setCmd: `Set-NetIPInterface -InterfaceAlias "${adName}" -Dhcp Disabled -ErrorAction SilentlyContinue; Get-NetIPAddress -InterfaceAlias "${adName}" -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false; New-NetIPAddress -InterfaceAlias "${adName}" -IPAddress ${suggestIp} -PrefixLength ${prefixLen}`,
        dhcpCmd: `Set-NetIPInterface -InterfaceAlias "${adName}" -Dhcp Enabled; Remove-NetRoute -InterfaceAlias "${adName}" -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -Confirm:$false -ErrorAction SilentlyContinue`,
      };
    }
    return {
      hint,
      setCmd: `netsh interface ipv4 set address name="${adName}" static ${suggestIp} ${suggestMask}`,
      dhcpCmd: `netsh interface ipv4 set address name="${adName}" dhcp`,
    };
  }

  function renderDrawer(force = false) {
    if (!appState.selectedKey) {
      $("deviceDrawer").classList.add("hidden");
      $("drawerBackdrop").classList.add("hidden");
      appState.drawerSig = "";
      return;
    }
    const dev = appState.devices.find((d) => d.key === appState.selectedKey);
    if (!dev) {
      appState.selectedKey = null;
      $("deviceDrawer").classList.add("hidden");
      $("drawerBackdrop").classList.add("hidden");
      appState.drawerSig = "";
      return;
    }

    $("drawerBackdrop").classList.remove("hidden");
    $("deviceDrawer").classList.remove("hidden");

    const sig = `${rowSignature(dev)}|${appState.cmdMode}|${$("adapterSelect").value}`;
    if (!force && sig === appState.drawerSig) return;
    appState.drawerSig = sig;

    $("drawerIp").textContent = dev.ip || "(No IP assigned)";
    $("drawerVendor").textContent = dev.vendor || "Unknown Vendor";

    $("drawerCopyIp").disabled = !dev.ip;
    $("drawerCopyMac").disabled = !dev.mac;
    $("drawerVerify").disabled = !dev.ip || appState.verifyingKey === dev.key || appState.running;
    $("drawerVerify").textContent = appState.verifyingKey === dev.key ? "Verifying…" : "Verify Ports";

    const openPorts = dev.open_ports || [];
    const hasHttp = openPorts.includes(80) || openPorts.includes(443) || openPorts.includes(8080) || openPorts.includes(8443);
    $("drawerOpenWeb").classList.toggle("hidden", !hasHttp || !dev.ip);

    const sub = dev.subnet || {};
    const cbox = $("drawerConflictBox");
    if (sub.status === "conflict") {
      cbox.innerHTML = `<strong>Overlaps ${esc(sub.conflict_adapter)}</strong> (<code>${esc(sub.conflict_ip)}</code>). Disable ${esc(sub.conflict_adapter)} while connecting directly over Ethernet.`;
      cbox.classList.remove("hidden");
    } else {
      cbox.classList.add("hidden");
    }

    const ttlText = dev.ttl ? `TTL ${dev.ttl}${dev.os_hint ? ` · ${dev.os_hint}` : ""}` : (dev.os_hint || "—");
    const rows = [
      ["MAC Address", dev.mac ? `<span class="mono">${esc(dev.mac)}</span>` : "—"],
      ["MAC Scope", esc(dev.mac_type || "—")],
      ["Network Role", (dev.roles || []).length ? esc(dev.roles.join(", ")) : "—"],
      ["Hostname", esc(dev.hostname || "—")],
      ["NetBIOS / WG", esc([dev.netbios_name, dev.workgroup].filter(Boolean).join(" / ") || "—")],
      ["mDNS Name", esc(dev.mdns_name || "—")],
      ["Station / Friendly", esc(dev.friendly_name || dev.station_name || dev.product_name || "—")],
      ["Manufacturer", esc(dev.manufacturer || dev.vendor || "—")],
      ["Model", esc(dev.model_name || "—")],
      ["Device Type", esc(dev.device_type || "—")],
      ["HTTP Title", esc(dev.http_title || "—")],
      ["Server Banner", dev.server_banner ? `<span class="mono">${esc(dev.server_banner)}</span>` : "—"],
      ["SSH Banner", dev.ssh_banner ? `<span class="mono">${esc(dev.ssh_banner)}</span>` : "—"],
      ["OS / Stack Hint", esc(ttlText)],
      ["Subnet Mask", dev.netmask ? `<span class="mono">${esc(dev.netmask)}</span>` : "—"],
      ["Gateway", dev.gateway ? `<span class="mono">${esc(dev.gateway)}</span>` : "—"],
      ["AMS Net ID", dev.ams_net_id ? `<span class="mono">${esc(dev.ams_net_id)}</span>` : "—"],
      ["Serial / Rev", esc([dev.serial, dev.revision ? `Rev ${dev.revision}` : ""].filter(Boolean).join(" · ") || "—")],
      ["Ping / RTT", dev.ping_ms !== null && dev.ping_ms !== undefined ? `<span class="mono">${esc(dev.ping_ms)} ms</span>` : "Not measured"],
      ["Discovery Via", esc((dev.sources || []).join(", ") || "—")],
      ["Seen", `<span class="mono">${esc(dev.first_seen || "—")} → ${esc(dev.last_seen || "—")}</span>`],
    ];
    $("drawerMeta").innerHTML = rows.filter(([k, v]) => v !== "—" || ["MAC Address", "MAC Scope", "Hostname", "Manufacturer", "OS / Stack Hint", "Ping / RTT", "Discovery Via", "Seen"].includes(k)).map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("");

    const portsEl = $("drawerPorts");
    if (dev.port_labels && dev.port_labels.length) {
      portsEl.innerHTML = dev.port_labels.map((p) => `<span class="ptag ${p.category !== "Device" ? "ind" : ""}">${esc(p.port)} — ${esc(p.label)}</span>`).join("");
    } else if (dev.verified_at) {
      portsEl.innerHTML = `<span class="micro-muted">No common industrial ports responded (verified ${esc(dev.verified_at)}).</span>`;
    } else {
      portsEl.innerHTML = `<span class="micro-muted">Click <strong>Verify Ports</strong> to probe industrial, camera, and web TCP ports.</span>`;
    }

    const cmds = buildAdapterCommands(dev);
    $("drawerConnectHint").innerHTML = cmds.hint;
    $("drawerSetCmd").textContent = cmds.setCmd;
    $("drawerDhcpCmd").textContent = cmds.dhcpCmd;

    document.querySelectorAll("#cmdModeTabs .seg-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.cmdmode === appState.cmdMode);
    });
    if (window.LiquidGlass && window.LiquidGlass.refreshSegments) {
      window.LiquidGlass.refreshSegments();
    }

    if (document.activeElement !== $("drawerNote")) {
      $("drawerNote").value = dev.note || "";
    }
    $("noteSaved").textContent = dev.note ? "Saved" : "";
  }

  async function pollState() {
    try {
      const res = await fetch("/api/state");
      const data = await res.json();
      appState.devices = data.devices || [];
      appState.verifyingKey = data.verifying_key || "";
      appState.verifyingAll = Boolean(data.verifying_all);
      appState.running = Boolean(data.running);
      appState.notice = data.notice || "";

      const busy = appState.running || appState.verifyingAll;
      $("phaseText").textContent = data.error ? `Error: ${data.error}` : (data.phase || "Ready");
      $("targetText").textContent = data.current_target || "";
      $("elapsedText").textContent = `${(data.elapsed_sec ?? 0).toFixed(1)}s`;
      $("pktText").textContent = `TX ${data.packets_sent ?? 0} · RX ${data.packets_recv ?? 0}`;
      $("progressBar").style.width = `${Math.max(0, Math.min(100, data.progress ?? 0))}%`;

      $("phaseDot").className = "phase-dot " + (data.error ? "err" : (busy ? "active" : "idle"));

      updateControls(busy);
      renderCountsAndTable();
      if (appState.selectedKey) renderDrawer();

      if (appState.wasBusy && !busy) {
        if (data.error) {
          showToast(`Error: ${data.error}`);
        } else if (data.phase && data.phase.startsWith("Verified")) {
          showToast(data.phase);
        } else {
          showToast(`Scan finished — ${appState.devices.length} device(s) found`);
        }
      }
      appState.wasBusy = busy;

      if (busy || appState.verifyingKey) {
        clearTimeout(appState.pollTimer);
        appState.pollTimer = setTimeout(pollState, 300);
      }
    } catch {
      clearTimeout(appState.pollTimer);
      appState.pollTimer = setTimeout(pollState, 1200);
    }
  }

  async function startScan(mode) {
    const adapter = getSelectedAdapter();
    if (!adapter) {
      showToast("No network interface available.");
      return;
    }
    const body = { adapter_id: adapter.id, mode };
    if (mode === "custom") {
      body.custom_range = $("customRangeInput").value.trim();
      if (!body.custom_range) {
        showToast("Enter a CIDR block or IP range first.");
        $("customRangeInput").focus();
        return;
      }
    }
    try {
      const res = await fetch("/api/scan/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showToast(data.error || "Could not start scan");
        return;
      }
      appState.wasBusy = true;
      updateControls(true);
      pollState();
    } catch {
      showToast("Could not reach scanner engine.");
    }
  }

  async function stopActive() {
    await fetch("/api/scan/stop", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    pollState();
  }

  async function verifyOne(key) {
    const adapter = getSelectedAdapter();
    appState.verifyingKey = key;
    renderCountsAndTable();
    if (appState.selectedKey === key) renderDrawer(true);
    try {
      const res = await fetch("/api/devices/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ key, adapter_id: adapter ? adapter.id : "" }),
      });
      const data = await res.json();
      if (!data.ok) {
        showToast(data.error || "Verification failed");
      } else {
        const count = (data.device.open_ports || []).length;
        // If fallback merged IP: key into MAC key, follow selection smoothly
        if (appState.selectedKey === key && data.device.key && data.device.key !== key) {
          appState.selectedKey = data.device.key;
        }
        showToast(`Verified ${data.device.ip}: ${count} open port(s)`);
      }
    } finally {
      appState.verifyingKey = "";
      await pollState();
    }
  }

  async function verifyAll() {
    const adapter = getSelectedAdapter();
    const res = await fetch("/api/devices/verify-all", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ adapter_id: adapter ? adapter.id : "" }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showToast(data.error || "Cannot start verification");
      return;
    }
    appState.wasBusy = true;
    pollState();
  }

  async function doExport(kind) {
    if (!appState.devices.length) {
      showToast("No devices to export yet.");
      return;
    }
    if (window.pywebview && window.pywebview.api && window.pywebview.api.save_export) {
      try {
        const res = await window.pywebview.api.save_export(kind);
        if (res && res.ok) {
          showToast(`Saved ${kind.toUpperCase()} file`);
        } else if (res && res.cancelled) {
          return;
        } else {
          showToast((res && res.error) || "Export failed");
        }
        return;
      } catch {
        // Fallback to browser download
      }
    }
    window.location.href = kind === "json" ? "/api/export/json" : "/api/export/csv";
    showToast(`Exported ${kind.toUpperCase()}`);
  }

  async function relaunchAdmin() {
    try {
      const res = await fetch("/api/relaunch-admin", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      const data = await res.json();
      if (!data.ok) showToast(data.error || "Could not restart as Administrator");
    } catch {
      showToast("Could not restart as Administrator");
    }
  }

  function openDriverModal() {
    renderDriverUI();
    $("driverBackdrop").classList.remove("hidden");
    $("driverModal").classList.remove("hidden");
  }

  function closeModals() {
    $("refBackdrop").classList.add("hidden");
    $("refModal").classList.add("hidden");
    $("driverBackdrop").classList.add("hidden");
    $("driverModal").classList.add("hidden");
  }

  async function openReference() {
    $("refBackdrop").classList.remove("hidden");
    $("refModal").classList.remove("hidden");
    if (!appState.referenceLoaded) {
      await loadAppInfoAndRefMeta();
    }
    renderReference();
    $("refSearch").focus();
  }

  function renderReference() {
    const q = $("refSearch").value.trim().toLowerCase();
    const rows = appState.referenceDefaults.filter((r) => {
      if (!q) return true;
      return `${r.brand} ${r.models} ${r.ip} ${r.protocols}`.toLowerCase().includes(q);
    });
    $("refBody").innerHTML = rows.map((r) => {
      const firstIp = (r.ip.match(/\d+\.\d+\.\d+\.\d+/) || [""])[0];
      const ipCell = firstIp
        ? `<button type="button" class="ref-ip-btn" data-copy-ref="${esc(firstIp)}" title="Copy ${esc(firstIp)}">${esc(r.ip)}</button>`
        : `<span class="mono">${esc(r.ip)}</span>`;
      return `
        <tr>
          <td><strong>${esc(r.brand)}</strong></td>
          <td>${esc(r.models)}</td>
          <td>${ipCell}</td>
          <td class="mono muted">${esc(r.mask)}</td>
          <td>${esc(r.protocols)}</td>
        </tr>
      `;
    }).join("");
  }

  function applyTheme(theme) {
    const t = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    localStorage.setItem("max_ip_finder_theme", t);
    $("iconSun").classList.toggle("hidden", t === "light");
    $("iconMoon").classList.toggle("hidden", t === "dark");
  }

  function bindEvents() {
    $("btnRefreshAdapters").addEventListener("click", loadAdapters);
    $("adapterSelect").addEventListener("change", () => {
      renderAdapterSpecs();
      renderDrawer(true);
    });

    $("btnQuick").addEventListener("click", () => startScan("quick"));
    $("btnFull192").addEventListener("click", () => startScan("full192"));
    $("btnWatch").addEventListener("click", () => startScan("watch"));
    $("btnCustomToggle").addEventListener("click", () => {
      $("customBar").classList.toggle("hidden");
      if (!$("customBar").classList.contains("hidden")) $("customRangeInput").focus();
    });
    $("btnCustomClose").addEventListener("click", () => $("customBar").classList.add("hidden"));
    $("btnCustomStart").addEventListener("click", () => startScan("custom"));
    $("customRangeInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") startScan("custom");
    });
    $("btnStop").addEventListener("click", stopActive);

    $("searchInput").addEventListener("input", (e) => {
      appState.search = e.target.value;
      $("btnClearSearch").classList.toggle("hidden", !appState.search);
      renderCountsAndTable();
    });
    $("btnClearSearch").addEventListener("click", () => {
      appState.search = "";
      $("searchInput").value = "";
      $("btnClearSearch").classList.add("hidden");
      renderCountsAndTable();
      $("searchInput").focus();
    });

    document.querySelectorAll("#devicesTable th[data-sort]").forEach((th) => {
      th.addEventListener("click", () => {
        const col = th.dataset.sort;
        if (appState.sortBy === col) appState.sortDir *= -1;
        else { appState.sortBy = col; appState.sortDir = 1; }
        renderCountsAndTable();
      });
    });

    $("devicesBody").addEventListener("click", (e) => {
      const copyBtn = e.target.closest("[data-copy]");
      if (copyBtn) {
        e.stopPropagation();
        copyText(copyBtn.dataset.copy, copyBtn.dataset.label || "value", copyBtn);
        return;
      }
      const verBtn = e.target.closest("[data-verify]");
      if (verBtn) {
        e.stopPropagation();
        verifyOne(verBtn.dataset.verify);
        return;
      }
      const row = e.target.closest("tr[data-key]");
      if (row) {
        appState.selectedKey = row.dataset.key;
        renderCountsAndTable();
        renderDrawer(true);
      }
    });

    $("btnCloseDrawer").addEventListener("click", () => { appState.selectedKey = null; renderCountsAndTable(); renderDrawer(); });
    $("drawerBackdrop").addEventListener("click", () => { appState.selectedKey = null; renderCountsAndTable(); renderDrawer(); });

    $("drawerCopyIp").addEventListener("click", () => {
      const d = appState.devices.find((x) => x.key === appState.selectedKey);
      if (d && d.ip) copyText(d.ip, "IP");
    });
    $("drawerCopyMac").addEventListener("click", () => {
      const d = appState.devices.find((x) => x.key === appState.selectedKey);
      if (d && d.mac) copyText(d.mac, "MAC");
    });
    $("drawerVerify").addEventListener("click", () => {
      if (appState.selectedKey) verifyOne(appState.selectedKey);
    });
    $("drawerOpenWeb").addEventListener("click", async () => {
      const d = appState.devices.find((x) => x.key === appState.selectedKey);
      if (!d || !d.ip) return;
      const ports = d.open_ports || [];
      let url = `http://${d.ip}/`;
      if (ports.includes(80)) url = `http://${d.ip}/`;
      else if (ports.includes(443)) url = `https://${d.ip}/`;
      else if (ports.includes(8080)) url = `http://${d.ip}:8080/`;
      else if (ports.includes(8443)) url = `https://${d.ip}:8443/`;
      await fetch("/api/open-url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
    });

    $("cmdModeTabs").addEventListener("click", (e) => {
      const btn = e.target.closest(".seg-btn");
      if (!btn) return;
      appState.cmdMode = btn.dataset.cmdmode;
      renderDrawer(true);
    });

    $("btnCopySetCmd").addEventListener("click", () => copyText($("drawerSetCmd").textContent, "command"));
    $("btnCopyDhcpCmd").addEventListener("click", () => copyText($("drawerDhcpCmd").textContent, "command"));

    $("btnSaveNote").addEventListener("click", async () => {
      if (!appState.selectedKey) return;
      const note = $("drawerNote").value;
      await fetch("/api/devices/note", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ key: appState.selectedKey, note }),
      });
      const dev = appState.devices.find((x) => x.key === appState.selectedKey);
      if (dev) dev.note = note.trim();
      $("noteSaved").textContent = dev && dev.note ? "Saved ✓" : "Cleared";
      renderCountsAndTable();
    });

    $("btnVerifyAll").addEventListener("click", verifyAll);
    $("btnExportCsv").addEventListener("click", () => doExport("csv"));
    $("btnExportJson").addEventListener("click", () => doExport("json"));
    $("btnClear").addEventListener("click", async () => {
      await fetch("/api/devices/clear", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      appState.selectedKey = null;
      renderDrawer();
      pollState();
      showToast("Cleared device list");
    });

    $("btnDriverStatus").addEventListener("click", openDriverModal);
    $("btnCloseDriver").addEventListener("click", closeModals);
    $("btnDriverDone").addEventListener("click", closeModals);
    $("driverBackdrop").addEventListener("click", closeModals);
    $("btnRelaunchAdmin").addEventListener("click", relaunchAdmin);
    $("btnOpenNpcapSite").addEventListener("click", () => {
      fetch("/api/open-url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://npcap.com/" }),
      });
    });

    $("btnDataFolder").addEventListener("click", async () => {
      if (window.pywebview && window.pywebview.api && window.pywebview.api.open_data_folder) {
        await window.pywebview.api.open_data_folder();
      } else {
        await fetch("/api/open-data-folder", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      }
    });

    $("btnReference").addEventListener("click", openReference);
    $("btnCloseRef").addEventListener("click", closeModals);
    $("refBackdrop").addEventListener("click", closeModals);
    $("refSearch").addEventListener("input", renderReference);
    $("refBody").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-copy-ref]");
      if (btn) copyText(btn.dataset.copyRef, "default IP");
    });

    $("btnTheme").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      applyTheme(cur === "dark" ? "light" : "dark");
    });

    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
        e.preventDefault();
        $("searchInput").focus();
        $("searchInput").select();
        return;
      }
      if (e.key === "F1") {
        e.preventDefault();
        openReference();
        return;
      }
      if (e.key === "Escape") {
        const hasModal = !$("refModal").classList.contains("hidden") || !$("driverModal").classList.contains("hidden");
        if (hasModal) {
          closeModals();
        } else if (appState.selectedKey) {
          appState.selectedKey = null;
          renderCountsAndTable();
          renderDrawer();
        }
        return;
      }
      if ((e.key === "ArrowDown" || e.key === "ArrowUp") && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) {
        const visibleRows = Array.from(document.querySelectorAll("#devicesBody tr[data-key]"));
        if (!visibleRows.length) return;
        e.preventDefault();
        const curIdx = visibleRows.findIndex((r) => r.dataset.key === appState.selectedKey);
        const nextIdx = e.key === "ArrowDown"
          ? Math.min(visibleRows.length - 1, curIdx + 1)
          : Math.max(0, curIdx <= 0 ? 0 : curIdx - 1);
        appState.selectedKey = visibleRows[nextIdx].dataset.key;
        renderCountsAndTable();
        visibleRows[nextIdx].scrollIntoView({ block: "nearest" });
        if (!$("deviceDrawer").classList.contains("hidden")) renderDrawer(true);
      }
    });
  }

  // Boot
  applyTheme(localStorage.getItem("max_ip_finder_theme") || "dark");
  bindEvents();
  Promise.all([loadAppInfoAndRefMeta(), loadAdapters()]).then(pollState);
})();
