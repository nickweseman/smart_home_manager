(() => {
  "use strict";

  const state = {
    data: null,
    activeTab: "groups",
    deviceFilter: "with_ip",
    deviceSearch: "",
    modalOpen: false,
  };

  const DAY_LABELS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

  function esc(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg, isError = false) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.className = "toast" + (isError ? " error" : "");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add("hidden"), 3500);
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      cache: "no-store",
      redirect: "manual",
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    // Reload the PWA if an upstream auth proxy (e.g. Cloudflare Access) redirects an expired session
    if (res.type === "opaqueredirect") {
      window.location.reload();
      throw new Error("Session expired — reloading to sign in…");
    }
    const contentType = res.headers.get("content-type") || "";
    if (contentType.includes("text/html")) {
      window.location.reload();
      throw new Error("Session expired — reloading to sign in…");
    }
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body && body.detail) detail = body.detail;
      } catch (_) {}
      throw new Error(detail);
    }
    return res.json();
  }

  function formatEndsAt(iso) {
    if (!iso) return "";
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return "";
    const diffMin = Math.max(1, Math.round((dt.getTime() - Date.now()) / 60000));
    const timeStr = dt.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
    if (diffMin < 120) return `until ${timeStr} (${diffMin}m)`;
    return `until ${timeStr}`;
  }

  function formatPendingRule(rule) {
    if (!rule || !rule.starts_at) return "";
    const start = new Date(rule.starts_at);
    if (Number.isNaN(start.getTime())) return "";
    const startStr = start.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
    const verb = rule.action === "block" ? "Pause" : "Allow";
    if (rule.ends_at) {
      const end = new Date(rule.ends_at);
      if (!Number.isNaN(end.getTime())) {
        const endStr = end.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
        return `${verb} ${startStr} – ${endStr}`;
      }
    }
    return `${verb} at ${startStr}`;
  }

  function formatDaysMask(mask) {
    if (mask === 127) return "Every day";
    if (mask === 31) return "Mon–Fri";
    if (mask === 96) return "Sat–Sun";
    return DAY_LABELS.filter((_, i) => (mask & (1 << i)) !== 0).join(", ");
  }

  function openModal(title, htmlContent) {
    state.modalOpen = true;
    document.getElementById("modal-title").textContent = title;
    document.getElementById("modal-body").innerHTML = htmlContent;
    document.getElementById("modal-backdrop").classList.remove("hidden");
  }

  function closeModal() {
    state.modalOpen = false;
    document.getElementById("modal-backdrop").classList.add("hidden");
    document.getElementById("modal-body").innerHTML = "";
  }

  async function loadState(silent = false) {
    try {
      state.data = await api(`/api/state?_t=${Date.now()}`);
      render();
    } catch (err) {
      if (!silent) showToast(`Failed to load state: ${err.message}`, true);
    }
  }

  function render() {
    if (!state.data) return;
    renderHeader();
    renderGroups();
    renderFavorites();
    renderDevices();
    renderSchedules();
    renderActivity();
  }

  function renderHeader() {
    const enf = state.data.enforcer || {};
    const badge = document.getElementById("mode-badge");
    const count = enf.active_targets || 0;
    if (enf.mode === "live") {
      badge.className = "badge badge-live";
      badge.textContent = `LIVE ARP · ${count} paused`;
    } else {
      badge.className = "badge badge-dry";
      badge.textContent = `DRY-RUN · ${count} paused`;
    }
  }

  function renderGroups() {
    const container = document.getElementById("groups-list");
    const groups = state.data.groups || [];
    const devMap = new Map((state.data.devices || []).map((d) => [d.id, d]));
    if (!groups.length) {
      container.innerHTML = `<div class="empty">No groups yet. Tap <b>+ Group</b> to create one.</div>`;
      return;
    }

    container.innerHTML = groups
      .map((g) => {
        const isPaused = g.action === "block";
        const isAllowOverride = g.action === "allow";
        const ends = formatEndsAt(g.ends_at);
        const statusBadge = isPaused
          ? `<span class="badge badge-danger">Paused${ends ? " " + esc(ends) : ""}</span>`
          : isAllowOverride
          ? `<span class="badge badge-ok">Allowed override${ends ? " " + esc(ends) : ""}</span>`
          : `<span class="badge badge-ok">Active</span>`;

        const systemTag = g.is_system ? `<span class="badge badge-info">Built-in</span>` : "";
        const pendingBadge = g.pending_rule
          ? `<span class="badge badge-dry">${esc(formatPendingRule(g.pending_rule))}</span>`
          : "";

        let memberTags = "";
        if (!g.is_system && g.device_ids && g.device_ids.length) {
          const memberDevs = g.device_ids
            .map((id) => devMap.get(id))
            .filter(Boolean)
            .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
          memberTags = `<div class="card-tags">${memberDevs
            .map(
              (d) =>
                `<span class="badge ${d.blocked ? "badge-danger" : "badge-muted"}">${esc(d.name)}</span>`
            )
            .join("")}</div>`;
        }

        return `
          <div class="card ${isPaused ? "is-blocked" : ""}">
            <div class="card-top">
              <div>
                <div class="card-title-row">
                  <span class="card-title">${esc(g.name)}</span>
                  ${systemTag}
                  ${statusBadge}
                  ${pendingBadge}
                </div>
                <div class="card-meta">
                  ${g.member_count} device${g.member_count === 1 ? "" : "s"}
                  ${g.blocked_count ? ` · ${g.blocked_count} currently paused` : ""}
                  ${g.reason && g.action !== "none" ? ` · ${esc(g.reason)}` : ""}
                  ${(() => {
                    if (!isPaused) return "";
                    const leaking = (g.device_ids || [])
                      .map((id) => devMap.get(id))
                      .filter((d) => d && isLeakingPause(d)).length;
                    return leaking
                      ? `<br><span class="badge badge-danger">${leaking} not actually blocked</span> see Devices tab`
                      : "";
                  })()}
                </div>
              </div>
            </div>
            ${memberTags}
            <div class="card-actions">
              ${
                g.action === "block" && g.source === "group_manual"
                  ? `<button class="btn btn-sm btn-success-soft" data-group-action="clear" data-group-id="${g.id}" type="button">Unpause</button>`
                  : g.action === "block" && g.source === "group_schedule"
                  ? `<button class="btn btn-sm btn-success-soft" data-group-action="allow" data-group-id="${g.id}" type="button">Allow Override…</button>`
                  : `<button class="btn btn-sm btn-danger-soft" data-group-action="block" data-group-id="${g.id}" type="button">Pause…</button>`
              }
              ${
                g.action === "allow" && g.has_manual_override
                  ? `<button class="btn btn-sm btn-ghost" data-group-action="clear" data-group-id="${g.id}" type="button">End Override</button>`
                  : ""
              }
              ${
                g.pending_rule
                  ? `<button class="btn btn-sm btn-ghost" data-group-action="clear-pending" data-group-id="${g.id}" type="button">Cancel Scheduled</button>`
                  : ""
              }
              ${
                !g.is_system
                  ? `<button class="btn btn-sm btn-ghost" data-group-edit="${g.id}" type="button">Members</button>`
                  : ""
              }
            </div>
          </div>
        `;
      })
      .join("");
  }

  // Is a paused device really cut off? Mirrors Reconciler.enforcement_status() codes.
  const ENFORCEMENT_LABELS = {
    confirmed: ["badge-ok", "Blocking ✓", "Router confirms the block is in effect."],
    blocking: ["badge-ok", "Blocking", "Sending block packets; router has not confirmed yet."],
    waiting: ["badge-dry", "Not blocking yet", "Device is not answering on this IP. Blocking starts the moment it shows up."],
    no_ip: ["badge-danger", "Not blocking", "No IP address known for this device, so it cannot be blocked."],
    ip_conflict: ["badge-danger", "Not blocking", "Another device record claims the same IP, so blocking is skipped for safety."],
    dry_run: ["badge-dry", "Dry run", "Enforcer is in dry-run mode; nothing is actually blocked."],
    pending: ["badge-muted", "Applying…", "Waiting for the next reconcile pass."],
  };

  // True when a paused device looks online but the block is not in effect.
  function isLeakingPause(d) {
    if (!d.enforcement) return false;
    const code = d.enforcement.code;
    return code === "no_ip" || code === "ip_conflict" || (code === "waiting" && d.active);
  }

  function enforcementBadge(d) {
    if (!d.enforcement) return { badge: "", note: "" };
    if (d.enforcement.code === "waiting" && !d.active) {
      return {
        badge: `<span class="badge badge-muted">Waiting</span>`,
        note: "Offline: blocking starts the moment it comes online.",
      };
    }
    const [cls, label, note] = ENFORCEMENT_LABELS[d.enforcement.code] || [
      "badge-muted",
      d.enforcement.code,
      "",
    ];
    const ip = d.enforcement.ip ? ` (${d.enforcement.ip})` : "";
    return {
      badge: `<span class="badge ${cls}" title="${esc(note)}">${esc(label)}</span>`,
      note: `${esc(label)}${esc(ip)}: ${esc(note)}`,
    };
  }

  function renderDeviceCard(d, groupMap) {
    const enforcement = enforcementBadge(d);
    const dotClass = d.blocked ? "dot-blocked" : d.active ? "dot-online" : "dot-offline";
    const ends = formatEndsAt(d.ends_at);
    const stateBadge = d.protected
      ? `<span class="badge badge-info">Protected</span>`
      : d.blocked
      ? `<span class="badge badge-danger">Paused${ends ? " " + esc(ends) : ""}</span>`
      : d.source === "device_manual"
      ? `<span class="badge badge-ok">Allowed override${ends ? " " + esc(ends) : ""}</span>`
      : `<span class="badge badge-muted">${d.active ? "Online" : "Offline"}</span>`;
    const pendingBadge = d.pending_rule
      ? `<span class="badge badge-dry">${esc(formatPendingRule(d.pending_rule))}</span>`
      : "";

    const groupTags = d.group_ids
      .map((gid) => `<span class="badge badge-muted">${esc(groupMap.get(gid) || "#" + gid)}</span>`)
      .join("");
    const unassignedTag = d.unassigned ? `<span class="badge badge-dry">Unassigned</span>` : "";

    const groupsById = new Map((state.data.groups || []).map((g) => [g.id, g]));
    const systemBlocking = (state.data.groups || []).some(
      (g) => g.is_system && g.action === "block"
    );
    const blockedByAnyGroup =
      systemBlocking ||
      d.group_ids.some((gid) => {
        const g = groupsById.get(gid);
        return g && g.action === "block";
      });

    let deviceActionBtns = "";
    if (!d.protected) {
      if (!d.blocked) {
        deviceActionBtns += `<button class="btn btn-sm btn-danger-soft" data-device-action="block" data-device-id="${d.id}" type="button">Pause…</button>`;
        if (d.has_manual_override) {
          deviceActionBtns += `<button class="btn btn-sm btn-ghost" data-device-action="clear" data-device-id="${d.id}" type="button">${
            blockedByAnyGroup ? "Re-pause (Group)" : "Clear Override"
          }</button>`;
        }
      } else if (d.source === "device_manual" && !blockedByAnyGroup) {
        deviceActionBtns += `<button class="btn btn-sm btn-success-soft" data-device-action="clear" data-device-id="${d.id}" type="button">Unpause</button>`;
      } else {
        deviceActionBtns += `<button class="btn btn-sm btn-success-soft" data-device-action="allow" data-device-id="${d.id}" type="button">Allow…</button>`;
        if (d.has_manual_override) {
          deviceActionBtns += `<button class="btn btn-sm btn-ghost" data-device-action="clear" data-device-id="${d.id}" type="button">Clear Override</button>`;
        }
      }
      if (d.pending_rule) {
        deviceActionBtns += `<button class="btn btn-sm btn-ghost" data-device-action="clear-pending" data-device-id="${d.id}" type="button">Cancel Scheduled</button>`;
      }
    }

    return `
      <div class="card ${d.blocked ? "is-blocked" : ""}">
        <div class="card-top">
          <div>
            <div class="card-title-row">
              <span class="dot ${dotClass}"></span>
              <span class="card-title">${esc(d.name)}</span>
              ${stateBadge}
              ${pendingBadge}
              ${enforcement.badge}
            </div>
            <div class="card-meta">
              ${esc(d.last_ip || "No IP")} · ${esc(d.mac)}
              ${d.vendor ? ` · ${esc(d.vendor)}` : ""}
              ${d.connection_type ? ` · ${esc(d.connection_type)}` : ""}
              ${d.blocked || d.has_manual_override ? `<br>${esc(d.reason)}` : ""}
              ${enforcement.note ? `<br>${enforcement.note}` : ""}
            </div>
          </div>
          <button
            class="star-btn ${d.favorite ? "is-fav" : ""}"
            data-device-fav="${d.id}"
            data-fav="${d.favorite ? "1" : "0"}"
            title="${d.favorite ? "Remove from Favorites" : "Add to Favorites (Groups tab)"}"
            aria-label="${d.favorite ? "Remove from Favorites" : "Add to Favorites"}"
            type="button"
          >${d.favorite ? "★" : "☆"}</button>
        </div>
        ${
          groupTags || unassignedTag
            ? `<div class="card-tags">${groupTags}${unassignedTag}</div>`
            : ""
        }
        <div class="card-actions">
          ${deviceActionBtns}
          <button class="btn btn-sm btn-ghost" data-device-edit="${d.id}" type="button">Edit</button>
        </div>
      </div>
    `;
  }

  function renderFavorites() {
    const container = document.getElementById("favorites-list");
    const groupMap = new Map((state.data.groups || []).map((g) => [g.id, g.name]));
    const favorites = (state.data.devices || [])
      .filter((d) => d.favorite)
      .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));

    if (!favorites.length) {
      container.innerHTML = `<div class="empty">No favorite devices yet. Tap <b>Manage</b> above (or tap <b>☆</b> on any device) to pin devices here for quick individual pause &amp; allow overrides.</div>`;
      return;
    }

    container.innerHTML = favorites.map((d) => renderDeviceCard(d, groupMap)).join("");
  }

  function sortDevices(list) {
    return [...list].sort((a, b) => {
      const rank = (d) =>
        (d.blocked ? 0 : 16) +
        (d.favorite ? 0 : 8) +
        (d.active ? 0 : 4) +
        (d.last_ip ? 0 : 2);
      const diff = rank(a) - rank(b);
      if (diff !== 0) return diff;
      return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
    });
  }

  function renderDevices() {
    const container = document.getElementById("devices-list");
    const devices = state.data.devices || [];
    const groupMap = new Map((state.data.groups || []).map((g) => [g.id, g.name]));
    const q = state.deviceSearch.trim().toLowerCase();

    const filtered = sortDevices(
      devices.filter((d) => {
        if (state.deviceFilter === "with_ip" && !d.last_ip && !d.favorite && !d.blocked) return false;
        if (state.deviceFilter === "favorites" && !d.favorite) return false;
        if (state.deviceFilter === "blocked" && !d.blocked) return false;
        if (state.deviceFilter === "online" && !d.active) return false;
        if (state.deviceFilter === "unassigned" && !d.unassigned) return false;
        if (state.deviceFilter === "protected" && !d.protected) return false;
        if (q) {
          const hay = `${d.name} ${d.hostname} ${d.vendor || ""} ${d.last_ip} ${d.mac}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
    );

    if (!filtered.length) {
      container.innerHTML = `<div class="empty">No matching devices. Try <b>All</b> or tap <b>Scan</b>.</div>`;
      return;
    }

    container.innerHTML = filtered.map((d) => renderDeviceCard(d, groupMap)).join("");
  }

  function renderSchedules() {
    const container = document.getElementById("schedules-list");
    const schedules = state.data.schedules || [];
    if (!schedules.length) {
      container.innerHTML = `<div class="empty">No schedules yet. Tap <b>+ Schedule</b> for bedtime or homework rules.</div>`;
      return;
    }

    container.innerHTML = schedules
      .map(
        (s) => `
          <div class="card">
            <div class="card-top">
              <div>
                <div class="card-title-row">
                  <span class="card-title">${esc(s.name)}</span>
                  <span class="badge ${s.enabled ? "badge-ok" : "badge-muted"}">${s.enabled ? "On" : "Off"}</span>
                </div>
                <div class="card-meta">
                  ${esc(s.target_type === "group" ? "Group" : "Device")}: <b>${esc(s.target_name)}</b><br>
                  ${esc(s.start_local)} – ${esc(s.end_local)} · ${esc(formatDaysMask(s.days_mask))} (${esc(s.tz)})
                </div>
              </div>
            </div>
            <div class="card-actions">
              <button class="btn btn-sm btn-ghost" data-sched-toggle="${s.id}" data-enabled="${s.enabled ? "1" : "0"}" type="button">
                ${s.enabled ? "Disable" : "Enable"}
              </button>
              <button class="btn btn-sm btn-danger-soft" data-sched-delete="${s.id}" type="button">Delete</button>
            </div>
          </div>
        `
      )
      .join("");
  }

  function renderActivity() {
    const enf = state.data.enforcer || {};
    const statusCard = document.getElementById("status-card");
    statusCard.innerHTML = `
      <div class="status-grid">
        <div class="status-kv"><span>Enforcer</span>${esc(enf.enforcer || "noop")} (${esc(enf.mode || "dry-run")})</div>
        <div class="status-kv"><span>Active Blocks</span>${esc(enf.active_targets ?? 0)}</div>
        <div class="status-kv"><span>Discovery Source</span>${esc(enf.last_discovery_source || "pending")}</div>
        <div class="status-kv"><span>Timezone</span>${esc(state.data.timezone || "")}</div>
        ${enf.gateway_ip ? `<div class="status-kv"><span>Gateway</span>${esc(enf.gateway_ip)} (${esc(enf.gateway_mac || "?")})</div>` : ""}
        ${enf.host_ip ? `<div class="status-kv"><span>Host PC</span>${esc(enf.host_ip)} (${esc(enf.host_mac || "?")})</div>` : ""}
      </div>
      ${enf.last_error ? `<div class="card-meta" style="color:#fca5a5;margin-top:10px;">Last error: ${esc(enf.last_error)}</div>` : ""}
    `;

    const auditEl = document.getElementById("audit-list");
    const audit = state.data.audit || [];
    if (!audit.length) {
      auditEl.innerHTML = `<div class="empty">No activity logged yet.</div>`;
      return;
    }
    auditEl.innerHTML = audit
      .map(
        (a) => `
          <div class="card">
            <div class="card-title-row">
              <span class="badge badge-muted">${esc(a.actor)}</span>
              <span class="card-title" style="font-size:0.9rem;">${esc(a.action)}</span>
            </div>
            <div class="card-meta">${esc(a.detail)} · ${esc(new Date(a.ts).toLocaleString())}</div>
          </div>
        `
      )
      .join("");
  }

  function openDurationModal(targetType, targetId, label, action) {
    const verb = action === "block" ? "Pause" : "Allow";
    openModal(
      `${verb} ${label}`,
      `
        <div class="field">
          <label for="rule-start-time">Start at (optional, one-time — leave blank for now)</label>
          <input id="rule-start-time" type="time" />
        </div>
        <div class="duration-grid">
          <button class="btn ${action === "block" ? "btn-danger" : "btn-primary"}" data-dur="" type="button">Until turned off</button>
          <button class="btn" data-dur="15" type="button">15 minutes</button>
          <button class="btn" data-dur="30" type="button">30 minutes</button>
          <button class="btn" data-dur="60" type="button">1 hour</button>
          <button class="btn" data-dur="120" type="button">2 hours</button>
          <button class="btn" data-dur="480" type="button">8 hours</button>
        </div>
        <div class="field">
          <label for="custom-mins">Or custom minutes (blank = until turned off)</label>
          <div style="display:flex;gap:8px;">
            <input id="custom-mins" type="number" min="1" max="43200" placeholder="Until turned off" />
            <button id="btn-apply-custom" class="btn btn-primary" type="button">Apply</button>
          </div>
        </div>
      `
    );

    let busy = false;
    const submit = async (mins) => {
      if (busy) return;
      busy = true;
      const startTime = (document.getElementById("rule-start-time")?.value || "").trim();
      document.querySelectorAll("#modal-body button").forEach((b) => (b.disabled = true));
      try {
        const endpoint =
          targetType === "group"
            ? `/api/groups/${targetId}/rule`
            : `/api/devices/${targetId}/rule`;
        const payload = { action, duration_minutes: mins };
        if (startTime) payload.starts_at = startTime;
        await api(endpoint, {
          method: "POST",
          body: JSON.stringify(payload),
        });
        closeModal();
        showToast(startTime ? `${verb} scheduled for ${label} at ${startTime}` : `${verb} applied to ${label}`);
        await loadState();
      } catch (err) {
        busy = false;
        document.querySelectorAll("#modal-body button").forEach((b) => (b.disabled = false));
        showToast(err.message, true);
      }
    };

    document.querySelectorAll("#modal-body [data-dur]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const raw = btn.getAttribute("data-dur");
        submit(raw ? parseInt(raw, 10) : null);
      });
    });

    document.getElementById("btn-apply-custom").addEventListener("click", () => {
      const raw = document.getElementById("custom-mins").value.trim();
      if (!raw) {
        submit(null);
        return;
      }
      const val = parseInt(raw, 10);
      if (!val || val < 1) {
        showToast("Enter a positive number of minutes", true);
        return;
      }
      submit(val);
    });
  }

  function openDeviceEditModal(deviceId) {
    const dev = (state.data.devices || []).find((d) => d.id === deviceId);
    if (!dev) return;
    const customGroups = (state.data.groups || []).filter((g) => !g.is_system);

    const groupCheckboxes = customGroups.length
      ? customGroups
          .map(
            (g) => `
              <label class="check-item">
                <input type="checkbox" value="${g.id}" ${dev.group_ids.includes(g.id) ? "checked" : ""} />
                <span>${esc(g.name)}</span>
              </label>
            `
          )
          .join("")
      : `<div class="card-meta">No custom groups yet. Create one on the Groups tab.</div>`;

    openModal(
      "Edit Device",
      `
        <div class="field">
          <label for="edit-dev-name">Friendly Name</label>
          <input id="edit-dev-name" type="text" value="${esc(dev.name)}" />
        </div>
        <div class="field">
          <label class="check-item">
            <input id="edit-dev-favorite" type="checkbox" ${dev.favorite ? "checked" : ""} />
            <span>★ Favorite (pin on Groups tab)</span>
          </label>
        </div>
        <div class="field">
          <label class="check-item">
            <input id="edit-dev-protected" type="checkbox" ${dev.protected ? "checked" : ""} />
            <span>Protected (never pause — use for your phone / PC)</span>
          </label>
        </div>
        <div class="field">
          <label>Groups (select 0, 1, or many)</label>
          <div class="check-list" id="edit-dev-groups">${groupCheckboxes}</div>
        </div>
        <div style="display:flex;gap:8px;">
          <button id="btn-save-dev" class="btn btn-primary" style="flex:1;" type="button">Save Changes</button>
          ${!dev.protected ? `<button id="btn-delete-dev" class="btn btn-danger-soft" type="button">Delete</button>` : ""}
        </div>
      `
    );

    document.getElementById("btn-save-dev").addEventListener("click", async () => {
      const name = document.getElementById("edit-dev-name").value.trim();
      const fav = document.getElementById("edit-dev-favorite").checked;
      const prot = document.getElementById("edit-dev-protected").checked;
      const gids = Array.from(
        document.querySelectorAll("#edit-dev-groups input[type=checkbox]:checked")
      ).map((el) => parseInt(el.value, 10));
      try {
        await api(`/api/devices/${deviceId}`, {
          method: "PATCH",
          body: JSON.stringify({ name, favorite: fav, protected: prot, group_ids: gids }),
        });
        closeModal();
        showToast("Device updated");
        await loadState();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    const delBtn = document.getElementById("btn-delete-dev");
    if (delBtn) {
      delBtn.addEventListener("click", async () => {
        if (!confirm(`Delete "${dev.name}"? (If it reconnects later, Scan will re-discover it.)`)) return;
        try {
          await api(`/api/devices/${deviceId}`, { method: "DELETE" });
          closeModal();
          showToast(`Deleted ${dev.name}`);
          await loadState();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  }

  function mountDevicePicker(rootEl, allDevices, selectedIds, { selectedLabel, availableLabel }) {
    let query = "";
    let showNoIp = false;

    rootEl.innerHTML = `
      <div class="picker-section-title" data-role="sel-title"></div>
      <div class="check-list check-list-selected" data-role="sel-list"></div>
      <div class="picker-section-title" data-role="avail-title"></div>
      <div class="picker-toolbar">
        <input type="search" data-role="search" placeholder="Search name, vendor, IP…" autocomplete="off" />
        <label class="picker-toggle">
          <input type="checkbox" data-role="show-noip" />
          <span>Show offline devices with No IP</span>
        </label>
      </div>
      <div class="check-list" data-role="avail-list"></div>
    `;

    const selTitle = rootEl.querySelector('[data-role="sel-title"]');
    const selList = rootEl.querySelector('[data-role="sel-list"]');
    const availTitle = rootEl.querySelector('[data-role="avail-title"]');
    const availList = rootEl.querySelector('[data-role="avail-list"]');
    const searchInput = rootEl.querySelector('[data-role="search"]');
    const noIpToggle = rootEl.querySelector('[data-role="show-noip"]');

    const rowHtml = (d, checked) => `
      <label class="check-item">
        <input type="checkbox" value="${d.id}" ${checked ? "checked" : ""} />
        <span>
          ${esc(d.name)}
          <span style="color:var(--muted);font-size:0.8rem;">
            (${esc(d.last_ip || "No IP")}${d.vendor ? " · " + esc(d.vendor) : ""})
          </span>
        </span>
      </label>
    `;

    const renderPicker = () => {
      const sorted = sortDevices(allDevices);
      const selected = sorted.filter((d) => selectedIds.has(d.id));
      const q = query.trim().toLowerCase();
      const available = sorted.filter((d) => {
        if (selectedIds.has(d.id)) return false;
        if (!showNoIp && !d.last_ip && !q) return false;
        if (q) {
          const hay = `${d.name} ${d.hostname || ""} ${d.vendor || ""} ${d.last_ip} ${d.mac}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      selTitle.textContent = `${selectedLabel} (${selected.length})`;
      selList.innerHTML = selected.length
        ? selected.map((d) => rowHtml(d, true)).join("")
        : `<div class="card-meta">None selected yet. Check devices below to add them.</div>`;

      availTitle.textContent = `${availableLabel} (${available.length})`;
      availList.innerHTML = available.length
        ? available.map((d) => rowHtml(d, false)).join("")
        : `<div class="card-meta">No matching devices.${!showNoIp ? " Try checking 'Show offline devices with No IP'." : ""}</div>`;
    };

    rootEl.addEventListener("change", (e) => {
      if (e.target === noIpToggle) {
        showNoIp = noIpToggle.checked;
        renderPicker();
        return;
      }
      if (e.target.matches('input[type="checkbox"][value]')) {
        const id = parseInt(e.target.value, 10);
        if (e.target.checked) selectedIds.add(id);
        else selectedIds.delete(id);
        renderPicker();
      }
    });

    searchInput.addEventListener("input", () => {
      query = searchInput.value;
      renderPicker();
    });

    renderPicker();
  }

  function openManageFavoritesModal() {
    const devices = state.data.devices || [];
    const selectedIds = new Set(devices.filter((d) => d.favorite).map((d) => d.id));

    openModal(
      "Favorite Devices (Groups Tab)",
      `
        <div class="field" id="fav-picker-root"></div>
        <button id="btn-save-favs" class="btn btn-primary" style="width:100%;" type="button">Save Favorites</button>
      `
    );

    mountDevicePicker(document.getElementById("fav-picker-root"), devices, selectedIds, {
      selectedLabel: "Pinned favorites",
      availableLabel: "Add devices",
    });

    document.getElementById("btn-save-favs").addEventListener("click", async () => {
      const deviceIds = Array.from(selectedIds);
      try {
        await api("/api/favorites", {
          method: "PUT",
          body: JSON.stringify({ device_ids: deviceIds }),
        });
        closeModal();
        showToast(`Saved ${deviceIds.length} favorite device${deviceIds.length === 1 ? "" : "s"}`);
        await loadState();
      } catch (err) {
        showToast(err.message, true);
      }
    });
  }

  function openGroupModal(groupId = null) {
    const existing = groupId
      ? (state.data.groups || []).find((g) => g.id === groupId)
      : null;
    const devices = (state.data.devices || []).filter((d) => !d.protected);
    const selectedIds = new Set(existing ? existing.device_ids : []);

    openModal(
      existing ? `Members: ${existing.name}` : "New Group",
      `
        <div class="field">
          <label for="group-name-input">Group Name</label>
          <input id="group-name-input" type="text" placeholder="e.g. Kids, TVs, Game Consoles" value="${esc(existing ? existing.name : "")}" />
        </div>
        <div class="field" id="group-picker-root"></div>
        <div style="display:flex;gap:8px;">
          <button id="btn-save-group" class="btn btn-primary" style="flex:1;" type="button">Save</button>
          ${existing ? `<button id="btn-delete-group" class="btn btn-danger-soft" type="button">Delete</button>` : ""}
        </div>
      `
    );

    mountDevicePicker(document.getElementById("group-picker-root"), devices, selectedIds, {
      selectedLabel: "In this group",
      availableLabel: "Add other devices",
    });

    document.getElementById("btn-save-group").addEventListener("click", async () => {
      const name = document.getElementById("group-name-input").value.trim();
      if (!name) {
        showToast("Group name is required", true);
        return;
      }
      const deviceIds = Array.from(selectedIds);
      try {
        if (existing) {
          await api(`/api/groups/${existing.id}`, {
            method: "PATCH",
            body: JSON.stringify({ name, device_ids: deviceIds }),
          });
          showToast(`Updated ${name}`);
        } else {
          await api("/api/groups", {
            method: "POST",
            body: JSON.stringify({ name, device_ids: deviceIds }),
          });
          showToast(`Created ${name}`);
        }
        closeModal();
        await loadState();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    if (existing) {
      document.getElementById("btn-delete-group").addEventListener("click", async () => {
        if (!confirm(`Delete group "${existing.name}"? Devices themselves stay intact.`)) return;
        try {
          await api(`/api/groups/${existing.id}`, { method: "DELETE" });
          closeModal();
          showToast(`Deleted ${existing.name}`);
          await loadState();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  }

  function openAddDeviceModal() {
    openModal(
      "Add Device Manually",
      `
        <div class="field">
          <label for="add-dev-name">Name</label>
          <input id="add-dev-name" type="text" placeholder="e.g. Kids iPad" />
        </div>
        <div class="field">
          <label for="add-dev-mac">MAC Address</label>
          <input id="add-dev-mac" type="text" placeholder="aa:bb:cc:dd:ee:ff" />
        </div>
        <div class="field">
          <label for="add-dev-ip">IPv4 Address</label>
          <input id="add-dev-ip" type="text" placeholder="192.168.1.50" />
        </div>
        <button id="btn-create-dev" class="btn btn-primary" style="width:100%;" type="button">Add Device</button>
      `
    );

    document.getElementById("btn-create-dev").addEventListener("click", async () => {
      try {
        await api("/api/devices", {
          method: "POST",
          body: JSON.stringify({
            name: document.getElementById("add-dev-name").value.trim(),
            mac: document.getElementById("add-dev-mac").value.trim(),
            last_ip: document.getElementById("add-dev-ip").value.trim(),
          }),
        });
        closeModal();
        showToast("Device added");
        await loadState();
      } catch (err) {
        showToast(err.message, true);
      }
    });
  }

  function openNewScheduleModal() {
    const groups = state.data.groups || [];
    const devices = (state.data.devices || []).filter((d) => !d.protected);

    const groupOpts = groups
      .map((g) => `<option value="group:${g.id}">Group: ${esc(g.name)}</option>`)
      .join("");
    const devOpts = devices
      .map((d) => `<option value="device:${d.id}">Device: ${esc(d.name)}</option>`)
      .join("");

    const dayPills = DAY_LABELS.map(
      (lbl, idx) => `<button type="button" class="day-pill active" data-bit="${1 << idx}">${lbl}</button>`
    ).join("");

    openModal(
      "New Pause Schedule",
      `
        <div class="field">
          <label for="sched-name">Schedule Name</label>
          <input id="sched-name" type="text" placeholder="e.g. Bedtime" />
        </div>
        <div class="field">
          <label for="sched-target">Target</label>
          <select id="sched-target">${groupOpts}${devOpts}</select>
        </div>
        <div class="field" style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
          <div>
            <label for="sched-start">Start (local)</label>
            <input id="sched-start" type="time" value="21:00" />
          </div>
          <div>
            <label for="sched-end">End (local)</label>
            <input id="sched-end" type="time" value="07:00" />
          </div>
        </div>
        <div class="field">
          <label>Days (overnight schedules wrap into next morning)</label>
          <div class="day-pills" id="sched-days">${dayPills}</div>
        </div>
        <button id="btn-save-sched" class="btn btn-primary" style="width:100%;" type="button">Create Schedule</button>
      `
    );

    document.querySelectorAll("#sched-days .day-pill").forEach((pill) => {
      pill.addEventListener("click", () => pill.classList.toggle("active"));
    });

    document.getElementById("btn-save-sched").addEventListener("click", async () => {
      const name = document.getElementById("sched-name").value.trim() || "Bedtime";
      const [targetType, targetIdStr] = document.getElementById("sched-target").value.split(":");
      const startLocal = document.getElementById("sched-start").value;
      const endLocal = document.getElementById("sched-end").value;
      let mask = 0;
      document.querySelectorAll("#sched-days .day-pill.active").forEach((el) => {
        mask |= parseInt(el.getAttribute("data-bit"), 10);
      });
      if (!mask) {
        showToast("Select at least one day", true);
        return;
      }
      try {
        await api("/api/schedules", {
          method: "POST",
          body: JSON.stringify({
            name,
            target_type: targetType,
            target_id: parseInt(targetIdStr, 10),
            days_mask: mask,
            start_local: startLocal,
            end_local: endLocal,
          }),
        });
        closeModal();
        showToast(`Created schedule "${name}"`);
        await loadState();
      } catch (err) {
        showToast(err.message, true);
      }
    });
  }

  function wireEvents() {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tab = btn.getAttribute("data-tab");
        state.activeTab = tab;
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
        document.querySelectorAll(".tab-panel").forEach((p) => {
          p.classList.toggle("active", p.id === `tab-${tab}`);
        });
      });
    });

    document.getElementById("modal-close").addEventListener("click", closeModal);
    document.getElementById("modal-backdrop").addEventListener("click", (e) => {
      if (e.target.id === "modal-backdrop") closeModal();
    });

    document.getElementById("btn-scan").addEventListener("click", async () => {
      try {
        const res = await api("/api/discover", { method: "POST" });
        showToast(`Scanned ${res.discovered} devices (${res.source})`);
        await loadState();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("btn-panic").addEventListener("click", async () => {
      if (!confirm("Release ALL active pauses immediately?")) return;
      try {
        await api("/api/panic/release-all", {
          method: "POST",
          body: JSON.stringify({ disable_schedules: false }),
        });
        showToast("Released all manual pauses");
        await loadState();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("btn-new-group").addEventListener("click", () => openGroupModal(null));
    document.getElementById("btn-manage-favorites").addEventListener("click", openManageFavoritesModal);
    document.getElementById("btn-add-device").addEventListener("click", openAddDeviceModal);
    document.getElementById("btn-new-schedule").addEventListener("click", openNewScheduleModal);

    document.getElementById("device-search").addEventListener("input", (e) => {
      state.deviceSearch = e.target.value;
      renderDevices();
    });

    document.querySelectorAll("#device-filters .chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        state.deviceFilter = chip.getAttribute("data-filter");
        document.querySelectorAll("#device-filters .chip").forEach((c) => {
          c.classList.toggle("active", c === chip);
        });
        renderDevices();
      });
    });

    document.getElementById("groups-list").addEventListener("click", async (e) => {
      const actionBtn = e.target.closest("[data-group-action]");
      if (actionBtn) {
        const gid = parseInt(actionBtn.getAttribute("data-group-id"), 10);
        const act = actionBtn.getAttribute("data-group-action");
        const grp = (state.data.groups || []).find((g) => g.id === gid);
        if (!grp) return;
        if (act === "clear" || act === "clear-pending") {
          try {
            const q = act === "clear-pending" ? "?pending_only=true" : "";
            await api(`/api/groups/${gid}/rules${q}`, { method: "DELETE" });
            showToast(
              act === "clear-pending"
                ? `Cancelled scheduled rule for ${grp.name}`
                : `Cleared manual rule for ${grp.name}`
            );
            await loadState();
          } catch (err) {
            showToast(err.message, true);
          }
        } else {
          openDurationModal("group", gid, grp.name, act);
        }
        return;
      }
      const editBtn = e.target.closest("[data-group-edit]");
      if (editBtn) {
        openGroupModal(parseInt(editBtn.getAttribute("data-group-edit"), 10));
      }
    });

    const handleDeviceCardClick = async (e) => {
      const favBtn = e.target.closest("[data-device-fav]");
      if (favBtn) {
        const did = parseInt(favBtn.getAttribute("data-device-fav"), 10);
        const currentlyFav = favBtn.getAttribute("data-fav") === "1";
        try {
          await api(`/api/devices/${did}`, {
            method: "PATCH",
            body: JSON.stringify({ favorite: !currentlyFav }),
          });
          showToast(currentlyFav ? "Removed from Favorites" : "Pinned to Groups tab");
          await loadState();
        } catch (err) {
          showToast(err.message, true);
        }
        return;
      }
      const actionBtn = e.target.closest("[data-device-action]");
      if (actionBtn) {
        const did = parseInt(actionBtn.getAttribute("data-device-id"), 10);
        const act = actionBtn.getAttribute("data-device-action");
        const dev = (state.data.devices || []).find((d) => d.id === did);
        if (!dev) return;
        if (act === "clear" || act === "clear-pending") {
          try {
            const q = act === "clear-pending" ? "?pending_only=true" : "";
            await api(`/api/devices/${did}/rules${q}`, { method: "DELETE" });
            showToast(
              act === "clear-pending"
                ? `Cancelled scheduled rule for ${dev.name}`
                : `Cleared override for ${dev.name}`
            );
            await loadState();
          } catch (err) {
            showToast(err.message, true);
          }
        } else {
          openDurationModal("device", did, dev.name, act);
        }
        return;
      }
      const editBtn = e.target.closest("[data-device-edit]");
      if (editBtn) {
        openDeviceEditModal(parseInt(editBtn.getAttribute("data-device-edit"), 10));
      }
    };

    document.getElementById("devices-list").addEventListener("click", handleDeviceCardClick);
    document.getElementById("favorites-list").addEventListener("click", handleDeviceCardClick);

    document.getElementById("schedules-list").addEventListener("click", async (e) => {
      const toggleBtn = e.target.closest("[data-sched-toggle]");
      if (toggleBtn) {
        const sid = parseInt(toggleBtn.getAttribute("data-sched-toggle"), 10);
        const currentlyOn = toggleBtn.getAttribute("data-enabled") === "1";
        try {
          await api(`/api/schedules/${sid}`, {
            method: "PATCH",
            body: JSON.stringify({ enabled: !currentlyOn }),
          });
          await loadState();
        } catch (err) {
          showToast(err.message, true);
        }
        return;
      }
      const delBtn = e.target.closest("[data-sched-delete]");
      if (delBtn) {
        const sid = parseInt(delBtn.getAttribute("data-sched-delete"), 10);
        if (!confirm("Delete this schedule?")) return;
        try {
          await api(`/api/schedules/${sid}`, { method: "DELETE" });
          showToast("Schedule deleted");
          await loadState();
        } catch (err) {
          showToast(err.message, true);
        }
      }
    });
  }

  wireEvents();
  loadState();
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !state.modalOpen) loadState(true);
  });
  setInterval(() => {
    if (!state.modalOpen) loadState(true);
  }, 15000);
})();
