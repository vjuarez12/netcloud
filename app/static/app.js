"use strict";

const $ = (sel) => document.querySelector(sel);
const ROLES = ["viewer", "operator", "approver", "admin"];
let me = null;
let vendors = {};
let deviceList = [];
let statusMap = {};
let editingId = null;
let pwTarget = null; // null = mi contraseña; "usuario" = restablecer la de otro

// ---------- utilidades ----------

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

const can = (minRole) => me && ROLES.indexOf(me.role) >= ROLES.indexOf(minRole);

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    // X-NetAgent: cabecera anti-CSRF que el servidor exige en toda petición que modifica algo.
    headers: { "Content-Type": "application/json", "X-NetAgent": "1", ...(options.headers || {}) },
  });
  if (res.status === 401 && !path.startsWith("/api/login") && !path.startsWith("/api/mfa")) {
    showLogin("password");
    throw new Error("Sesión expirada");
  }
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {}
    throw new Error(detail);
  }
  return res.json();
}

// Markdown mínimo y seguro: se escapa todo primero y luego se da formato.
function md(text) {
  const blocks = [];
  let src = esc(text).replace(/```[\w-]*\n?([\s\S]*?)```/g, (_, code) => {
    blocks.push(`<pre><code>${code.replace(/\n$/, "")}</code></pre>`);
    return `\u0000${blocks.length - 1}\u0000`;
  });
  const inline = (s) =>
    s
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/(^|[^*])\*([^*\s][^*]*)\*/g, "$1<em>$2</em>");
  const lines = src.split("\n");
  const out = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (/^\u0000\d+\u0000$/.test(line.trim())) {
      out.push(blocks[Number(line.trim().slice(1, -1))]);
      i++;
    } else if (/^\s*\|.*\|\s*$/.test(line) && i + 1 < lines.length && /^\s*\|[\s:|-]+\|\s*$/.test(lines[i + 1])) {
      const cells = (l) => l.trim().slice(1, -1).split("|").map((c) => inline(c.trim()));
      let html = "<table><thead><tr>" + cells(line).map((c) => `<th>${c}</th>`).join("") + "</tr></thead><tbody>";
      i += 2;
      while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) {
        html += "<tr>" + cells(lines[i]).map((c) => `<td>${c}</td>`).join("") + "</tr>";
        i++;
      }
      out.push(html + "</tbody></table>");
    } else if (/^#{1,4}\s/.test(line)) {
      out.push(`<h4>${inline(line.replace(/^#+\s/, ""))}</h4>`);
      i++;
    } else if (/^\s*([-*]|\d+\.)\s/.test(line)) {
      const ordered = /^\s*\d+\./.test(line);
      let html = ordered ? "<ol>" : "<ul>";
      while (i < lines.length && /^\s*([-*]|\d+\.)\s/.test(lines[i])) {
        html += `<li>${inline(lines[i].replace(/^\s*([-*]|\d+\.)\s/, ""))}</li>`;
        i++;
      }
      out.push(html + (ordered ? "</ol>" : "</ul>"));
    } else if (line.trim() === "") {
      i++;
    } else {
      const para = [];
      while (i < lines.length && lines[i].trim() !== "" && !/^(#{1,4}\s|\s*([-*]|\d+\.)\s|\s*\||\u0000)/.test(lines[i])) {
        para.push(inline(lines[i]));
        i++;
      }
      if (para.length) out.push(`<p>${para.join("<br>")}</p>`);
      else i++;
    }
  }
  return out.join("");
}

// ---------- acceso por pasos ----------

const STEP_FORMS = { password: "#login-form", mfa: "#mfa-form", mfa_setup: "#mfa-setup-form", password_change: "#password-form" };

function showLogin(step) {
  me = null;
  $("#app-view").classList.add("hidden");
  $("#login-view").classList.remove("hidden");
  document.querySelectorAll(".step").forEach((f) => f.classList.add("hidden"));
  const form = $(STEP_FORMS[step]);
  form.classList.remove("hidden");
  form.querySelector(".error").textContent = "";
  form.querySelector("input")?.focus();
  if (step === "mfa_setup") loadMfaSetup();
}

async function loadMfaSetup() {
  try {
    const s = await api("/api/mfa/setup");
    $("#mfa-qr").src = s.qr;
    $("#mfa-secret").textContent = s.secret.replace(/(.{4})/g, "$1 ").trim();
  } catch (err) {
    $("#mfa-setup-form .error").textContent = err.message;
  }
}

function route(state) {
  me = state;
  const step = { ok: null, mfa: "mfa", mfa_setup: "mfa_setup", password: "password_change" }[state.stage];
  if (step) showLogin(step);
  else showApp();
}

function bindStep(selector, path) {
  $(selector).addEventListener("submit", async (e) => {
    e.preventDefault();
    const form = e.target;
    try {
      const state = await api(path, { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(form))) });
      form.reset();
      route(state);
    } catch (err) {
      form.querySelector(".error").textContent = err.message;
    }
  });
}
bindStep("#login-form", "/api/login");
bindStep("#mfa-form", "/api/login/mfa");
bindStep("#mfa-setup-form", "/api/mfa/setup");
bindStep("#password-form", "/api/password");

document.querySelectorAll(".cancel-login").forEach((b) =>
  b.addEventListener("click", async () => {
    await api("/api/logout", { method: "POST" }).catch(() => {});
    showLogin("password");
  })
);

$("#logout").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST" }).catch(() => {});
  showLogin("password");
});

// ---------- app ----------

async function showApp() {
  $("#login-view").classList.add("hidden");
  $("#app-view").classList.remove("hidden");
  $("#user-label").textContent = `${me.user} · ${me.role_label} · ${me.model}`;
  document.querySelectorAll(".role-admin").forEach((el) => el.classList.toggle("hidden", !can("admin")));
  document.querySelectorAll(".role-operator").forEach((el) => el.classList.toggle("hidden", !can("operator")));
  document.querySelectorAll(".role-approver").forEach((el) => el.classList.toggle("hidden", !can("approver")));
  document.querySelector(".layout").classList.toggle("no-chat", !can("operator"));
  $("#four-eyes-note").textContent = me.four_eyes
    ? "Regla de cuatro ojos activa: un cambio lo aprueba otra persona con rol Aprobador o Administrador."
    : "Cuatro ojos desactivado: un aprobador puede aprobar sus propios cambios.";
  const v = await api("/api/vendors");
  vendors = Object.fromEntries(v.map((x) => [x.id, x.name]));
  $("#vendor-select").innerHTML = v.map((x) => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join("");
  applyAgentStatus(me.agent);
  await loadHealth();
  await loadDevices();
  loadApprovals();
  loadUsage();
}

// ---------- estado del agente (credenciales de Anthropic) ----------

let agentReady = true;

function applyAgentStatus(st) {
  if (!st) return;
  agentReady = st.status === "ok";
  const banner = $("#agent-banner");
  banner.classList.toggle("hidden", agentReady);
  if (!agentReady) {
    const howTo = can("admin")
      ? `${st.status === "missing" ? "Crea una API key en <b>platform.claude.com</b> (idealmente en un workspace dedicado con límite de gasto) y configúrala aquí mismo."
           : "La key actual fue rechazada (revocada o de otro workspace). Configura una nueva."}
         <div><button class="primary small" id="banner-config-key">Configurar API key</button></div>`
      : "Pide a un administrador que configure la API key de Anthropic.";
    banner.innerHTML = `<b>⚠ ${esc(st.message)}</b><div>${howTo}</div>
      <div class="small muted">El resto del panel (equipos, estado, usuarios y auditoría) funciona con normalidad.</div>`;
    $("#banner-config-key")?.addEventListener("click", () => openAiKeyDialog("set"));
  }
  $("#chat-input").disabled = !agentReady;
  $("#chat-send").disabled = !agentReady || busy;
  $("#chat-input").placeholder = agentReady ? "Pregunta algo sobre tu red…" : "Agente no disponible";
  document.querySelectorAll(".chip").forEach((c) => (c.disabled = !agentReady));
  if (deviceList.length) renderDevices();
}

setInterval(() => {
  if (!$("#app-view").classList.contains("hidden") && can("operator"))
    api("/api/agent/status").then(applyAgentStatus).catch(() => {});
}, 60000);

// ---------- gasto de la API ----------

const usd = (n) => `US$${Number(n).toFixed(2)}`;

async function loadUsage() {
  if (!can("operator")) return;
  try {
    const u = await api("/api/usage");
    const pct = u.daily_limit > 0 ? u.today / u.daily_limit : 0;
    const el = $("#usage-label");
    el.textContent = `Uso hoy: ${usd(u.today)}${u.daily_limit > 0 ? ` / ${usd(u.daily_limit)}` : ""}`;
    el.className = `usage small ${pct >= 1 ? "bad" : pct >= 0.8 ? "warn" : ""}`;
    el.title = `Gasto estimado de la API de Claude. Este mes (todos): ${usd(u.month_total)}` +
      (u.monthly_limit > 0 ? ` de ${usd(u.monthly_limit)}` : "") +
      (u.cache_hit_today != null ? `. Aciertos de caché hoy: ${Math.round(u.cache_hit_today * 100)} %` : "");
  } catch {}
}

document.querySelectorAll(".tab").forEach((btn) =>
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".tab-content").forEach((c) => c.classList.add("hidden"));
    $(`#tab-${btn.dataset.tab}`).classList.remove("hidden");
    ({ audit: loadAudit, users: loadUsers, approvals: loadApprovals, compliance: loadHealth })[btn.dataset.tab]?.();
  })
);

document.querySelectorAll(".close-dialog").forEach((b) => b.addEventListener("click", () => b.closest("dialog").close()));

// ---------- equipos ----------

async function loadDevices() {
  deviceList = await api("/api/devices");
  renderDevices();
  renderHealth(); // la pestaña Cumplimiento necesita los nombres de los equipos
  statusMap = await api("/api/status");
  renderDevices();
}

function healthBadges(h) {
  if (!h) return '<span class="muted small">sin revisar</span>';
  if (h.error) return `<span class="badge bad" title="${esc(h.error)}">error al revisar</span>`;
  const c = h.compliance || {};
  const out = [];
  if (c.supported) {
    const failed = (c.findings || []).filter((f) => !f.ok);
    const cls = failed.some((f) => f.severity === "alta") ? "bad" : failed.length ? "warn" : "ok";
    out.push(`<span class="badge ${cls}" title="Reglas de endurecimiento que cumple">${c.passed}/${c.total}</span>`);
  }
  if (h.unsaved) out.push('<span class="badge warn" title="La configuración activa no está guardada">sin guardar</span>');
  if (h.drift) out.push('<span class="badge bad" title="Cambió fuera de NetAgent">cambio externo</span>');
  return out.join(" ") || '<span class="badge ok">OK</span>';
}

function renderDevices() {
  $("#device-rows").innerHTML = deviceList
    .map((d) => {
      const st = statusMap[d.id];
      const h = healthData.devices?.[d.id];
      // Verde: SSH responde. Amarillo: responde ping pero no SSH (SSH caído o ACL en VTY). Rojo: nada responde.
      const dot = st ? (st.online ? "online" : st.icmp ? "partial" : "offline") : "";
      const dotTitle = st ? (st.online ? "SSH y red OK" : st.icmp ? "Responde ping, pero SSH no" : "Sin respuesta") : "Comprobando";
      const latency = st ? (st.online ? `${st.latency_ms} ms` : st.icmp ? "solo ping" : "—") : "…";
      const actions = [
        can("operator")
          ? `<button class="small" data-act="diag" data-id="${d.id}" ${agentReady ? "" : 'disabled title="Agente sin configurar"'}>Diagnosticar</button>`
          : "",
        can("admin") ? `<button class="small ghost" data-act="edit" data-id="${d.id}">Editar</button>` : "",
        can("admin") ? `<button class="small ghost danger" data-act="del" data-id="${d.id}">Eliminar</button>` : "",
      ].join("");
      return `<tr>
        <td><span class="dot ${dot}" title="${dotTitle}"></span></td>
        <td><strong>${esc(d.name)}</strong>${d.notes ? `<div class="muted small">${esc(d.notes)}</div>` : ""}</td>
        <td>${esc(vendors[d.vendor] || d.vendor)}${h?.version ? `<div class="muted small">${esc(h.version)}${h.model ? ` · ${esc(h.model)}` : ""}</div>` : ""}</td>
        <td class="mono">${esc(d.host)}:${esc(d.port)}</td>
        <td>${esc(d.site || "—")}</td>
        <td class="mono">${latency}${h?.uptime ? `<div class="muted small" title="Tiempo encendido">↑ ${esc(h.uptime)}</div>` : ""}</td>
        <td>${healthBadges(h)}</td>
        <td class="row-actions">${actions}</td></tr>`;
    })
    .join("");
  $("#empty-devices").classList.toggle("hidden", deviceList.length > 0);
  $("#empty-devices").textContent = can("admin")
    ? "Aún no hay equipos. Agrega tu primer router o switch con + Agregar equipo."
    : "Aún no hay equipos. Un administrador debe agregarlos.";
  const online = Object.values(statusMap).filter((s) => s.online).length;
  $("#stat-total").textContent = deviceList.length;
  $("#stat-online").textContent = online;
  $("#stat-offline").textContent = Object.keys(statusMap).length - online;
}

$("#device-rows").addEventListener("click", async (e) => {
  const btn = e.target.closest("button");
  if (!btn) return;
  const device = deviceList.find((d) => d.id === Number(btn.dataset.id));
  if (btn.dataset.act === "diag") {
    sendChat(`Haz un diagnóstico completo de ${device.name}: estado general, interfaces, recursos y cualquier problema que veas.`);
  } else if (btn.dataset.act === "edit") {
    openDeviceDialog(device);
  } else if (btn.dataset.act === "del" && confirm(`¿Eliminar ${device.name} del inventario?`)) {
    await api(`/api/devices/${device.id}`, { method: "DELETE" });
    loadDevices();
  }
});

function openDeviceDialog(device = null) {
  editingId = device ? device.id : null;
  const form = $("#device-form");
  form.reset();
  form.querySelector(".error").textContent = "";
  $("#device-dialog-title").textContent = device ? `Editar ${device.name}` : "Agregar equipo";
  form.password.placeholder = device ? "(sin cambios)" : "";
  form.password.required = !device;
  if (device) for (const k of ["name", "host", "port", "vendor", "username", "site", "notes"]) form[k].value = device[k] ?? "";
  $("#device-dialog").showModal();
}

$("#add-device").addEventListener("click", () => openDeviceDialog());
$("#refresh").addEventListener("click", loadDevices);

$("#device-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const body = Object.fromEntries(new FormData(e.target));
  body.port = Number(body.port || 22);
  try {
    await api(editingId ? `/api/devices/${editingId}` : "/api/devices", {
      method: editingId ? "PUT" : "POST",
      body: JSON.stringify(body),
    });
    $("#device-dialog").close();
    loadDevices();
  } catch (err) {
    e.target.querySelector(".error").textContent = err.message;
  }
});

// ---------- salud y cumplimiento ----------

let healthData = { devices: {} };
let healthPoll = null;

async function loadHealth() {
  try {
    healthData = await api("/api/health");
  } catch {
    return;
  }
  renderHealth();
  if (deviceList.length) renderDevices();
  // Mientras hay una revisión en curso, se actualiza cada 4 s
  clearTimeout(healthPoll);
  if (healthData.running) healthPoll = setTimeout(loadHealth, 4000);
}

function renderHealth() {
  const meta = healthData.last_run ? `Última revisión: ${new Date(healthData.last_run).toLocaleString()}` : "Aún no se ha revisado ningún equipo";
  const sched = healthData.schedule_hour_utc >= 0 ? ` · Revisión automática diaria a las ${healthData.schedule_hour_utc}:00 UTC` : "";
  $("#health-meta").textContent = (healthData.running ? "⏳ Revisión en curso… · " : "") + meta + sched;
  $("#run-health").disabled = healthData.running;
  const alerts = Object.values(healthData.devices).filter((h) => h.drift || h.unsaved || h.error ||
    (h.compliance?.findings || []).some((f) => !f.ok && f.severity === "alta")).length;
  $("#health-badge").textContent = alerts;
  $("#health-badge").classList.toggle("hidden", alerts === 0);

  const byId = Object.fromEntries(deviceList.map((d) => [d.id, d]));
  const cards = Object.values(healthData.devices).map((h) => {
    const d = byId[h.device_id];
    if (!d) return "";
    const c = h.compliance || {};
    const failed = (c.findings || []).filter((f) => !f.ok);
    const list = (title, lines, cls) => lines?.length
      ? `<div class="health-alert ${cls}"><b>${title}</b><pre>${esc(lines.join("\n"))}</pre></div>` : "";
    const backupLink = h.backup_id && can("approver")
      ? ` · <a href="/api/backups/${encodeURIComponent(h.backup_id)}/programado">respaldo</a>` : "";
    return `<div class="health-card">
      <div class="health-head"><strong>${esc(d.name)}</strong> ${healthBadges(h)}
        <span class="muted small">${esc(vendors[d.vendor] || d.vendor)} ${esc(h.version || "")} · revisado
        ${new Date(h.checked_at).toLocaleString()}${backupLink}</span>
        ${can("approver") ? `<button class="small ghost recheck" data-id="${d.id}">Revisar</button>` : ""}</div>
      ${h.error ? `<div class="health-alert bad"><b>No se pudo revisar:</b> ${esc(h.error)}</div>` : ""}
      ${list(`Cambios fuera de NetAgent desde el respaldo ${h.drift_since || ""}`, h.drift ? h.drift_lines : [], "bad")}
      ${list("Cambios sin guardar (se pierden si el equipo se reinicia)", h.unsaved ? h.unsaved_lines : [], "warn")}
      ${c.supported ? `<table class="findings"><tbody>${failed.map((f) => `<tr>
          <td><span class="badge ${f.severity === "alta" ? "bad" : f.severity === "media" ? "warn" : ""}">${esc(f.severity)}</span></td>
          <td><b>${esc(f.title)}</b><div class="muted small">${esc(f.evidence)}</div></td>
          <td class="mono small">${esc(f.fix)}</td></tr>`).join("")}</tbody></table>
          ${failed.length ? "" : '<p class="small">✓ Cumple todas las reglas de endurecimiento.</p>'}`
        : '<p class="small muted">Sin reglas de cumplimiento para esta plataforma todavía.</p>'}
    </div>`;
  });
  $("#health-list").innerHTML = cards.join("") ||
    `<p class="empty">Aún no hay revisiones. ${can("approver") ? "Pulsa <b>Revisar ahora</b>." : ""}</p>`;
}

async function runHealth(deviceId = null) {
  try {
    await api("/api/health/run", { method: "POST", body: JSON.stringify({ device_id: deviceId }) });
  } catch (err) {
    alert(err.message);
  }
  setTimeout(loadHealth, 800);
}
$("#run-health").addEventListener("click", () => runHealth());
$("#health-list").addEventListener("click", (e) => {
  const b = e.target.closest(".recheck");
  if (b) runHealth(Number(b.dataset.id));
});

// ---------- aprobaciones (compartidas entre usuarios) ----------

function approvalCard(a, { inChat = false } = {}) {
  const head =
    a.kind === "egress"
      ? `<h4>🌐 Acceso externo: ${esc(a.tool)} → ${esc(a.destination)}</h4>
         <div>El agente quiere contactar un destino fuera de tus redes y de la lista permitida (${esc(a.reason)}).</div>
         <div class="muted small">Apruébalo solo si pediste algo relacionado con este destino: un texto malicioso en la salida
         de un equipo podría intentar usar este canal para sacar información. Si lo permites, se recuerda durante la sesión.</div>`
      : `<h4>⚠ Cambio de configuración en ${esc(a.device)}</h4>
         <div class="muted small">Solicitado por <b>${esc(a.requester)}</b></div>
         <div>${md(a.reason || "")}</div>
         <pre>${esc((a.lines || []).join("\n"))}</pre>
         <div class="muted small">${a.save ? "Se guardará la configuración (persistente tras reinicio)." : "No se guardará: se pierde al reiniciar el equipo."}
         Se hará un respaldo completo antes y después.</div>
         <div class="small">${a.validation ? "🔎 Se verificará el estado antes y después (interfaces, OSPF, EIGRP, BGP, MPLS y rutas, también por VRF). Tarda uno o dos minutos." : ""}
         ${a.revert ? `<br>↩ ${esc(a.revert)}` : ""}</div>`;
  const buttons = a.can_decide
    ? `<div class="buttons"><button class="approve" data-id="${esc(a.id)}">${a.kind === "egress" ? "Permitir" : "Aprobar y aplicar"}</button>
       <button class="reject" data-id="${esc(a.id)}">Rechazar</button></div>`
    : `<div class="buttons waiting">⏳ Esperando aprobación${a.why_not ? ` (${esc(a.why_not)})` : ""}.
       ${inChat && a.kind === "config" ? "Deja esta pestaña abierta mientras tanto." : ""}</div>`;
  return head + buttons;
}

async function decide(id, approved, container) {
  container.querySelectorAll("button").forEach((b) => (b.disabled = true));
  try {
    await api(`/api/approvals/${id}`, { method: "POST", body: JSON.stringify({ approved }) });
  } catch (err) {
    alert(err.message);
  }
  loadApprovals();
}

document.addEventListener("click", (e) => {
  const btn = e.target.closest(".approve, .reject");
  if (btn) decide(btn.dataset.id, btn.classList.contains("approve"), btn.closest(".approval"));
});

async function loadApprovals() {
  if (!me) return;
  let items = [];
  try {
    items = await api("/api/approvals");
  } catch {
    return;
  }
  const actionable = items.filter((a) => a.can_decide).length;
  $("#approvals-badge").textContent = actionable;
  $("#approvals-badge").classList.toggle("hidden", actionable === 0);
  $("#approval-list").innerHTML = items.length
    ? items.map((a) => `<div class="approval">${approvalCard(a)}</div>`).join("")
    : `<p class="empty">No hay solicitudes pendientes.</p>`;
}
setInterval(() => !$("#app-view").classList.contains("hidden") && loadApprovals(), 5000);

// ---------- auditoría ----------

const AUDIT_LABELS = {
  show: "Lectura", config: "Configuración", "config-rechazado": "Cambio rechazado", "config-bloqueado": "Cambio bloqueado",
  "config-aprobado-por": "Cambio aprobado", "config-rechazado-por": "Cambio rechazado", "config-expirado": "Cambio expirado",
  "egress-aprobado": "Acceso externo aprobado", "egress-rechazado": "Acceso externo rechazado",
  "egress-aprobado-por": "Acceso externo aprobado", "egress-rechazado-por": "Acceso externo rechazado",
  "respaldo-descargado": "Respaldo descargado", "login-ok": "Inicio de sesión", "login-contraseña-ok": "Contraseña correcta",
  "login-fallido": "Login fallido", "login-bloqueado": "Login bloqueado", "mfa-fallido": "Código MFA incorrecto",
  "mfa-activado": "MFA activado", "mfa-restablecido": "MFA restablecido", logout: "Cierre de sesión",
  "contraseña-cambiada": "Contraseña cambiada", "contraseña-restablecida": "Contraseña restablecida",
  "usuario-creado": "Usuario creado", "usuario-actualizado": "Usuario modificado",
  "equipo-creado": "Equipo agregado", "equipo-modificado": "Equipo modificado", "equipo-eliminado": "Equipo eliminado",
  "config-revertido": "Cambio revertido (regresión)", "cambio-no-autorizado": "Cambio fuera de NetAgent",
  "revision-programada": "Revisión de equipos", "revision-solicitada": "Revisión solicitada",
  "limite-gasto-cambiado": "Límite de gasto cambiado", "presupuesto-agotado": "Presupuesto agotado",
  "agente-credencial-invalida": "API key inválida",
  "api-key-configurada": "API key configurada", "api-key-eliminada": "API key quitada",
  "api-key-rechazada": "API key rechazada", "confirmacion-contraseña-fallida": "Confirmación de contraseña fallida",
};
const WARN = /^(config|egress|equipo-eliminado|usuario|mfa-restablecido|contraseña-restablecida|respaldo|cambio-no-autorizado|limite|api-key|confirmacion)/;

async function loadAudit() {
  const [entries, check] = await Promise.all([api("/api/audit"), api("/api/audit/verify")]);
  const badge = $("#audit-integrity");
  badge.className = `badge ${check.ok ? "ok" : "bad"}`;
  badge.textContent = check.ok
    ? `✓ Integridad verificada (${check.entries} entradas firmadas)`
    : `✕ BITÁCORA ALTERADA en la línea ${check.line}: ${check.error}`;
  const label = (a) => AUDIT_LABELS[a] || (a.startsWith("herramienta:") ? `Herramienta: ${a.slice(12)}` : a);
  const links = (a) =>
    a.backup && can("approver")
      ? `<div class="small">Respaldo: <a href="/api/backups/${encodeURIComponent(a.backup)}/antes">antes</a>` +
        (a.ok ? ` · <a href="/api/backups/${encodeURIComponent(a.backup)}/despues">después</a>` : "") + `</div>`
      : "";
  $("#audit-rows").innerHTML =
    entries
      .map(
        (a) => `<tr>
      <td class="mono small">${esc(new Date(a.time).toLocaleString())}</td>
      <td>${esc(a.user)}</td><td>${esc(a.device)}</td>
      <td><span class="badge ${WARN.test(a.action) ? "warn" : ""}">${esc(label(a.action))}</span></td>
      <td class="cmds">${esc((a.commands || []).join("\n"))}${a.approved_by ? `<div class="small">Aprobado por <b>${esc(a.approved_by)}</b></div>` : ""}${a.detail ? `<div class="small muted">${esc(a.detail)}</div>` : ""}${links(a)}</td>
      <td><span class="badge ${a.ok ? "ok" : "bad"}">${a.ok ? "OK" : "Error"}</span></td>
    </tr>`
      )
      .join("") || `<tr><td colspan="6" class="empty">Sin acciones registradas todavía.</td></tr>`;
}
$("#refresh-audit").addEventListener("click", loadAudit);

// ---------- usuarios ----------

let roleList = [];

async function loadUsers() {
  const [data, spend] = await Promise.all([api("/api/users"), api("/api/usage")]);
  const perUser = spend.per_user_today || {};
  roleList = data.roles;
  renderBudgets(spend);
  loadAiSettings();
  $("#role-select").innerHTML = roleList.map((r) => `<option value="${r.id}">${esc(r.name)}</option>`).join("");
  $("#user-rows").innerHTML = data.users
    .map(
      (u) => `<tr>
      <td><strong>${esc(u.username)}</strong>${u.username === me.user ? ' <span class="muted small">(tú)</span>' : ""}</td>
      <td><select class="user-role" data-user="${esc(u.username)}">${roleList
        .map((r) => `<option value="${r.id}" ${r.id === u.role ? "selected" : ""}>${esc(r.name)}</option>`)
        .join("")}</select></td>
      <td>${u.mfa ? '<span class="badge ok">Activo</span>' : '<span class="badge warn">Pendiente</span>'}</td>
      <td>${u.disabled ? '<span class="badge bad">Deshabilitado</span>' : '<span class="badge ok">Activo</span>'}
          ${u.must_change_password ? '<div class="small muted">debe cambiar contraseña</div>' : ""}</td>
      <td class="mono small">${perUser[u.username]?.requests ? `${usd(perUser[u.username].cost)} · ${perUser[u.username].requests} llamadas` +
        (perUser[u.username].cache_hit != null ? `<div class="muted">caché ${Math.round(perUser[u.username].cache_hit * 100)} %</div>` : "") : "—"}</td>
      <td><input type="number" min="0" step="0.5" class="limit-input user-limit" data-user="${esc(u.username)}"
          value="${perUser[u.username]?.custom_limit ?? ""}" placeholder="${perUser[u.username] ? usd(perUser[u.username].limit) : ""}"
          title="Vacío = usa el límite de su rol"></td>
      <td class="row-actions">
        <button class="small ghost" data-uact="pw" data-user="${esc(u.username)}">Restablecer contraseña</button>
        <button class="small ghost" data-uact="mfa" data-user="${esc(u.username)}">Restablecer MFA</button>
        <button class="small ghost ${u.disabled ? "" : "danger"}" data-uact="${u.disabled ? "enable" : "disable"}" data-user="${esc(u.username)}">${u.disabled ? "Habilitar" : "Deshabilitar"}</button>
      </td></tr>`
    )
    .join("");
}

function renderBudgets(spend) {
  const roleName = Object.fromEntries(roleList.map((r) => [r.id, r.name]));
  $("#role-limits").innerHTML = Object.entries(spend.role_limits || {})
    .filter(([role]) => role !== "viewer")
    .map(([role, value]) => `<label>${esc(roleName[role] || role)} (diario)
      <input type="number" min="0" step="0.5" class="limit-input role-limit" data-role="${role}"
        value="${value ?? ""}" placeholder="${usd(spend.default_daily)}"></label>`)
    .join("");
  $("#monthly-limit").value = spend.custom_monthly ?? "";
  $("#monthly-limit").placeholder = usd(spend.monthly_limit);
  const pct = (x) => (x == null ? "—" : `${Math.round(x * 100)} %`);
  $("#budget-stats").textContent = `Este mes: ${usd(spend.month_total)}${spend.monthly_limit > 0 ? ` de ${usd(spend.monthly_limit)}` : ""}` +
    ` · Aciertos de caché del mes: ${pct(spend.cache_hit_month)} (más alto = más barato; lo normal en conversaciones largas es más de 70 %)`;
}

async function saveLimit(key, raw) {
  const value = raw === "" ? null : Number(raw);
  try {
    const spend = await api("/api/budgets", { method: "PUT", body: JSON.stringify({ key, value }) });
    renderBudgets(spend);
    loadUsage();
  } catch (err) {
    alert(err.message);
  }
}

document.addEventListener("change", (e) => {
  if (e.target.classList.contains("role-limit")) saveLimit(`role:${e.target.dataset.role}`, e.target.value);
  if (e.target.id === "monthly-limit") saveLimit("monthly", e.target.value);
});

$("#user-rows").addEventListener("change", async (e) => {
  if (e.target.classList.contains("user-limit")) return saveLimit(`user:${e.target.dataset.user}`, e.target.value);
  if (!e.target.classList.contains("user-role")) return;
  try {
    await api(`/api/users/${encodeURIComponent(e.target.dataset.user)}`, { method: "PUT", body: JSON.stringify({ role: e.target.value }) });
  } catch (err) {
    alert(err.message);
  }
  loadUsers();
});

$("#user-rows").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-uact]");
  if (!btn) return;
  const user = btn.dataset.user;
  try {
    if (btn.dataset.uact === "pw") return openPwDialog(user);
    if (btn.dataset.uact === "mfa" && confirm(`¿Restablecer el segundo factor de ${user}? Deberá configurarlo de nuevo.`))
      await api(`/api/users/${encodeURIComponent(user)}/reset-mfa`, { method: "POST" });
    if (btn.dataset.uact === "disable" && confirm(`¿Deshabilitar a ${user}? Se cerrarán sus sesiones.`))
      await api(`/api/users/${encodeURIComponent(user)}`, { method: "PUT", body: JSON.stringify({ disabled: true }) });
    if (btn.dataset.uact === "enable")
      await api(`/api/users/${encodeURIComponent(user)}`, { method: "PUT", body: JSON.stringify({ disabled: false }) });
  } catch (err) {
    alert(err.message);
  }
  loadUsers();
});

$("#add-user").addEventListener("click", () => {
  $("#user-form").reset();
  $("#user-form .error").textContent = "";
  $("#user-dialog").showModal();
});

$("#user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/users", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(e.target))) });
    $("#user-dialog").close();
    loadUsers();
  } catch (err) {
    e.target.querySelector(".error").textContent = err.message;
  }
});

// ---------- API key de Anthropic (solo admin) ----------

let aiKeyMode = "set"; // "set" = configurar/cambiar · "delete" = quitar la del panel

async function loadAiSettings() {
  if (!can("admin")) return;
  let s;
  try {
    s = await api("/api/settings/anthropic");
  } catch {
    return;
  }
  const status = { ok: "✅ funcionando", invalid: "❌ rechazada por Anthropic", missing: "⚠ sin configurar" }[s.status] || s.status;
  const source = s.source === "panel"
    ? `configurada desde el panel: <code>${esc(s.panel.masked)}</code> (por ${esc(s.panel.updated_by)}, ${new Date(s.panel.updated_at).toLocaleString()})`
    : s.source === "env" ? "tomada del archivo <code>.env</code> del servidor" : "no hay ninguna configurada";
  $("#ai-key-status").innerHTML = `Estado: <b>${status}</b> · ${source} · modelo <code>${esc(me.model)}</code>`;
  $("#ai-key-set").textContent = s.source === "none" ? "Configurar API key" : "Cambiar API key";
  $("#ai-key-del").classList.toggle("hidden", s.source !== "panel");
}

function openAiKeyDialog(mode) {
  aiKeyMode = mode;
  const form = $("#ai-key-form");
  form.reset();
  form.querySelector(".error").textContent = "";
  const del = mode === "delete";
  $("#ai-key-title").textContent = del ? "Quitar la API key del panel" : "Configurar API key de Anthropic";
  $("#ai-key-label").classList.toggle("hidden", del);
  $("#ai-key-help").textContent = del
    ? "NetAgent volverá a usar ANTHROPIC_API_KEY del archivo .env (si existe); si no, el agente quedará desactivado."
    : "Créala en platform.claude.com, idealmente en un workspace dedicado a NetAgent con límite de gasto.";
  form.api_key.required = !del;
  $("#ai-key-submit").textContent = del ? "Quitar" : "Verificar y guardar";
  $("#ai-key-dialog").showModal();
}

$("#ai-key-set").addEventListener("click", () => openAiKeyDialog("set"));
$("#ai-key-del").addEventListener("click", () => openAiKeyDialog("delete"));

$("#ai-key-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = Object.fromEntries(new FormData(e.target));
  const btn = $("#ai-key-submit");
  btn.disabled = true;
  btn.textContent = aiKeyMode === "delete" ? "Quitando…" : "Verificando con Anthropic…";
  try {
    if (aiKeyMode === "delete") {
      await api("/api/settings/anthropic", { method: "DELETE", body: JSON.stringify({ password: f.password }) });
    } else {
      await api("/api/settings/anthropic", { method: "PUT", body: JSON.stringify({ api_key: f.api_key, password: f.password }) });
    }
    e.target.reset(); // la key no queda en el formulario
    $("#ai-key-dialog").close();
    applyAgentStatus(await api("/api/agent/status"));
    loadAiSettings();
  } catch (err) {
    e.target.querySelector(".error").textContent = err.message;
  } finally {
    btn.disabled = false;
    btn.textContent = aiKeyMode === "delete" ? "Quitar" : "Verificar y guardar";
  }
});

function openPwDialog(user = null) {
  pwTarget = user;
  const form = $("#pw-form");
  form.reset();
  form.querySelector(".error").textContent = "";
  $("#pw-title").textContent = user ? `Restablecer contraseña de ${user}` : "Cambiar mi contraseña";
  $("#pw-current-label").classList.toggle("hidden", !!user);
  form.current.required = !user;
  $("#pw-dialog").showModal();
}
$("#change-password").addEventListener("click", () => openPwDialog());

$("#pw-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = Object.fromEntries(new FormData(e.target));
  try {
    if (pwTarget) {
      await api(`/api/users/${encodeURIComponent(pwTarget)}/reset-password`, { method: "POST", body: JSON.stringify({ password: f.new }) });
    } else {
      await api("/api/password", { method: "POST", body: JSON.stringify({ current: f.current, new: f.new }) });
    }
    $("#pw-dialog").close();
    if (pwTarget) loadUsers();
  } catch (err) {
    e.target.querySelector(".error").textContent = err.message;
  }
});

// ---------- chat ----------

const log = $("#chat-log");
let busy = false;

function addMsg(cls, html) {
  const div = document.createElement("div");
  div.className = cls;
  div.innerHTML = html;
  log.appendChild(div);
  log.scrollTop = log.scrollHeight;
  return div;
}

function toolLabel(name, input) {
  const args = Object.entries(input || {})
    .map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(" ; ") : v}`)
    .join(", ");
  return `${name}(${args})`;
}

function handleEvent(ev, state) {
  if (ev.type === "text") {
    addMsg("msg agent", md(ev.text));
  } else if (ev.type === "tool") {
    state.tools[ev.id] = addMsg(
      "tool running",
      `<details><summary><span class="status">●</span>${esc(toolLabel(ev.name, ev.input))}</summary><pre>Ejecutando…</pre></details>`
    );
  } else if (ev.type === "tool_result") {
    const el = state.tools[ev.id];
    if (el) {
      el.className = `tool ${ev.error ? "fail" : "ok"}`;
      el.querySelector(".status").textContent = ev.error ? "✕" : "✓";
      el.querySelector("pre").textContent = ev.output;
    }
  } else if (ev.type === "approval") {
    state.approvals[ev.id] = addMsg("approval", approvalCard(ev, { inChat: true }));
    loadApprovals();
  } else if (ev.type === "approval_result") {
    const el = state.approvals[ev.id];
    const who = ev.decided_by ? ` por ${esc(ev.decided_by)}` : " (sin respuesta a tiempo)";
    if (el) el.querySelector(".buttons").innerHTML = ev.approved ? `<b>✓ Aprobado${who}</b>` : `<b>✕ Rechazado${who}</b>`;
    loadApprovals();
  } else if (ev.type === "usage") {
    loadUsage();
  } else if (ev.type === "agent_status") {
    applyAgentStatus(ev);
  } else if (ev.type === "error") {
    addMsg("msg error", esc(ev.message));
  }
}

async function sendChat(text) {
  if (busy || !text.trim() || !can("operator") || !agentReady) return;
  busy = true;
  $("#chat-send").disabled = true;
  log.querySelector(".intro")?.remove();
  addMsg("msg user", esc(text));
  const thinking = addMsg("thinking", "Trabajando…");
  const state = { tools: {}, approvals: {} };
  try {
    const res = await fetch("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-NetAgent": "1" },
      body: JSON.stringify({ message: text }),
    });
    if (res.status === 401) return showLogin("password");
    if (!res.ok) throw new Error((await res.json()).detail || res.statusText);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let idx;
      while ((idx = buffer.indexOf("\n\n")) >= 0) {
        const chunk = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        if (chunk.startsWith("data: ")) {
          const ev = JSON.parse(chunk.slice(6));
          if (ev.type !== "done") handleEvent(ev, state);
          log.appendChild(thinking);
          log.scrollTop = log.scrollHeight;
        }
      }
    }
  } catch (err) {
    addMsg("msg error", esc(err.message));
  } finally {
    thinking.remove();
    busy = false;
    $("#chat-send").disabled = !agentReady;
  }
}

$("#chat-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const input = $("#chat-input");
  const text = input.value;
  input.value = "";
  sendChat(text);
});
$("#chat-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    $("#chat-form").requestSubmit();
  }
});
log.addEventListener("click", (e) => {
  if (e.target.classList.contains("chip")) sendChat(e.target.textContent);
});
$("#chat-reset").addEventListener("click", async () => {
  await api("/api/chat/reset", { method: "POST" });
  log.innerHTML = "";
  addMsg("msg agent", "Conversación nueva. ¿En qué te ayudo?");
});

// ---------- inicio ----------

api("/api/me").then(route).catch(() => showLogin("password"));
setInterval(() => {
  if (!$("#app-view").classList.contains("hidden"))
    api("/api/status").then((s) => ((statusMap = s), renderDevices())).catch(() => {});
}, 30000);
