const state = { page: "overview", events: [], alerts: [], filter: "all", search: "", health: {}, overview: {}, knownAlerts: null, soundEnabled: false, audioContext: null };
const $ = (id) => document.getElementById(id);
const escapeHtml = (value = "") => String(value).replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;", "'":"&#39;"}[c]));
const fmtTime = (value) => value ? new Intl.DateTimeFormat("ar-EG", { hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(new Date(value)) : "—";
const fmtDate = (value) => value ? new Intl.DateTimeFormat("ar-EG", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }).format(new Date(value)) : "—";
const scenarioNames = { normal: "رحلة طبيعية", gps_spoofing: "خلل سلامة GPS", signal_jamming: "ضعف رابط الاتصال", unauthorized_access: "محاولة دخول متكررة", command_link_loss: "فقد رابط التحكم", unauthorized_command: "أمر تحكم غير مصرح", geofence_anomaly: "تجاوز النطاق الجغرافي", gps_position_jump: "قفزة GPS غير منطقية" };
const datasetClassNames = { benign: "سليم حسب تصنيف الدراسة", DoS: "DoS حسب تصنيف الدراسة", "DoS attack": "DoS attack حسب تصنيف الدراسة", Replay: "Replay حسب تصنيف الدراسة", evil_twin: "Evil Twin حسب تصنيف الدراسة", FDI: "False Data Injection حسب تصنيف الدراسة" };
const severityLabel = (score) => Number(score) >= 85 ? "مرتفع" : "متوسط";

async function api(path, options = {}) {
  const { timeoutMs = 45000, ...requestOptions } = options;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response;
  try {
    response = await fetch(`/api${path}`, { headers: { "Content-Type": "application/json" }, ...requestOptions, signal: controller.signal });
  } catch (error) {
    if (error.name === "AbortError") throw new Error("استغرق الفحص وقتًا طويلًا. تأكد أن خدمات Docker تعمل ثم حاول مرة أخرى.");
    throw new Error("لم أستطع الاتصال بخدمة الفحص. تحقق من Docker وحاول مرة أخرى.");
  } finally { clearTimeout(timer); }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || "تعذر الاتصال بالخدمة.");
  return body;
}

function showToast(message, kind = "") {
  const toast = $("toast"); toast.textContent = message; toast.className = `toast show ${kind}`;
  clearTimeout(showToast.timer); showToast.timer = setTimeout(() => toast.className = "toast", 4200);
}

function setPage(page) {
  state.page = page;
  document.querySelectorAll(".page-section").forEach((el) => el.classList.toggle("visible", el.id === `page-${page}`));
  document.querySelectorAll(".nav-item").forEach((el) => el.classList.toggle("active", el.dataset.page === page));
  $("breadcrumb-current").textContent = ({ overview: "نظرة عامة", alerts: "مركز التنبيهات", events: "سجل الرحلات", ingest: "استيراد سجلّات" })[page];
  if (page === "events") renderEvents();
  if (page === "alerts") renderAlerts();
}

function renderOverview() {
  const high = state.overview.high_risk ?? state.alerts.filter((a) => Number(a.risk_score) >= 80).length;
  $("metric-events").textContent = Number($("metric-events").dataset.value || 0).toLocaleString("ar-EG");
  $("metric-open").textContent = state.alerts.filter((a) => a.status === "open").length.toLocaleString("ar-EG");
  $("metric-risk").textContent = high.toLocaleString("ar-EG");
  const aiReady = state.health.ollama;
  $("metric-ai").textContent = aiReady ? "جاهز" : "متوقف";
  $("metric-ai-caption").textContent = aiReady ? `نموذج ${state.health.model || "محلي"}` : "فعّله لتحليل التنبيهات";
  $("nav-alert-count").textContent = String(state.alerts.filter((a) => a.status === "open").length);
  $("last-updated").textContent = `آخر تحديث ${fmtTime(new Date().toISOString())}`;
  renderFleet(); renderOverviewAlerts(); drawChart();
}

function renderFleet() {
  const drones = [...new Set(state.events.map((event) => event.drone_id).filter((id) => id && id !== "UNKNOWN"))].slice(0, 5);
  if (!drones.length) {
    $("fleet-list").innerHTML = `<div class="empty-state">لا توجد معرّفات طائرات بعد. ارفع ملف سجلات أولًا.</div>`;
    return;
  }
  $("fleet-list").innerHTML = drones.map((id) => {
    const latest = state.events.find((event) => event.drone_id === id);
    const bad = latest && state.alerts.some((alert) => (alert.evidence || []).some((item) => item.event_id === latest.event_id));
    const signal = latest?.signal?.strength ?? "—";
    return `<div class="fleet-row"><span class="drone-glyph ${bad ? "warn" : ""}">⌁</span><div class="fleet-info"><b>${escapeHtml(id)}</b><small>${escapeHtml(latest?.event_type || "سجل مرفوع")}</small></div><div class="signal-level"><span>${signal}${signal === "—" ? "" : "%"}</span><i class="signal-track"><b style="width:${Number(signal) || 0}%"></b></i></div><span class="fleet-state ${bad ? "state-warn" : "state-ok"}">${bad ? "مراجعة" : "وصل سجل"}</span></div>`;
  }).join("");
}

function alertCard(alert, compact = false) {
  const id = escapeHtml(alert.id || "");
  const already = Boolean(alert.ai_generated);
  const details = alert.recommendations && alert.recommendations !== "Pending analysis" ? `<div class="ai-inline"><span>✳ تحليل Ollama</span><p>${escapeHtml(alert.summary)}</p><p>${escapeHtml(alert.recommendations).replace(/\n/g, " · ")}</p></div>` : "";
  return `<article class="alert-card ${compact ? "compact" : ""}"><div class="alert-severity ${Number(alert.risk_score) >= 85 ? "severity-high" : "severity-med"}"><span>!</span></div><div class="alert-main"><div class="alert-title-line"><h4>${escapeHtml(alert.rule_name || "تنبيه أمني")}</h4><span class="risk-pill ${Number(alert.risk_score) >= 85 ? "risk-high" : "risk-med"}">${severityLabel(alert.risk_score)} · ${escapeHtml(alert.risk_score ?? "—")}</span></div><p class="alert-summary">${escapeHtml(alert.summary || "تم رصد حدث يستحق المراجعة.")}</p><div class="alert-meta"><span>⌁ ${escapeHtml(alert.drone_id || "—")}</span><span>◷ ${fmtDate(alert["@timestamp"])}</span><span class="rule-id">${escapeHtml(alert.rule_id || "RULE")}</span></div>${details}${compact ? "" : `<div class="alert-actions"><button class="ai-action ${already ? "done" : ""}" data-analyze="${id}" ${already ? "disabled" : ""}>✳ ${already ? "تم التحليل" : "حلل بواسطة Ollama"}</button><span class="evidence-count">${Array.isArray(alert.evidence) ? alert.evidence.length : 0} أدلة مرتبطة</span></div>`}</div></article>`;
}

function renderOverviewAlerts() {
  const list = state.alerts.slice(0, 3);
  $("overview-alerts").innerHTML = list.length ? list.map((a) => alertCard(a, true)).join("") : `<div class="empty-state"><span>✓</span><b>لا توجد تنبيهات من السجلات المرفوعة</b><small>ارفع ملفًا لتحليله. لا توجد مراقبة تلقائية للدرون.</small></div>`;
}

function renderAlerts() {
  const needle = state.search.trim().toLowerCase();
  const filtered = state.alerts.filter((a) => {
    const text = `${a.drone_id} ${a.rule_name} ${a.summary} ${a.rule_id}`.toLowerCase();
    return (!needle || text.includes(needle)) && (state.filter === "all" || (state.filter === "open" && a.status === "open") || (state.filter === "ai" && a.ai_generated));
  });
  $("alerts-full").innerHTML = filtered.length ? filtered.map((a) => alertCard(a)).join("") : `<div class="empty-state"><span>⌕</span><b>مفيش تنبيهات مطابقة</b><small>جرّب تغيير البحث أو الفلتر.</small></div>`;
  document.querySelectorAll("[data-analyze]").forEach((button) => button.addEventListener("click", () => analyze(button.dataset.analyze, button)));
}

function renderEvents() {
  const rows = state.events.map((e) => {
    const scenario = e.dataset_class ? datasetClassNames[e.dataset_class] || `${e.dataset_class} · تصنيف بحثي` : scenarioNames[e.scenario] || e.event_type || "telemetry";
    const signal = e.signal?.strength ?? "—";
    const gps = e.gps ? `${Number(e.gps.lat).toFixed(3)}, ${Number(e.gps.lon).toFixed(3)}` : "—";
    const bad = state.alerts.some((alert) => (alert.evidence || []).some((item) => item.event_id === e.event_id));
    return `<tr><td class="time-cell">${fmtTime(e["@timestamp"])}</td><td><b class="drone-id">${escapeHtml(e.drone_id)}</b></td><td><span class="scenario-tag ${bad ? "scenario-bad" : ""}">${escapeHtml(scenario)}</span></td><td class="mono-cell">${escapeHtml(gps)}</td><td><span class="signal-cell"><i><b style="width:${Number(signal) || 0}%"></b></i>${signal}${signal === "—" ? "" : "%"}</span></td><td><span class="event-state ${bad ? "event-alert" : "event-ok"}">${bad ? "مؤشر للمراجعة" : "لا مؤشر معروف"}</span></td></tr>`;
  });
  $("events-body").innerHTML = rows.length ? rows.join("") : `<tr><td colspan="6" class="empty-state">لا توجد سجلات بعد.</td></tr>`;
  $("event-total").textContent = `${state.events.length.toLocaleString("ar-EG")} حدث`;
}

function drawChart() {
  const canvas = $("traffic-chart"); if (!canvas) return;
  const rect = canvas.getBoundingClientRect(); if (rect.width < 10) return;
  const dpr = window.devicePixelRatio || 1; canvas.width = rect.width * dpr; canvas.height = rect.height * dpr;
  const ctx = canvas.getContext("2d"); ctx.scale(dpr, dpr);
  const w = rect.width, h = rect.height, pad = { top: 12, right: 8, bottom: 8, left: 8 };
  ctx.clearRect(0, 0, w, h);
  ctx.strokeStyle = "rgba(148,163,184,.12)"; ctx.lineWidth = 1;
  for (let i = 0; i < 4; i++) { const y = pad.top + (h - pad.top - pad.bottom) * i / 3; ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(w - pad.right, y); ctx.stroke(); }
  const bins = Array(24).fill(0), bad = Array(24).fill(0), now = Date.now();
  const alertedEvents = new Set(state.alerts.flatMap((alert) => (alert.evidence || []).map((item) => item.event_id).filter(Boolean)));
  for (const e of state.events) { const age = (now - new Date(e["@timestamp"]).getTime()) / (30 * 60 * 1000); const i = 23 - Math.floor(age * 24); if (i >= 0 && i < 24) { bins[i]++; if (alertedEvents.has(e.event_id)) bad[i]++; } }
  const max = Math.max(4, ...bins), x = (i) => pad.left + (w - pad.left - pad.right) * i / 23, y = (v) => h - pad.bottom - (h - pad.top - pad.bottom) * (v / max);
  const line = (arr, color, fill) => { ctx.beginPath(); arr.forEach((v, i) => i ? ctx.lineTo(x(i), y(v)) : ctx.moveTo(x(i), y(v))); ctx.strokeStyle = color; ctx.lineWidth = 2.5; ctx.lineJoin = "round"; ctx.stroke(); if (fill) { ctx.lineTo(x(23), h); ctx.lineTo(x(0), h); ctx.closePath(); const g = ctx.createLinearGradient(0, pad.top, 0, h); g.addColorStop(0, fill); g.addColorStop(1, "rgba(50,213,224,0)"); ctx.fillStyle = g; ctx.fill(); } };
  line(bins, "#b9ec64", "rgba(185,236,100,.16)"); line(bad, "#ff6e68", null);
}

async function analyze(id, button) {
  if (!state.health.ollama) { showToast("Ollama مش شغال. افتح طريقة التفعيل من الشريط الجانبي.", "warning"); return; }
  button.disabled = true; button.classList.add("loading"); button.textContent = "جارٍ التحليل…";
  try { await api(`/alerts/${encodeURIComponent(id)}/analyze`, { method: "POST", timeoutMs: 260000 }); await loadData(); showToast("اكتمل التحليل وحُفظ في التنبيه.", "success"); }
  catch (error) { button.disabled = false; button.classList.remove("loading"); button.textContent = "✳ حلل بواسطة Ollama"; showToast(error.message, "error"); }
}

async function loadData() {
  try {
    const [health, overview, events, alerts] = await Promise.all([api("/health"), api("/overview"), api("/events?limit=60"), api("/alerts?limit=200")]);
    const currentIds = new Set(alerts.filter((a) => a.status === "open" && Number(a.risk_score) >= 80).map((a) => a.id));
    if (state.knownAlerts !== null) {
      const fresh = [...currentIds].filter((id) => !state.knownAlerts.has(id));
      if (fresh.length) {
        if (state.soundEnabled) playAlertSound();
        showToast(`تنبيه أمني جديد (${fresh.length}). افتح مركز التنبيهات للمراجعة.`, "warning");
      }
    }
    state.knownAlerts = currentIds;
    state.health = health; state.events = events; state.alerts = alerts; state.overview = overview;
    $("metric-events").dataset.value = String(overview.events_15m || 0);
    $("connection-text").textContent = !health.elasticsearch ? "Elastic غير متاح" : health.elastic_rules ? "Elastic متصل · قواعد الكشف جاهزة · لا اتصال بالدرون" : "Elastic متصل لكن قواعد الكشف لم تجهز";
    $("connection-dot").classList.toggle("offline", !health.elasticsearch || !health.elastic_rules);
    $("ollama-side-status").textContent = health.ollama ? "متصل" : "غير متصل";
    $("ollama-side-status").classList.toggle("online", health.ollama);
    renderOverview(); renderAlerts(); renderEvents();
  } catch (error) {
    $("connection-text").textContent = "تعذر الوصول للخادم"; $("connection-dot").classList.add("offline");
    showToast(error.message || "تعذر تحميل بيانات النظام.", "error");
  }
}

async function playAlertSound() {
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return;
    state.audioContext ||= new Ctx();
    if (state.audioContext.state === "suspended") await state.audioContext.resume();
    // Strong, clearly synthetic emergency siren; no explosion/impact effect or external audio.
    const limiter = state.audioContext.createDynamicsCompressor();
    limiter.threshold.setValueAtTime(-9, state.audioContext.currentTime);
    limiter.knee.setValueAtTime(8, state.audioContext.currentTime);
    limiter.ratio.setValueAtTime(12, state.audioContext.currentTime);
    limiter.attack.setValueAtTime(0.003, state.audioContext.currentTime);
    limiter.release.setValueAtTime(0.18, state.audioContext.currentTime);
    limiter.connect(state.audioContext.destination);
    [0, 1.2, 2.4].forEach((delay) => {
      const osc = state.audioContext.createOscillator(), gain = state.audioContext.createGain();
      const start = state.audioContext.currentTime + delay;
      osc.type = "sawtooth";
      osc.frequency.setValueAtTime(430, start);
      osc.frequency.linearRampToValueAtTime(1450, start + 0.42);
      osc.frequency.linearRampToValueAtTime(430, start + 0.92);
      gain.gain.setValueAtTime(0.0001, state.audioContext.currentTime + delay);
      gain.gain.exponentialRampToValueAtTime(0.98, start + 0.05);
      gain.gain.setValueAtTime(0.98, start + 0.82);
      gain.gain.exponentialRampToValueAtTime(0.0001, start + 1.02);
      osc.connect(gain); gain.connect(limiter);
      osc.start(start); osc.stop(start + 1.04);
    });
  } catch (_) { showToast("المتصفح لم يسمح بتشغيل الصوت. اضغط زر الصوت مرة أخرى.", "warning"); }
}

document.querySelectorAll("[data-page]").forEach((button) => button.addEventListener("click", () => setPage(button.dataset.page)));
document.querySelectorAll("[data-jump]").forEach((button) => button.addEventListener("click", () => setPage(button.dataset.jump)));
document.querySelectorAll(".filter-chip").forEach((button) => button.addEventListener("click", () => { state.filter = button.dataset.filter; document.querySelectorAll(".filter-chip").forEach((b) => b.classList.toggle("active", b === button)); renderAlerts(); }));
$("alert-search").addEventListener("input", (event) => { state.search = event.target.value; renderAlerts(); });
$("refresh-button").addEventListener("click", () => { loadData(); showToast("تم تحديث البيانات.", "success"); });
$("sound-button").addEventListener("click", async () => {
  state.soundEnabled = !state.soundEnabled;
  const button = $("sound-button");
  button.setAttribute("aria-pressed", String(state.soundEnabled));
  button.classList.toggle("enabled", state.soundEnabled);
  button.querySelector("span").textContent = state.soundEnabled ? "الصوت مفعّل" : "الصوت مغلق";
  if (state.soundEnabled) { await playAlertSound(); showToast("تم تفعيل صوت التنبيهات.", "success"); }
});
const modal = $("ai-modal"); $("ai-howto").addEventListener("click", () => { modal.classList.add("open"); modal.setAttribute("aria-hidden", "false"); });
$("modal-close").addEventListener("click", () => { modal.classList.remove("open"); modal.setAttribute("aria-hidden", "true"); });
modal.addEventListener("click", (e) => { if (e.target === modal) { modal.classList.remove("open"); modal.setAttribute("aria-hidden", "true"); } });
let chosenFile = null;
const fileInput = $("log-file"), dropZone = $("drop-zone"), uploadButton = $("upload-button");
function chooseFile(file) {
  if (!file) return;
  chosenFile = file;
  $("selected-file").textContent = `${file.name} · ${(file.size / 1024).toFixed(1)} KB`;
  uploadButton.disabled = file.size > 10 * 1024 * 1024;
  if (file.size > 10 * 1024 * 1024) showToast("حجم الملف أكبر من الحد المسموح 10 ميجابايت.", "error");
}
dropZone.addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", () => chooseFile(fileInput.files[0]));
dropZone.addEventListener("dragover", (event) => { event.preventDefault(); dropZone.classList.add("dragging"); });
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragging"));
dropZone.addEventListener("drop", (event) => { event.preventDefault(); dropZone.classList.remove("dragging"); chooseFile(event.dataTransfer.files[0]); });
uploadButton.addEventListener("click", async () => {
  if (!chosenFile) return;
  uploadButton.disabled = true; uploadButton.textContent = "جارٍ الفحص والاستيراد…";
  const result = $("ingest-result"); result.className = "ingest-result"; result.textContent = "";
  try {
    const response = await api(`/ingest?filename=${encodeURIComponent(chosenFile.name)}`, { method: "POST",
      headers: { "Content-Type": chosenFile.type || "application/octet-stream" }, body: chosenFile });
    result.className = `ingest-result visible ${state.health.elastic_rules ? "success" : "error"}`;
    const message = state.health.elastic_rules ? response.message : "تم حفظ السجلات، لكن قواعد Elastic غير جاهزة؛ لن يظهر تنبيه حتى يصلح اتصال Kibana بقواعد الكشف.";
    result.innerHTML = `<b>${state.health.elastic_rules ? "تم الاستيراد" : "السجلات محفوظة والكشف متوقف"}</b><p>${escapeHtml(message)}</p><button type="button" id="go-alerts">افتح التنبيهات</button>`;
    $("go-alerts").addEventListener("click", () => setPage("alerts"));
    await loadData(); showToast("انتهى فحص الملف.", "success");
  } catch (error) {
    result.className = "ingest-result visible error"; result.innerHTML = `<b>تعذر استيراد الملف</b><p>${escapeHtml(error.message)}</p>`;
  } finally {
    uploadButton.disabled = !chosenFile; uploadButton.innerHTML = 'افحص واستورد السجلات <span>←</span>';
  }
});
window.addEventListener("resize", drawChart);
loadData(); setInterval(loadData, 5000);

