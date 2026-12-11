"use strict";

const $ = (s) => document.querySelector(s);
const esc = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const labels = {
  overview: "Обзор",
  profiles: "Сервисы и домены",
  tune: "Подбор стратегий",
  logs: "Журнал",
  settings: "Настройки",
  device: "Роутер",
  updates: "Обновления",
  apps: "Приложения",
  connect: "Первый запуск",
  adaptive: "Коробки обхода",
  strategies: "Каталог методов",
  telegram: "Туннель Telegram",
  subscriptions: "Подписки VPS",
  doq: "DNS и Smart DNS",
};
let state,
  page = "overview",
  token = sessionStorage.getItem("pilot-token") || "",
  toastTimer;
document.addEventListener("visibilitychange",()=>document.documentElement.classList.toggle("page-hidden",document.hidden));
const panelNotifications=[];
let signedIn = false,
  authInfo = { configured: true },
  networkInfo;

const pollingEndpoints = new Set(["telegram/tunnel", "telegram/routes", "device", "adaptive", "preflight", "updates", "updates/sources", "router-apps"]);
async function api(path, method = "GET", data, signal) {
  const session = panelSession;
  const deadline = !signal && method === "GET" && pollingEndpoints.has(path.split("?", 1)[0]) ? new AbortController() : null;
  const timeout = deadline ? setTimeout(() => deadline.abort(), 30000) : null;
  try {
    const response = await fetch(`/api/${path}`, {
      method,
      signal: signal || deadline?.signal,
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: data === undefined ? undefined : JSON.stringify(data),
    });
    if (!response.ok) {
      if (response.status === 401 && session === panelSession) logout();
      const body = await response.json().catch(() => ({}));
      const error = new Error(body.error || `HTTP ${response.status}`);
      error.status = response.status;
      throw error;
    }
    return await response.json();
  } finally {
    if (deadline) clearTimeout(timeout);
  }
}
function notify(message, error = false) {
  const msg=String(message).slice(0,500);
  if(signedIn&&(panelNotifications[0]?.message!==msg||panelNotifications[0]?.error!==error)){panelNotifications.unshift({message:msg,error,at:new Date().toLocaleTimeString("ru-RU")});if(panelNotifications.length>50)panelNotifications.pop();renderNotifications();}
  const toast = $("#toast");
  toast.textContent = message;
  toast.className = `toast${error ? " error" : ""}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.add("hidden"), 6000);
}
async function logout() {
  stopUpdateMonitor();
  panelNotifications.length=0;
  document.dispatchEvent(new Event("pilot-logout"));
  signedIn = false;
  panelSession++;
  refreshSerial++;
  cancelBatch();
  singleCheck?.abort();
  batchMessage = "";
  lastContact = 0;
  lostContact = false;
  $("#connection-banner").hidden = true;
  adaptiveData = null;
  adaptiveDrafts.clear();
  adaptiveDetails.clear();
  profileDrafts.clear();
  profileOpen.clear();
  checkOpen.clear();cpuSamples.length=0;deviceData=null;
  videoProbeReport=null; videoProbeBusy=false;
  serviceCatalogQuery = ""; serviceCatalogOpen = false; selectedTuneProfile = "";
  preflightCached="";preflightUpdated=0;
  token = "";
  sessionStorage.removeItem("pilot-token");
  $("#shell").classList.add("hidden");
  $("#login").classList.remove("hidden");
  $("#login-submit").disabled = true;
  try {
    await fetch("/auth/logout", { method: "POST" });
    await loadAuth();
  } catch (e) {
    $("#login-error").textContent = e.message;
  } finally {
    $("#login-submit").disabled = false;
  }
}
function strategyName(id) {
  return state.strategies.find((s) => s.id === id)?.name || id;
}
const familyLabels = {
  direct: "Без вмешательства",
  split: "Разделение (Split)",
  disorder: "Изменение порядка (Disorder)",
  fake: "Fake",
  hostfake: "HostFake",
  overlap: "SEQ overlap",
  other: "Другие методы",
};
function methodGroups() {
  return Object.entries(familyLabels)
    .map(([id, name]) => ({
      id,
      name,
      methods: state.strategies.filter(
        (s) => (s.family === "split" && s.actions?.some(a=>a.startsWith("multidisorder:")) ? "disorder" : (s.family || (s.id === "none" ? "direct" : "other"))) === id,
      ),
    }))
    .filter((g) => g.methods.length);
}
function strategyOptions(selected) {
  return methodGroups()
    .map(
      (g) =>
        `<optgroup label="${esc(g.name)}">${g.methods.map((s) => `<option value="${esc(s.id)}" ${s.id === selected ? "selected" : ""}>${esc(s.name)}</option>`).join("")}</optgroup>`,
    )
    .join("");
}
let methodQuery="", methodFamily="all";
const methodOpen=new Map(),trialOpen=new Map();
function methodResults(){
 const query=methodQuery.trim().toLowerCase();
 return methodGroups().filter(g=>methodFamily==="all"||methodFamily===g.id).map(g=>({...g,methods:g.methods.filter(m=>[m.id,m.name,m.description,g.name].join(" ").toLowerCase().includes(query))})).filter(g=>g.methods.length).map(g=>`<details class="panel method-family" data-method-view="family/${esc(g.id)}" ${methodOpen.get("family/"+g.id)||query?"open":""}><summary>${esc(g.name)} · ${g.methods.length}</summary>${g.methods.map(m=>`<details class="method-item" data-method-view="method/${esc(m.id)}" ${methodOpen.get("method/"+m.id)?"open":""}><summary>${esc(m.name)}</summary><p>${esc(m.description)}</p>${m.actions?.length?`<pre>${esc(m.actions.join("\n"))}</pre>`:'<p>Обычное соединение без изменения пакетов.</p>'}</details>`).join("")}</details>`).join("")||'<p class="subtle">Методы не найдены.</p>';
}
function strategyCatalog(){return heading("Каталог методов","Семейства и параметры раскрываются по нажатию. Наличие метода не гарантирует доступ.")+`<div class="panel"><strong>Всего вариантов: ${state.strategies.length}</strong><p class="subtle">Встроенные: ${state.strategies.filter(m=>!m.id.startsWith("net-")).length} · из загруженного каталога: ${state.strategies.filter(m=>m.id.startsWith("net-")).length}. Без вмешательства — контрольный вариант, не обход.</p><p>${methodGroups().map(g=>`${esc(g.name)}: ${g.methods.length}`).join(" · ")}</p></div><div class="panel method-toolbar"><label>Поиск<input id="method-search" type="search" value="${esc(methodQuery)}" placeholder="Название или семейство"></label><label>Семейство<select id="method-family"><option value="all">Все семейства (${state.strategies.length})</option>${methodGroups().map(g=>`<option value="${esc(g.id)}" ${methodFamily===g.id?"selected":""}>${esc(g.name)} (${g.methods.length})</option>`).join("")}</select></label></div><div class="method-list" id="method-results">${methodResults()}</div>`;}
function bindMethodViews(){document.querySelectorAll("[data-method-view]").forEach(el=>el.addEventListener("toggle",()=>methodOpen.set(el.dataset.methodView,el.open)));}
function bindTrials(){document.querySelectorAll("[data-trial]").forEach(el=>el.addEventListener("toggle",()=>trialOpen.set(el.dataset.trial,el.open)));}
function badge(text, kind = "") {
  return `<span class="badge ${kind}">${esc(text)}</span>`;
}
function heading(title, subtitle, actions = "") {
  return `<div class="page-heading"><div><div class="eyebrow">ВАША СЕТЬ · ВАШИ ПРАВИЛА</div><h1>${esc(title)}</h1><p>${esc(subtitle)}</p></div><div class="heading-actions">${actions}</div></div>`;
}
function logo(p) {
  return `<div class="service-logo ${p.id === "discord" ? "discord" : ""}">${p.id === "youtube" ? "▶" : p.id === "discord" ? "◒" : esc(p.name[0])}</div>`;
}
function domainStageName(stage,reason){if(stage==="waiting")return ({resources:"Ждём свободные ресурсы",switch_budget:"Ждём лимит смен",time_slice:"Поиск продолжится"})[reason]||"Ожидание продолжения";return ({direct:"Проверка напрямую",search:"Испытание методов",confirm:"Подтверждение",applied:"Метод применён",verified:"Видеофрагмент проверен",unmeasured:"Недостаточно данных",exhausted:"Каталог проверен",waiting:"Поиск на паузе",cancelled:"Поиск остановлен",error:"Не удалось применить"})[stage]||stage;}
function domainReasonHelp(d){return ({
 client_hello_missing:"Открой этот сервис на проблемном устройстве. Pilot ждёт свежий образец ошибочного TLS-подключения и повторит проверку автоматически.",
 client_hello:"Форма TLS-подключения пока не позволяет завершить проверку. Открой сервис повторно на том же устройстве; поиск продолжится автоматически.",
 execution_unconfirmed:"Движок не подтвердил выполнение пробного метода. Pilot повторит этот кандидат автоматически; если причина повторяется, выгрузи диагностику.",
 resources:"Поиск ждёт снижения нагрузки роутера и продолжится автоматически.",
 http_response:"Сервер ответил, но контрольный адрес не прошёл проверку кода или содержимого. Для CDN может требоваться адрес конкретного ресурса; такой ответ не подтверждает работу сервиса.",
 dns:"Не удалось разрешить имя. Проверь DNS роутера; после паузы Pilot повторит проверку.",
 certificate:"Не прошла проверка сертификата. Проверь время на роутере и сертификат сайта; проверка TLS остаётся включённой.",
 probe_unmeasured:"Проба не дала достоверного результата. Подробности ниже; при повторении выгрузи диагностику.",
 video_url_required:"Для Googlevideo нужен подтверждённый видеозапрос. Текущий метод сохранён.",
 video_scope:"Контрольный фрагмент Googlevideo проверяется по HTTPS на порту 443.",
 video_source:"Не удалось получить или использовать временный адрес видео. Текущий метод сохранён. Pilot повторит получение адреса.",
 video_response:"Googlevideo не передал полный контрольный видеофрагмент. Текущий метод сохранён.",
 video_mismatch:"Байты контрольного фрагмента различаются между пробами. Текущий метод сохранён.",
 mixed_direct:"Прямые подключения дали разные результаты. Pilot повторит проверку после паузы.",
 time_slice:"Порция поиска завершена. Следующая попытка продолжится с того же кандидата; другие домены тоже получат очередь.",
 switch_budget:"Достигнут лимит смен рабочего метода. Поиск продолжится после окончания паузы."
 })[d.reason]||"";}
function domainSearchMini(){const d=state.domain_job;return `<div class="panel domain-search-mini"><div><strong>Полный автоподбор ${state.config.adaptive&&state.config.adaptive_active?"включён":"выключен"}</strong><p>${d?(d.finished?"Последний поиск: ":"")+esc(d.scope.host)+" · "+esc(domainStageName(d.stage,d.reason))+(d.candidate&&!d.finished?" · "+esc(strategyName(d.candidate)):""):"После повторных ошибок Pilot сам проверит домен и испытает методы."}</p><small>В очереди: ${state.domain_queue||0} · сохранено HTTPS-подтверждений: ${state.verified_domains||0}</small></div><a class="button-link" href="#tune">Ход поиска →</a></div>`;}
function domainSearchPanel(){
 const d=state.domain_job;if(!d)return '<div class="panel"><h3>Полный автоподбор доменов</h3><p>После повторных сбоев запускает собственные HTTPS-пробы. Очередь: '+(state.domain_queue||0)+'. Пробные методы изолированы от обычного трафика.</p></div>';
 const key="domain/"+d.started;
 const video=d.scope.port===443&&d.scope.host.endsWith(".googlevideo.com");
 return `<div class="panel domain-search-report"><div class="panel-head"><h2>${d.finished?"Последний поиск":"Автоподбор"} · ${esc(d.scope.host)}</h2>${badge(domainStageName(d.stage,d.reason),["applied","verified"].includes(d.stage)?"":"warn")}</div><p>${esc(tlsLabels[d.scope.tls]||d.scope.tls)} · ${esc(d.scope.family)} · порт ${d.scope.port} · в очереди: ${state.domain_queue||0}${d.candidate_total?" · кандидат "+d.candidate_index+"/"+d.candidate_total:""}</p><p>${d.candidate&&!d.finished?"Сейчас: "+esc(strategyName(d.candidate)):d.selected?"Применён: "+esc(strategyName(d.selected)):"Действующий метод сохранён"}</p>${domainReasonHelp(d)?`<p class="domain-search-help">${esc(domainReasonHelp(d))}</p>`:""}${state.background_hold?`<p class="domain-resource-hold">Фоновые проверки отложены: ${esc(state.background_hold)}</p>`:""}${d.error?`<p class="subtle">${esc(d.error)}</p>`:""}${d.next_at?`<p>Следующая попытка не раньше ${esc(new Date(d.next_at).toLocaleString("ru-RU"))}</p>`:""}<p class="subtle">${video?"Pilot проверяет контрольный видеофрагмент с роутера. Воспроизведение на телевизоре проверяется отдельно.":"Проверяется HTTPS с роутера; это не подтверждение видео, голоса или ClientHello телевизора."}</p>${(d.trials||[]).map((t,i)=>`<details class="trial trial-compact" data-trial="${esc(key+"/"+i)}" ${trialOpen.get(key+"/"+i)?"open":""}><summary><strong>${esc(t.strategy.startsWith("direct:")?"Без обхода":(t.strategy.startsWith("confirm:")?"Подтверждение · ":"")+strategyName(t.strategy.split(":").slice(1).join(":")))}</strong><small>${t.results.filter(r=>r.ok).length}/${t.results.length} проб</small>${badge(t.passed?"Пройдено":t.error?"Не измерено":"Не прошло",t.passed?"":"warn")}</summary>${t.error?`<p>${esc(t.error)}</p>`:""}<div class="table-scroll"><table class="probe-table"><tbody>${t.results.map(r=>`<tr><td>${esc(r.url)}${r.peer?`<br><small>${esc(r.peer)}${r.client_hello_response?" · есть ответ на форму ClientHello":""}</small>`:""}</td><td>${esc(r.tls)} / ${esc(r.family)}</td><td>${r.status||"—"} · ${r.duration_ms} мс${r.video_bytes?` · ${Number(r.video_bytes)} Б`:""}</td><td>${r.ok?(r.video_bytes?"Видеофрагмент получен":"Есть ответ"):esc(r.error)}</td></tr>`).join("")}</tbody></table></div></details>`).join("")}${d.finished?`<button id="domain-retry" ${manualBlocked()?"disabled":""}>Повторить поиск этого домена</button>`:""}</div>`;
}
function tuneRunning(){return Boolean((state.job&&!state.job.finished)||(state.domain_job&&!state.domain_job.finished));}
function jobSummary() {
  const job = state.job;
  if (!job) return "Проверки ещё не выполнялись";
  if (!job.finished) return "Выполняется подбор";
  return job.selected
    ? `${strategyName(job.selected)} · ${job.profile}`
    : "Рабочий вариант не выбран";
}
function overview() {
  const c=state.config;
  return heading("Состояние сети", "Обход и доступность сервисов под контролем.")+
    `<div class="status-card"><div class="status-main"><span class="dot"></span><strong>${state.running?"ОБХОД ВКЛЮЧЁН":"ОБХОД ОСТАНОВЛЕН"}</strong><small>WAN · ${esc(c.wan||"не задан")}</small></div><button id="service-toggle" ${manualBlocked()?"disabled":""}>${state.running?"Остановить":"Запустить обход"}</button></div>
    ${!c.enabled&&!state.job?'<div class="panel welcome"><h2>Первый запуск</h2><a class="button-link primary" href="#connect">Настроить подключение</a></div>':""}
    <div id="network-telemetry" class="network-telemetry" aria-live="off">${deviceData?telemetryMarkup(deviceData):"Загрузка показателей роутера…"}</div>
    ${domainSearchMini()}<div class="dashboard-columns"><section class="panel"><div class="panel-head"><h2>Сервисы</h2><a href="#profiles">Управление →</a></div><div class="form-actions"><button id="check-all">Проверить все сервисы</button><button id="check-stop" hidden>Остановить проверку</button><small id="batch-status" role="status"></small></div><div class="service-check-list">${c.profiles.map(p=>`<div class="service-row">${logo(p)}<div class="service-meta"><h3>${esc(p.name)}</h3><span>${esc(strategyName(p.strategy))} · ${p.domains.length} доменов</span></div><div class="service-check-status" data-check-status="${esc(p.id)}">${checkStatus(p)}</div><button data-check-profile="${esc(p.id)}">Проверить</button></div><div data-check-report="${esc(p.id)}">${checkReport(p)}</div>`).join("")}</div><p class="info-note">Проверяются контрольные HTTPS-адреса сервиса. Ответ не подтверждает видео, звонки и работу всех доменов.</p></section><aside>${loadControlPanel()}<p class="subtle"><a href="#tune">Последний подбор: ${esc(jobSummary())} →</a></p></aside></div>
    <section class="panel"><div class="panel-head"><h2>Коробки обхода</h2><a href="#adaptive">Открыть →</a></div><div id="overview-boxes">Загрузка наблюдений…</div></section>`;
}
function loadControlPanel(){const c=state.config;return `<section class="panel load-control"><div class="panel-head"><h2>Контроль нагрузки</h2><a href="#settings">Настроить →</a></div><div id="cpu-chart">${cpuChart()}</div><div class="info-line"><span>Пауза между сменами</span><strong>${c.adaptive_cooldown_seconds} с</strong></div><div class="info-line"><span>Быстрый старт</span><strong>${c.adaptive_fast_start?"Первые 3 смены · 10 с":"Выключен"}</strong></div><div class="info-line"><span>Лимит на домен и контекст</span><strong>${c.adaptive_max_switches} / 10 мин</strong></div><div class="info-line"><span>Общий лимит движка</span><strong>${c.adaptive_global_max_switches??30} / 10 мин</strong></div><div class="info-line"><span>Защита фоновых проверок</span>${badge(c.probe_load_guard!==false?"Включена":"Выключена",c.probe_load_guard!==false?"":"warn")}</div><p>${state.background_hold?"Фоновые проверки отложены: "+esc(state.background_hold)+". Состояние ресурсов проверяется повторно.":"Проверки идут последовательно. Работающий обход продолжается при паузе фоновых задач."}</p><small>CPU и память общие для роутера. Коробки не являются отдельными процессами.</small></section>`;}
const checkPending=new Set(),checkOpen=new Map();
function checkStatus(p){const r=state.checks?.[p.id];if(checkPending.has(p.id))return badge("Проверяется","warn");if(!r)return badge("Не проверялся","neutral");return badge(r.stale?"Проверка устарела":!r.complete?"Не завершена":r.passed?"Есть HTTPS-ответ":"Есть ошибки",r.stale?"neutral":r.passed?"":"warn");}
function checkReport(p){const r=state.checks?.[p.id];if(!r)return "";const hosts=new Set(r.results.map(v=>new URL(v.url).hostname));const uncovered=p.domains.filter(d=>![...hosts].some(h=>h===d||h.endsWith("."+d)));return `<details class="check-report" data-check-view="${esc(p.id)}" ${checkOpen.get(p.id)?"open":""}><summary>Последняя проверка · ${esc(new Date(r.finished).toLocaleString("ru-RU"))} · ${r.results.filter(v=>v.ok).length}/${r.results.length} проб</summary><p>${r.stale?"Срок актуальности истёк или конфигурация/состояние службы изменились — повторите проверку. ":""}${!r.running?"Проверка при остановленном обходе. ":""}Профиль: ${esc(strategyName(r.strategy))}${r.adaptive?"; автоподбор по трафику включён, метод может отличаться по доменам и протоколам":""}.</p>${r.error?`<p class="fail-text">${esc(r.error)}</p>`:""}<div class="table-scroll"><table class="probe-table"><thead><tr><th>HTTPS-адрес</th><th>TLS / IP</th><th>Ответ / время</th><th>Результат</th></tr></thead><tbody>${r.results.map(v=>`<tr><td>${esc(v.url)}</td><td>${esc(v.tls)} / ${esc(v.family)}</td><td>${v.status||"—"} · ${v.duration_ms} мс</td><td class="${v.ok?"ok-text":"fail-text"}">${v.ok?"Есть ответ":esc(v.error||"Ошибка")}${v.retried?"<br><small>После повторной пробы</small>":""}</td></tr>`).join("")}</tbody></table></div><small>Контрольные адреса не покрывают весь сервис.${uncovered.length?" Домены без отдельной HTTPS-пробы: "+esc(uncovered.join(", "))+".":""} Отчёт хранится до перезапуска Pilot. Проверка не запускает подбор; её трафик может наблюдаться включённым адаптивным движком.</small><a class="button-link" href="#adaptive">Наблюдаемые методы доменов →</a></details>`;}
let batch = null, batchMessage = "", singleCheck = null;
function cancelBatch() {
  if (batch) batch.abort();
}
function updateBatchButtons() {
  const start = $("#check-all");
  if (!start) return;
  start.disabled = !!batch || checkPending.size > 0 || manualBlocked() || lostContact || !state.config.profiles.length;
  $("#check-stop").hidden = !batch;
  $("#batch-status").textContent = batchMessage;
}
async function checkAllServices() {
  if (batch || checkPending.size || manualBlocked() || lostContact) return;
  const controller = new AbortController();
  const profiles = state.config.profiles.slice();
  const session = panelSession;
  let completed = 0, skipped = 0;
  batch = controller;
  try {
    for (const profile of profiles) {
      if (controller.signal.aborted) break;
      batchMessage = `Проверяется ${profile.name} · ${completed + skipped + 1} из ${profiles.length}`;
      checkPending.add(profile.id);
      updateCheckReports();
      try {
        await api("check", "POST", {profile: profile.id}, controller.signal);
        completed++;
      } catch (error) {
        if (error.status !== 429) throw error;
        skipped++;
      } finally {
        checkPending.delete(profile.id);
      }
    }
    batchMessage = (controller.signal.aborted ? `Проверка остановлена. Завершено: ${completed} из ${profiles.length}.` : `Проверено сервисов: ${completed} из ${profiles.length}.`) +
      (skipped ? ` Недавно проверены: ${skipped}.` : "");
  } catch (error) {
    batchMessage = controller.signal.aborted
      ? `Проверка остановлена. Завершено: ${completed} из ${profiles.length}.`
      : `Проверка прервана. Завершено: ${completed} из ${profiles.length}. ${error.message}`;
  } finally {
    batch = null;
    if (session === panelSession && signedIn) {
      updateCheckReports();
      try { await refresh(); } catch (error) { notify(error.message, true); }
    } else {
      batchMessage = "";
    }
  }
}
function manualBlocked(){return Boolean(state?.busy && !state?.background_search_running);}
function checkDisabled(){return !signedIn || lostContact || manualBlocked() || !!batch || checkPending.size>0;}
async function checkOneService(id) {
  if (checkDisabled()) return;
  const controller = new AbortController();
  const session = panelSession;
  singleCheck = controller;
  checkPending.add(id);
  updateCheckReports();
  try {
    await api("check", "POST", {profile:id}, controller.signal);
  } catch (error) {
    if (!controller.signal.aborted && session === panelSession && signedIn) notify(error.message, true);
  } finally {
    singleCheck = null;
    checkPending.delete(id);
    if (session === panelSession && signedIn) {
      updateCheckReports();
      try { await refresh(); } catch (error) {
        if (session === panelSession && signedIn) notify(error.message, true);
      }
    }
  }
}
function bindCheckActions(root=document){
  root.querySelector("#check-all")?.addEventListener("click", checkAllServices);
  root.querySelector("#check-stop")?.addEventListener("click", cancelBatch);
  updateBatchButtons();
  root.querySelectorAll("[data-check-view]").forEach(el=>el.addEventListener("toggle",()=>checkOpen.set(el.dataset.checkView,el.open)));
  root.querySelectorAll("[data-check-profile]").forEach(button=>{
    button.disabled=checkDisabled();
    button.addEventListener("click",()=>checkOneService(button.dataset.checkProfile));
  });
}
function updateCheckReports(){updateBatchButtons();document.querySelectorAll("[data-check-profile]").forEach(el=>{el.disabled=checkDisabled();el.textContent=checkPending.has(el.dataset.checkProfile)?"Проверяется…":"Проверить";});for(const p of state.config.profiles){const status=$(`[data-check-status="${p.id}"]`),report=$(`[data-check-report="${p.id}"]`);if(status)status.innerHTML=checkStatus(p);if(report){report.innerHTML=checkReport(p);report.querySelectorAll("[data-check-view]").forEach(el=>el.addEventListener("toggle",()=>checkOpen.set(el.dataset.checkView,el.open)));}}}
const profileDrafts = new Map(), profileOpen = new Map();
let serviceCatalogOpen = false, serviceCatalogQuery = "", selectedTuneProfile = "", serviceMutationPending = false;
function presetNote(id) {
  return (state.service_presets || []).find((s) => s.profile.id === id)?.note || "HTTPS-пробы не подтверждают работу приложения, видео и голоса.";
}
function servicePresetState(p) {
  const existing = state.config.profiles.some((v) => v.id === p.id);
  const conflict = state.config.profiles.some((v) => v.domains.some((d) => p.domains.some((other) => d === other || d.endsWith("." + other) || other.endsWith("." + d))));
  return { existing, conflict, blocked: existing || conflict || state.config.profiles.length >= 12 || manualBlocked() || serviceMutationPending };
}
function updateServiceButtons() {
  document.querySelectorAll("#performance-rescue-apply, #telegram-native-toggle").forEach(button => {
    button.disabled = serviceMutationPending;
  });
  const restore = $("#youtube-restore");
  if (restore) restore.disabled = manualBlocked() || serviceMutationPending;
  const video = $("#youtube-video-check");
  if (video) video.disabled = manualBlocked() || videoProbeBusy;
  document.querySelectorAll("[data-add-service]").forEach((button) => {
    const preset = (state.service_presets || []).find((p) => p.profile.id === button.dataset.addService);
    button.disabled = !preset || servicePresetState(preset.profile).blocked;
  });
  document.querySelectorAll("[data-expand-domains]").forEach(b=>{b.disabled=manualBlocked()||serviceMutationPending;});
  document.querySelectorAll("[data-domain-sync]").forEach(b=>{b.disabled=manualBlocked()||serviceMutationPending;});
  const customButton=$("#custom-service-form button[type=submit]");if(customButton)customButton.disabled=manualBlocked()||serviceMutationPending||state.config.profiles.length>=12;
  document.querySelectorAll("[data-profile-card]").forEach(card=>{const p=state.config.profiles.find(p=>p.id===card.dataset.profileCard);if(!p)return;const summary=card.querySelector(".profile-summary small");if(summary)summary.textContent=strategyName(p.strategy)+" · доменов: "+p.domains.length;if(!profileDrafts.has(p.id)){const box=$(`#domains-${p.id}`);if(box)box.value=p.domains.join("\n");const select=$(`#strategy-${p.id}`);if(select)select.value=p.strategy;}});
  document.querySelectorAll("[data-save-profile]").forEach((b) => { b.disabled = manualBlocked() || serviceMutationPending; });
  document.querySelectorAll("[data-remove-service]").forEach((b) => { b.disabled = manualBlocked() || serviceMutationPending || state.config.profiles.length <= 1; });
}
async function serviceAction(fn) {
  if (serviceMutationPending) return;
  serviceMutationPending = true;
  updateServiceButtons();
  try { await action(fn); } finally { serviceMutationPending = false; updateServiceButtons(); }
}
function presetRows() {
  const query = serviceCatalogQuery.trim().toLowerCase();
  const presets = (state.service_presets || []).filter((s) => [s.profile.name, s.profile.id, s.category, ...(s.aliases || []), ...s.profile.domains].join(" ").toLowerCase().includes(query));
  return presets.map((s) => {
    const p = s.profile, { existing, conflict, blocked } = servicePresetState(s.profile);
    return `<div class="preset-row" data-service="${esc(p.id)}"><div><strong>${esc(p.name)}</strong><small>${esc(s.category)} · доменов: ${p.domains.length}</small><details><summary>Домены и границы проверки</summary><p class="subtle">${esc(s.note)}</p><p class="domain-list">${p.domains.map((d) => `<span>${esc(d)}</span>`).join("")}</p>${p.targets.map((t) => `<small>${esc(t.url)} · HTTP ${t.status} · ${esc(t.contains || "")}</small>`).join("")}</details></div>${existing && page === "tune" ? `<button data-preset-select="${esc(p.id)}">Выбрать</button>` : `<button data-add-service="${esc(p.id)}" ${blocked ? "disabled" : ""}>${existing ? "Добавлен" : conflict ? "Домены заняты" : "Добавить"}</button>`}</div>`;
  }).join("") || '<p class="subtle">Сервис не найден.</p>';
}
function serviceCatalog() {
  return `<details class="panel service-catalog" id="service-catalog" ${serviceCatalogOpen ? "open" : ""}><summary>Популярные сервисы · каталог: ${(state.service_presets || []).length}</summary><p class="subtle">Добавьте нужные профили. Добавление перезапускает работающий движок; новый профиль начинает без вмешательства. Доступность зависит от сети, региона и аккаунта. Для подбора используется HTTPS-проверка, а не проверка всего приложения.</p><label>Найти сервис<input type="search" id="service-search" value="${esc(serviceCatalogQuery)}" placeholder="Название сервиса или домен"></label><small>Подключено профилей: ${state.config.profiles.length} из 12</small><div id="service-preset-list">${presetRows()}</div></details>`;
}
function profileCard(p) {
  const edit = profileDrafts.get(p.id) || p;
  return `<details class="panel service-profile" data-profile-card="${esc(p.id)}" ${profileOpen.get(p.id) ? "open" : ""}><summary><span class="profile-summary">${logo(p)}<span><strong>${esc(p.name)}</strong><small>${esc(strategyName(p.strategy))} · доменов: ${p.domains.length}</small></span></span></summary><div class="profile-editor"><p class="subtle">${esc(presetNote(p.id))}</p><label for="strategy-${esc(p.id)}">Текущая стратегия</label><select id="strategy-${esc(p.id)}">${strategyOptions(edit.strategy)}</select><details><summary>Домены и проверки</summary><label for="domains-${esc(p.id)}">Один домен на строку, поддомены включаются автоматически</label><textarea rows="4" id="domains-${esc(p.id)}">${esc(edit.domains.join("\n"))}</textarea><div class="form-actions"><label>Импорт списка hosts / TXT<input type="file" data-hostlist-import="${esc(p.id)}" accept=".txt,.hosts,.list,text/plain"></label><button type="button" data-hostlist-export="${esc(p.id)}">Скачать список доменов</button></div><small>Импорт добавляет домены к черновику, не меняет DNS-адреса. Для применения нажмите «Сохранить».</small>${(state.service_presets||[]).some(s=>s.profile.id===p.id)?`<button type="button" data-expand-domains="${esc(p.id)}" ${manualBlocked()?"disabled":""}>Дополнить домены из каталога</button>`:""}<div class="field"></div><label>Контрольные запросы</label>${edit.targets.map((t, i) => `<div class="target-editor" data-profile="${esc(p.id)}" data-target="${i}"><label>Адрес HTTPS</label><input type="url" data-field="url" value="${esc(t.url)}"><div class="target-small"><div><label>HTTP</label><input type="number" min="200" max="399" data-field="status" value="${t.status}"></div><div><label>Фрагмент ответа</label><input data-field="contains" value="${esc(t.contains || "")}" placeholder="Необязательно"></div></div></div>`).join("")}<small>Каждый адрес проверяется с TLS 1.2 и TLS 1.3. HTTP 403/451 и ошибки сертификата не считаются успешным обходом. Контрольные адреса можно изменить под нужный сценарий.</small></details>${domainSourceEditor(edit)}<div class="profile-buttons"><button data-save-profile="${esc(p.id)}" ${manualBlocked() ? "disabled" : ""}>Сохранить</button><button data-check-profile="${esc(p.id)}">Проверить сервис</button><button data-tune-profile="${esc(p.id)}" class="primary" ${!state.running || manualBlocked() ? "disabled" : ""}>Подобрать ↗</button><button data-remove-service="${esc(p.id)}" ${manualBlocked() || state.config.profiles.length <= 1 ? "disabled" : ""}>Удалить профиль</button></div><div data-check-status="${esc(p.id)}">${checkStatus(p)}</div><div data-check-report="${esc(p.id)}">${checkReport(p)}</div></div></details>`;
}
function parseLocalHostlist(raw){
 if(raw.length>262144)throw Error("Список слишком большой (максимум 256 КиБ).");
 const result=new Set();let skipped=0;
 for(const row of raw.split(/\r?\n/)){
  const line=row.replace(/#.*$/,"").trim();if(!line||line.startsWith(";"))continue;
  const parts=line.split(/\s+/);
  if(parts.length>1&&(/^(?:\d{1,3}\.){3}\d{1,3}$/.test(parts[0])||/^[0-9a-f:]+:[0-9a-f:]*$/i.test(parts[0])))parts.shift();
  for(let domain of parts){
   domain=domain.toLowerCase().replace(/^\*\./,"").replace(/\.$/,"");
   if(domain.length>253||!domain.includes(".")||/^(?:\d{1,3}\.){3}\d{1,3}$/.test(domain)||!domain.split(".").every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))||/\.(?:local|localhost|internal)$/.test(domain)){skipped++;continue;}
   result.add(domain);if(result.size>300)throw Error("В списке больше 300 доменов; разделите файл.");
  }
 }
 if(!result.size)throw Error("В файле нет допустимых доменов.");
 return {domains:[...result],skipped};
}
function mergeLocalHostlist(existing,incoming){
 const all=[...new Set([...existing,...incoming])];
 const result=all.filter(d=>!all.some(parent=>parent!==d&&d.endsWith("."+parent)));
 if(result.length>300)throw Error("В профиле может быть максимум 300 доменов.");
 return result;
}
function expandedProfileDomains(p,preset,profiles){
 const incoming=preset.profile.domains.filter(d=>!(p.source_exclusions||[]).some(x=>d===x||d.endsWith("."+x)||x.endsWith("."+d))&&!profiles.some(other=>other.id!==p.id&&other.domains.some(x=>d===x||d.endsWith("."+x)||x.endsWith("."+d))));
 const all=[...new Set([...p.domains,...incoming])];
 return all.filter(d=>!all.some(parent=>parent!==d&&d.endsWith("."+parent)));
}
function domainSourceEditor(p){
 const preset=(state.service_presets||[]).some(s=>s.profile.id===p.id),fromPilot=p.domain_source?.startsWith("pilot:");
 const source=p.domain_source||"",mode=source.startsWith("pilot:")?"pilot":source?"url":"";
 return `<details class="domain-source-editor"><summary>Домены из интернета</summary><label>Источник<select id="source-mode-${esc(p.id)}"><option value="">Вручную</option>${preset||fromPilot?`<option value="pilot" ${mode==="pilot"?"selected":""}>Подписанный каталог Pilot</option>`:""}<option value="url" ${mode==="url"?"selected":""}>HTTPS-ссылка на список</option></select></label><label>Ссылка<input id="source-url-${esc(p.id)}" type="url" value="${esc(mode==="url"?source:"")}" placeholder="https://example.com/domains.txt"></label><label class="check-label"><input type="checkbox" id="source-auto-${esc(p.id)}" ${p.auto_domains?"checked":""}>Обновлять раз в сутки</label><details><summary>Контрольная сумма и исключения</summary><label>SHA-256 файла, необязательно<input id="source-sha-${esc(p.id)}" value="${esc(p.domain_sha256||"")}" maxlength="64"></label><label>Не добавлять из источника<textarea id="source-exclusions-${esc(p.id)}" rows="3">${esc((p.source_exclusions||[]).join("\n"))}</textarea></label></details><p class="subtle">Загружаются новые домены; охват ваших доменов сохраняется. Вложенные домены объединяются с родительским. Для удаления домена вручную добавьте его в исключения источника или отключите автообновление. Применение новых доменов кратко перезапустит работающий движок.</p><small>Последнее обновление: ${Date.parse(p.domains_updated)>0?esc(new Date(p.domains_updated).toLocaleString("ru-RU")):"ещё не выполнялось"}</small><button data-domain-sync="${esc(p.id)}">Сохранить и загрузить домены</button></details>`;
}
function customServiceForm(){return `<details class="panel custom-service"><summary>Добавить свой сервис</summary><form id="custom-service-form"><div class="two-fields"><label>Название<input name="name" maxlength="80" required></label><label>Контрольный HTTPS-адрес<input name="url" type="url" required placeholder="https://example.com/"></label></div><label>Домены, по одному на строку<textarea name="domains" rows="3" placeholder="example.com"></textarea></label><label>Ожидаемый фрагмент ответа<input name="contains" required maxlength="512" placeholder="Текст, подтверждающий нужный ответ"></label><details><summary>Домены из интернета</summary><label>HTTPS-ссылка на список<input name="source" type="url" placeholder="https://example.com/domains.txt"></label><label class="check-label"><input type="checkbox" name="auto" checked>Обновлять раз в сутки, если задан источник</label></details><p class="subtle">Нужен список доменов, по одному на строку. Если домены не введены, начальный домен берётся из контрольного адреса. Новый профиль начинает без вмешательства.</p><button class="primary" type="submit">Добавить сервис</button></form></details>`;}

let videoProbeBusy=false, videoProbeReport=null;
function videoProbeMarkup(){
  const r=videoProbeReport;
  if (!r && state.last_video_check) {
    const last = state.last_video_check;
    return `<p>${badge(last.ok ? "Фрагмент видео получен" : "Видео не подтверждено", last.ok ? "neutral" : "warn")}</p>
      <small>Последний замер · ${esc(new Date(last.finished).toLocaleString("ru-RU"))} · HTTP ${Number(last.status) || "—"} · ${Number(last.bytes)} Б · ${Number(last.duration_ms)} мс</small>`;
  }
  if(!r)return '<small>Видео ещё не проверялось. Успех HTTPS-страницы не подтверждает загрузку видеопотока.</small>';
  return `<p>${badge(r.ok?"Фрагмент видео получен":"Видео не подтверждено",r.ok?"neutral":"warn")}</p>
  <p>${r.error?esc(r.error):r.ok?"Ответ содержит полный видеофрагмент с проверенным диапазоном.":"Фрагмент не получен."}</p>
  <small>HTTP: ${r.status||"—"} · MIME: ${esc(r.media_type||"—")} · диапазон: ${esc(r.content_range||"—")}<br>
  Получено: ${Number(r.bytes||0)} Б · заголовки: ${Number(r.headers_ms||0)} мс · первый блок: ${r.first_byte_ms==null?"—":Number(r.first_byte_ms)+" мс"} · всего: ${Number(r.duration_ms||0)} мс</small>`;
}
function youtubeVideoCheckPanel(){
  if(!state.config.profiles.some(p=>p.id==="youtube"))return "";
  return `<section class="panel video-check-panel"><div class="panel-head"><h2>YouTube · проверить реальные байты видео</h2></div>
  <p class="subtle">Нажмите «Проверить видеофрагмент», чтобы Pilot сам получил адрес тестового ролика. Если YouTube не выдал адрес, можно вставить временную ссылку вручную.</p>
  <div class="field"><label for="youtube-video-url">Временная ссылка на видео, необязательно</label>
  <input id="youtube-video-url" type="password" autocomplete="off" spellcheck="false" maxlength="8192" placeholder="https://rr…googlevideo.com/videoplayback?…" />
  <small>Проверка из роутера: HTTP 206, MIME video/*, Content-Range, первые 64 КиБ и время загрузки. Работа телевизора и плавность воспроизведения проверяются отдельно.</small></div>
  <div class="form-actions"><button type="button" id="youtube-restore" class="primary" ${manualBlocked()?"disabled":""}>Вернуть fake-host-md5 и закрепить YouTube</button></div>
  <p class="subtle">Восстановление дополняет охват YouTube/CDN из каталога (с учётом исключений), включает ранее работавший метод и запрещает автоподбору автоматически менять его по ответу страницы. Настройки других сервисов сохраняются. Изменение кратко перезапустит движок.</p>
  <div class="form-actions"><button type="button" id="youtube-video-check" ${videoProbeBusy||manualBlocked()?"disabled":""}>Проверить видеофрагмент</button><button type="button" id="youtube-download-diagnostics">Скачать диагностику</button></div>
  <div id="youtube-video-report" aria-live="polite">${videoProbeMarkup()}</div></section>`;
}
function bindYoutubeRestore(){
  const button=$("#youtube-restore");
  if(!button)return;
  button.addEventListener("click",()=>serviceAction(async()=>{
    const c=structuredClone(state.config);
    const youtube=c.profiles.find(p=>p.id==="youtube");
    if(!youtube)throw new Error("Профиль YouTube не найден");
    if(!c.youtube_stable || youtube.strategy!=="fake-host-md5"){
      if(!window.confirm("Включить стабильный метод fake-host-md5 для YouTube? Другие сервисы останутся без изменений, движок кратко перезапустится."))return;
    }
    const preset=(state.service_presets||[]).find(s=>s.profile.id==="youtube");
    if(preset)youtube.domains=expandedProfileDomains(youtube,preset,c.profiles);
    youtube.strategy="fake-host-md5";
    c.youtube_stable=true;
    await api("config","PUT",c);
    profileDrafts.delete("youtube");
    notify("YouTube: fake-host-md5 закреплён; домены из каталога дополнены. Проверь видео.");
  }));
}
function bindYoutubeVideoCheck(){
  $("#youtube-download-diagnostics")?.addEventListener("click", downloadDiagnostics);
  const button=$("#youtube-video-check"),input=$("#youtube-video-url"),report=$("#youtube-video-report");
  if(!button||!input||!report)return;
  button.addEventListener("click",async()=>{
    if(videoProbeBusy)return;
    const url=input.value.trim();
    input.value="";
    videoProbeBusy=true;button.disabled=true;button.textContent="Проверяется…";
    try {
      videoProbeReport=await api("youtube/video-test","POST",{url});
    }catch(e){
      videoProbeReport={ok:false,error:e.message};
    }finally {
      videoProbeBusy=false;button.disabled=manualBlocked();button.textContent="Проверить видеофрагмент";
      if(report.isConnected)report.innerHTML=videoProbeMarkup();
    }
  });
}

// A running six-minute background search must not lock users out of a manual
// recovery. Cancel only the cancellable tuning/search operation, wait until
// the controller's normal rollback frees the operation lock, then apply a
// fresh copy of config rather than overwriting another completed change.
async function applyConfigAfterActiveSearch(change){
  if(manualBlocked())await api("tune/cancel","POST",{});
  for(let i=0;i<24;i++){
    const fresh=await api("status");
    if(!fresh.busy||fresh.background_search_running){
      const c=structuredClone(fresh.config);
      change(c);
      await api("config","PUT",c);
      return;
    }
    await new Promise(done=>setTimeout(done,400));
  }
  throw new Error("Контроллер занят больше 10 секунд. Попробуйте снова после завершения поиска.");
}
function performanceRescuePanel(){
  const paused=Boolean(state.config.background_paused);
  return `<section class="panel" id="performance-rescue">
    <div class="panel-head"><h2>Фоновый автопоиск · пауза без перезапуска</h2></div>
    <p>${badge(paused?"Проверки приостановлены":"Автопоиск доступен",paused?"warn":"neutral")}</p>
    <p class="subtle">Очередь: ${state.domain_queue??"—"}. Если роутер перегружен, можно временно остановить фоновые проверки, подбор и загрузку каталогов. Работающий nfqws2, методы всех сервисов, QUIC, Telegram, YouTube и доменные правила НЕ изменяются.</p>
    <div class="form-actions"><button id="performance-rescue-apply" class="primary" ${serviceMutationPending?"disabled":""}>${paused?"Возобновить фоновые проверки":"Пауза фоновых проверок"}</button></div>
    <small>Сохраняется только флаг background_paused. Движок и firewall не перезапускаются. Если поиск сейчас выполняется, его попытки сначала будут отменены.</small>
  </section>`;
}
function bindPerformanceRescue(){
  const button=$("#performance-rescue-apply");
  if(!button)return;
  button.addEventListener("click",()=>serviceAction(async()=>{
    const paused=Boolean(state.config.background_paused);
    if(!window.confirm(paused?"Возобновить фоновые проверки Pilot?":"Приостановить фоновые проверки без изменения обхода и сети?"))return;
    await applyConfigAfterActiveSearch(c=>{c.background_paused=!paused;});
    notify(paused?"Фоновый автопоиск возобновлён.":"Фоновые проверки приостановлены, обход продолжает работать.");
  }));
}
function telegramNativePanel(){
  const legacy=Boolean(state.config.telegram_mtproto);
  return `<section class="panel" id="telegram-native-panel">
    <div class="panel-head"><h2>Telegram · сквозная маршрутизация</h2></div>
    <p>Отдельный WireGuard-туннель направляет IPv4-трафик к сетям Telegram через ваш сервер.</p>
    ${legacy?'<p class="subtle">Старый экспериментальный режим обработки MTProto включён. После подтверждения рабочих маршрутов его можно выключить отдельно.</p><button id="telegram-native-toggle" type="button">Выключить старую обработку MTProto</button>':'<p class="subtle">Старая обработка MTProto выключена.</p>'}
    <a href="#telegram">Открыть туннель Telegram ↗</a>
  </section>`;
}
function bindTelegramNative(){
  const button=$("#telegram-native-toggle");
  if(!button)return;
  button.addEventListener("click",()=>serviceAction(async()=>{
    await applyConfigAfterActiveSearch(c=>{c.telegram_mtproto=false;});
    notify("Старая обработка MTProto выключена. Маршруты Keenetic не изменены.");
  }));
}

function profiles() {
  return heading("Сервисы и домены", "Выберите сервис из каталога. Раскройте профиль для стратегии, доменов и проверок.") + youtubeVideoCheckPanel() + performanceRescuePanel() + telegramNativePanel() + serviceCatalog() + customServiceForm() + `<div class="service-profile-list">${state.config.profiles.map(profileCard).join("")}</div>`;
}
function readProfileDraft(id) {
  const p = structuredClone(state.config.profiles.find((p) => p.id === id));
  p.strategy = $(`#strategy-${id}`).value;
  p.domains = lines($(`#domains-${id}`).value);
  document.querySelectorAll(`[data-profile="${id}"]`).forEach((editor) => {
    const t = p.targets[Number(editor.dataset.target)];
    t.url = editor.querySelector("[data-field=url]").value.trim();
    t.status = Number(editor.querySelector("[data-field=status]").value);
    t.contains = editor.querySelector("[data-field=contains]").value;
  });
  const mode=$(`#source-mode-${id}`)?.value;
  if(mode!==undefined){p.domain_source=mode==="pilot"?(p.domain_source?.startsWith("pilot:")?p.domain_source:"pilot:"+id):mode==="url"?$(`#source-url-${id}`).value.trim():"";p.auto_domains=Boolean(p.domain_source&&$(`#source-auto-${id}`).checked);p.domain_sha256=$(`#source-sha-${id}`).value.trim().toLowerCase();p.source_exclusions=lines($(`#source-exclusions-${id}`).value);}
  return p;
}
function bindPresetActions(root) {
  root.querySelectorAll("[data-add-service]").forEach((button) => button.addEventListener("click", async () => {
    button.disabled = true;
    try { await serviceAction(async () => {
      await api("services", "POST", { id: button.dataset.addService });
      if (page === "tune") selectedTuneProfile = button.dataset.addService;
      notify("Профиль добавлен. Можно запустить подбор или наблюдать новый трафик.");
    }); } finally { button.disabled = false; }
  }));
  root.querySelectorAll("[data-preset-select]").forEach((button) => button.addEventListener("click", () => {
    selectedTuneProfile = button.dataset.presetSelect;
    $("#tune-profile").value = selectedTuneProfile;
    $("#tune-profile-note").textContent = presetNote(selectedTuneProfile);
    $("#tune-profile").focus();
  }));
}
function tune() {
  return (
    heading(
      "Подбор стратегий",
      "Сначала сохранённый метод и опыт коробок; перед сохранением — полная повторная проверка.",
    ) +
    serviceCatalog() + `<div class="tune-intro"><div class="step-card"><b>01 / ИСХОДНОЕ СОСТОЯНИЕ</b><strong>Проверка без обхода</strong><p>Прямые соединения помогают понять, требуется ли вмешательство.</p></div><div class="step-card"><b>02 / ПОИСК</b><strong>TLS 1.2 + TLS 1.3</strong><p>Применяем варианты и повторяем контрольные запросы.</p></div><div class="step-card"><b>03 / ПОДТВЕРЖДЕНИЕ</b><strong>Сохранение или откат</strong><p>Перезапускаем движок и снова проверяем выбранный вариант.</p></div></div><div class="panel"><div class="tune-control"><div class="field"><label for="tune-profile">Сервис</label><select id="tune-profile">${state.config.profiles.map((p) => `<option value="${esc(p.id)}" ${p.id === selectedTuneProfile ? "selected" : ""}>${esc(p.name)}</option>`).join("")}</select></div><button id="tune-start" class="primary" ${!state.running || manualBlocked() ? "disabled" : ""}>Начать подбор ↗</button><button id="tune-cancel" ${!tuneRunning() ? "disabled" : ""}>Отменить</button></div><div class="info-note">Во время подбора движок несколько раз перезапускается. Возможны краткие перебои у активных соединений. QUIC, голос Discord и фактическое воспроизведение видео требуют отдельных испытаний.</div><p id="tune-profile-note" class="subtle">${esc(presetNote(state.config.profiles.find((p) => p.id === selectedTuneProfile)?.id || state.config.profiles[0].id))}</p></div><div id="job-panel">${jobPanel()}</div>`
  );
}
function jobPanel(){
 const domain=domainSearchPanel(),j=state.job;if(!j)return domain+ '<div class="panel empty"><h3>Результатов пока нет</h3><p>Выберите сервис и начните подбор.</p></div>';
 const stages={direct:"Проверка без обхода",starting:"Подготовка",confirm:"Повторная проверка",done:"Завершено"};
 return domain+`<div class="panel"><div class="panel-head"><h2>Результаты · ${esc(j.profile)}</h2>${badge(j.finished?(j.selected?"Сохранено":"Откат"):"В процессе",j.finished&&!j.selected?"warn":"neutral")}</div><p class="job-progress">${esc(stages[j.stage]||strategyName(j.stage))}</p>${j.error?`<div class="notice danger">${esc(j.error)}</div>`:""}<div class="trial-list">${j.trials.map((t,i)=>{
 const key=j.started+"/"+i,passed=t.results.filter(r=>r.ok).length;
 const name=t.strategy==="direct"?"Без обхода":t.strategy.startsWith("confirm:")?"Подтверждение: "+strategyName(t.strategy.slice(8)):strategyName(t.strategy);
 return `<details class="trial-compact" data-trial="${esc(key)}" ${trialOpen.get(key)?"open":""}><summary><strong>${esc(name)}</strong><span>${passed}/${t.results.length} проб</span>${badge(t.passed?"Успешно":"Не пройдена",t.passed?"":"fail")}</summary>${t.error?`<p class="fail-text">${esc(t.error)}</p>`:""}${t.results.length?`<div class="table-scroll"><table class="probe-table"><thead><tr><th>Адрес</th><th>TLS / IP</th><th>Время</th><th>Результат</th></tr></thead><tbody>${t.results.map(r=>`<tr><td>${esc(r.url)}<br><small>Попытка ${r.attempt}</small></td><td>${esc(r.tls)} · ${r.family==="tcp6"?"IPv6":"IPv4"}</td><td>${r.duration_ms} мс</td><td>${r.ok?"HTTP "+r.status:esc(r.error)}</td></tr>`).join("")}</tbody></table></div>`:""}</details>`;
 }).join("")}</div></div>`;
}
function toggle(id, title, text, checked) {
  return `<div class="toggle-row"><div><label for="${id}">${esc(title)}</label><p>${esc(text)}</p></div><input type="checkbox" id="${id}" ${checked ? "checked" : ""}></div>`;
}
function settings() {
  const c = state.config;
  return (
    heading(
      "Настройки",
      "Сетевые параметры и правила автоматического подбора.",
    ) +
    `<form id="settings-form"><div class="settings-grid"><div class="panel"><div class="panel-head"><h2>Подключение</h2></div><div class="field"><label for="wan">WAN-интерфейс</label><input id="wan" value="${esc(c.wan)}" placeholder="Например: ppp0"><small>Имя активного интерфейса провайдера на роутере.</small></div>${toggle("ipv6", "Обрабатывать IPv6", "Включайте при наличии работающего IPv6 у провайдера.", c.ipv6)}${toggle("ppe", "Сохранять видимость handshake", "Первые пакеты без аппаратного ускорения: окно 48 при автоподборе по трафику, иначе 30.", c.ppe)}${toggle("quic", "Обрабатывать QUIC", "Статическая стратегия UDP/443. Подбор HTTPS её не проверяет.", c.quic)}${toggle("discord_voice", "Discord Voice · экспериментально", "Обработка UDP 50000–50099. Нужна проверка реального звонка.", c.discord_voice)}${toggle("youtube_stable", "YouTube · сохранить выбранную стратегию", "Выбранный метод профиля YouTube не будет автоматически заменяться по HTTPS-пробе. Для восстановления используйте кнопку в «Сервисах и доменах».", c.youtube_stable)}</div><div class="panel"><div class="panel-head"><h2>Автоматический подбор</h2></div>${toggle("adaptive", "Автоподбор по трафику", "Обнаруживать повторные ошибки HTTPS и менять метод отдельно для каждого сайта. Сохранённый метод используется первым.", c.adaptive)}<div class="info-note">Новые наблюдения и выбранные методы — в разделе «Коробки обхода». Сетевые ошибки не всегда означают блокировку.</div>${toggle("adaptive_fast_start","Быстрый старт автоподбора","Первые три смены метода в каждом 10-минутном окне: пауза 10 секунд вместо обычной. Затем действует заданная ниже пауза. Два сбоя перед сменой и общие лимиты сохраняются.",c.adaptive_fast_start)}${toggle("adaptive_active","Полный автоподбор","После повторных сбоев самостоятельно проверить прямое подключение и весь каталог на изолированных пробах. Применять только подтверждённый HTTPS-результат без перезапуска движка.",c.adaptive_active)}${toggle("lightweight","Облегчённый режим (MIPS / слабые роутеры)","Проверка очереди фонового подбора каждые 30 секунд вместо 10. Действующие методы не меняются.",Boolean(c.lightweight))}${toggle("background_paused","Пауза фоновых проверок","Приостановить автоматические проверки и подбор, не перезапуская nfqws2, QUIC и текущие стратегии.",Boolean(c.background_paused))}${toggle("background_other_domains","Проверять посторонние сайты автоматически","По умолчанию выключено для снижения нагрузки. Полный автоподбор работает на настроенных сервисах; неизвестные сайты можно поставить на проверку вручную. Включайте только на мощном роутере.",Boolean(c.background_other_domains))}${toggle("adaptive_reuse", "Использовать опыт коробок", "После повторных сбоев сначала пробовать до трёх методов, давших ответ в похожем контексте за последние семь дней.", c.adaptive_reuse)}<div class="two-fields"><div class="field"><label for="adaptive-cooldown">Пауза между сменами, с</label><input id="adaptive-cooldown" type="number" min="10" max="300" value="${c.adaptive_cooldown_seconds}"></div><div class="field"><label for="adaptive-max-switches">Максимум смен за 10 минут</label><input id="adaptive-max-switches" type="number" min="1" max="20" value="${c.adaptive_max_switches}"></div></div><div class="field"><label for="adaptive-global-max">Общий лимит смен движка за 10 минут</label><input id="adaptive-global-max" type="number" min="1" max="300" value="${c.adaptive_global_max_switches??30}"><small>Для всех коробок вместе. Рабочие методы сохраняются; при достижении лимита смена ждёт окончания окна.</small></div>${toggle("probe_load_guard","Защита фоновых проверок","Откладывать плановые проверки, подбор и загрузку каталогов при CPU ≥65%, load ≥ числу ядер или нехватке памяти. Работающий обход продолжается.",c.probe_load_guard!==false)}${toggle("auto_catalog", "Обновлять каталог стратегий", "Подписанный каталог Pilot: проверка раз в сутки. Новые варианты проверяются при подборе.", c.auto_catalog)}<div class="form-actions"><button type="button" id="catalog-update">Загрузить стратегии сейчас</button></div>${toggle("auto", "Следить за доступностью", "После двух неудачных циклов проверок начинается новый подбор.", c.auto)}<div class="field"></div><div class="two-fields"><div class="field"><label for="interval">Интервал, мин</label><input id="interval" type="number" min="5" max="1440" value="${c.interval_minutes}"></div><div class="field"><label for="timeout">Таймаут запроса, с</label><input id="timeout" type="number" min="2" max="20" value="${c.timeout_seconds}"></div></div><div class="field"><label for="history-retention">Хранение истории, суток (0 — без очистки по сроку)</label><input id="history-retention" type="number" min="0" max="365" value="${c.history_retention_days??0}"><small>Удаляются только группы, последний результат которых старше срока. Настройки и текущие наблюдения сохраняются.</small></div><div class="field"><label for="attempts">Попыток на протокол и адрес</label><input id="attempts" type="number" min="1" max="3" value="${c.attempts}"></div><div class="field"><label for="exclusions">Исключения · по одному домену на строку</label><textarea id="exclusions" rows="6" placeholder="example.com">${esc(c.exclusions.join("\n"))}</textarea><small>Исключённые домены не обрабатываются движком.</small></div></div></div><div class="form-actions"><button type="submit" class="primary" ${manualBlocked() ? "disabled" : ""}>Сохранить настройки ↗</button><small>Изменение параметров обработки трафика перезапустит движок. Параметры фоновых проверок применяются сразу.</small></div></form>` + `<section class="panel"><h2>Резервная копия настроек</h2><p>Включает профили и ручные правила, но не пароли панели и не файлы обучения. Может содержать частные домены и URL — храните локально.</p><div class="form-actions"><button id="settings-backup-download" type="button">Скачать JSON</button><input type="file" id="settings-backup-file" accept=".json,application/json"><button id="settings-backup-restore" type="button">Восстановить настройки</button></div></section>`
  );
}
function lines(value) {
  return value
    .split(/\r?\n/)
    .map((v) => v.trim().toLowerCase())
    .filter(Boolean);
}
function connectPage() {
  if (!networkInfo)
    return heading("Первый запуск", "Определяем доступные подключения…");
  const selected = state.config.wan || networkInfo.wan;
  return (
    heading(
      "Первый запуск",
      "Проверьте подключение к провайдеру. Остальные настройки уже подготовлены.",
    ) +
    `<form id="connect-form" class="panel setup-panel"><div class="eyebrow">ШАГ 1 ИЗ 1</div><h2>Подключение к интернету</h2><p>Выбрано автоматически по маршруту роутера. При необходимости выберите другое подключение.</p><div class="field"><label for="connect-wan">Подключение провайдера</label><select id="connect-wan" required><option value="">Выберите подключение</option>${networkInfo.interfaces.map((i) => `<option value="${esc(i.name)}" ${i.name === selected ? "selected" : ""}>${esc(i.name)}${i.addresses.length ? " — " + esc(i.addresses.join(", ")) : ""}</option>`).join("")}</select></div><label class="check-label"><input id="connect-tune" type="checkbox" checked> Сразу подобрать стратегию YouTube</label><div class="info-note">На время подбора возможны краткие перебои соединений. Discord можно подобрать отдельно в разделе «Сервисы и домены».</div><div class="form-actions"><button class="primary" type="submit">Сохранить и включить обход ↗</button></div><p id="connect-error" class="error" role="alert"></p></form>`
  );
}
let panelSession = 0, refreshSerial = 0, statusReads = 0, lastContact = 0, lostContact = false;
function showContact(online) {
  lostContact = !online;
  $("#connection-banner").hidden = online;
  $("#connection-indicator").textContent = online ? "Локальное подключение" : "Нет связи";
  $(".local-indicator").classList.toggle("offline", !online);
  if (online) lastContact = Date.now();
  else {
    $("#connection-info").textContent = "Нет ответа от панели." +
      (lastContact ? ` Последние данные получены в ${new Date(lastContact).toLocaleTimeString("ru-RU")}.` : "");
    updateBatchButtons();
    document.querySelectorAll("[data-check-profile]").forEach(el=>{el.disabled=true;});
  }
}
async function refresh(render = false, poll = false) {
  const serial = ++refreshSerial;
  statusReads++;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    const next = await api("status", "GET", undefined, controller.signal);
    if (serial !== refreshSerial) return;
    state = next;
    showContact(true);
  } catch (error) {
    if (serial !== refreshSerial) return;
    if (signedIn) showContact(false);
    throw error;
  } finally {
    clearTimeout(timeout);
    statusReads--;
  }
  updateChrome();
  if (!signedIn) return;
  updateServiceButtons();
  updateCheckReports();
  if (render) renderPage();
  else if (page === "overview") {
    // Keep the targets of any slow telemetry requests attached across status polls.
    const widgets = [$("#network-telemetry"), $("#overview-boxes")].filter(Boolean);
    $("#content").innerHTML = overview();
    for (const widget of widgets) document.getElementById(widget.id).replaceWith(widget);
    bindActions();
    loadTelemetry();loadOverviewBoxes();
  } else if (page === "tune") {
    $("#job-panel").innerHTML = jobPanel();
    bindTrials();
    $("#tune-start").disabled = !state.running || manualBlocked();
    $("#tune-cancel").disabled = !tuneRunning();
    bindDomainRetry();
  } else {
    let details;
    if (page === "device") details = loadDevice();
    if (page === "updates") details = Promise.all([loadUpdates(), loadSourceUpdates()]);
    if (page === "adaptive") details = loadAdaptive();
    if (!poll) await details;
  }
}
function updateChrome() {
  $("#dev-banner").classList.toggle(
    "hidden",
    !["development", "mockup"].includes(state.mode),
  );
  $("#dev-banner").textContent =
    state.mode === "mockup"
      ? "МАКЕТ · Все показатели и результаты ниже — демонстрационные. К вашему роутеру подключения нет."
      : "Режим разработки. Панель и проверки доступны; обработка трафика выключена.";
  $("#version").textContent = `v${state.version}`;
  $("#device-detail").textContent = state.config.wan
    ? `WAN · ${state.config.wan}`
    : "WAN не задан";
  $("#service-error").textContent = state.error || "";
  $("#service-error").classList.toggle("hidden", !state.error);
}
function validateIndependentVPN(type, data){
 if(type==="ssh"){
  const host=String(data.host||"").trim(), user=String(data.user||"").trim(), port=String(data.port||"");
  if(!/^(?:[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}|\[[0-9a-fA-F:]+\])$/.test(host)||! /^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$/.test(user)||!/^\d{1,5}$/.test(port)||Number(port)<1||Number(port)>65535)throw Error("Проверь адрес, логин и порт SSH.");
  return "Параметры SSH имеют допустимый формат. Для полноценного туннеля требуется поддержка на сервере.";
 }
 if(!["wg","awg","openvpn"].includes(type))throw Error("Неизвестный тип VPN.");
 const config=String(data.config||"");
 if(!config.trim()||config.length>65536||config.includes("\0"))throw Error("Выбери текстовую конфигурацию до 64 КБ.");
 const lines=config.split(/\r?\n/).map(s=>s.trim()).filter(s=>s&&!/^[#;]/.test(s));
 if(type==="openvpn"){
  if(lines.some(s=>/^(?:--)?(?:up|down|route-up|route-pre-down|ipchange|learn-address|client-connect|client-disconnect|plugin|script-security|management|config|tls-verify|auth-user-pass-verify)(?:\s|$)/i.test(s)))throw Error("Обнаружены внешние команды или потенциально опасные директивы OpenVPN.");
  if(!lines.some(s=>/^(?:--)?remote\s+\S+/i.test(s))||!lines.some(s=>/^(?:--)?(?:client|tls-client)(?:\s|$)/i.test(s)))throw Error("Нужен клиентский профиль OpenVPN с remote.");
 }else{
  let section="",iface=false,peer=false,key=false,remote=false,pub=false,allowed=false;
  for(const line of lines){
   if(/^\[(Interface|Peer)\]$/i.test(line)){section=line.toLowerCase();iface||=section==="[interface]";peer||=section==="[peer]";continue;}
   const m=line.match(/^([a-zA-Z][a-zA-Z0-9]*)\s*=\s*(.+)$/);
   if(!m||!section)throw Error("Неверная структура профиля WireGuard.");
   const field=m[1].toLowerCase(), value=m[2].trim();
   if(["preup","postup","predown","postdown","saveconfig","table"].includes(field))throw Error("Профиль содержит команды или собственные правила маршрутизации.");
   if(section==="[interface]"&&field==="privatekey")key=/^[A-Za-z0-9+/]{43}=$/.test(value);
   if(section==="[peer]"&&field==="publickey")pub=/^[A-Za-z0-9+/]{43}=$/.test(value);
   if(section==="[peer]"&&field==="endpoint")remote=!!value;
   if(section==="[peer]"&&field==="allowedips")allowed=!!value;
   if(type==="wg"&&/^(?:jc|jmin|jmax|s[1-4]|h[1-4]|i[1-5])$/.test(field))throw Error("Это параметры AmneziaWG — выбери соответствующий тип.");
  }
  if(!iface||!peer||!key||!pub||!remote||!allowed)throw Error("В профиле отсутствуют обязательные параметры Interface/Peer.");
 }
 return "Основные параметры найдены. Это проверка формата, не проверка подключения.";
}
function dnsProbePanel(){
 return `<section class="panel"><h2>DNS роутера</h2>
 <p>Проверяет DNS на самом Keenetic и показывает серверы, которые удалось прочитать из KeeneticOS. Для этой проверки kdig не нужен.</p>
 <button id="dns-probe" type="button">Проверить DNS роутера</button>
 <pre id="dns-probe-result" aria-live="polite">Проверка ещё не запускалась</pre>
 <details><summary>Системный DNS процесса Pilot</summary>
 <button id="dns-system-probe" type="button">Проверить системный резолвер</button>
 <pre id="dns-system-result" aria-live="polite">Проверка ещё не запускалась</pre>
 </details>
 <details><summary>Ручная проверка внешнего DoH, DoT или DoQ</summary>
 <p>Эта проверка обращается напрямую к указанному серверу. DNS-настройки роутера сохраняются.</p>
 <label>Имя DNS-сервера (TLS)<input id="dns-server" maxlength="253"></label>
 <label>IP для подключения (необязательно)<input id="dns-address" maxlength="45"></label>
 <label>Протокол<select id="dns-protocol"><option value="all">Все три протокола</option><option>DoH</option><option>DoT</option><option>DoQ</option></select></label>
 <details><summary>Установка kdig для ручной проверки</summary><pre>opkg update
opkg install knot-dig ca-certificates
kdig -V</pre><p>Поддержка DoQ зависит от сборки kdig.</p></details>
 <button id="dns-manual-probe" type="button">Проверить внешний DNS</button>
 <pre id="dns-manual-result" aria-live="polite">Проверка ещё не запускалась</pre>
 </details></section>`;
}
function describeSubscription(d){return "Записей: "+d.total+" · "+Object.entries(d.types||{}).map(([k,v])=>k+": "+v).join(", ")+" · неизвестных: "+d.unknown+". Доступность серверов не проверена.";}
function previewLocalSubscription(raw){
 let value=raw.trim();if(!value.includes("://")){try{const decoded=new TextDecoder().decode(Uint8Array.from(atob(value.replace(/\s/g,"").replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0)));if(decoded.includes("://"))value=decoded;}catch{}}
 const types={},known=new Set(["vless","vmess","trojan","ss","ssr","hysteria2","hy2","tuic","wireguard"]);let total=0,unknown=0;
 for(const line of value.split("\n").map(x=>x.trim())){if(!line||line.startsWith("#"))continue;if(++total>2000)throw Error("Слишком много записей.");const match=/^([a-z0-9]+):\/\/(.+)$/i.exec(line);let type=match?.[1].toLowerCase();if(!known.has(type)||!match[2].trim()){unknown++;continue;}if(type==="hy2")type="hysteria2";types[type]=(types[type]||0)+1;}
 if(!Object.keys(types).length)throw Error("Не найдены поддерживаемые URI; YAML и JSON пока не поддерживаются.");return {total,types,unknown};
}
function showSubscriptionDialog(message){
 let dialog=$("#subscription-dialog");
 if(!dialog){dialog=document.createElement("dialog");dialog.id="subscription-dialog";dialog.setAttribute("aria-labelledby","subscription-title");dialog.innerHTML='<h2 id="subscription-title">VPN · предпросмотр</h2><p id="subscription-dialog-result" role="status" aria-live="polite">Результатов пока нет.</p><button type="button" id="subscription-close">Свернуть</button>';document.body.appendChild(dialog);$("#subscription-close").onclick=()=>dialog.close();dialog.addEventListener("click",e=>{const r=dialog.getBoundingClientRect();if(e.target===dialog&&(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom))dialog.close();});}
 if(message!==undefined)$("#subscription-dialog-result").textContent=message;
 if(!dialog.open)dialog.showModal();
}
document.addEventListener("pilot-logout",()=>{$("#subscription-dialog")?.remove();});
function bindDNSProbes(){
 const panel=$("#dns-probe-result");
 const session=panelSession;
 const current=()=>signedIn&&panelSession===session&&panel===$("#dns-probe-result");
 const routerDNS=$("#dns-probe"), systemDNS=$("#dns-system-probe"), manualDNS=$("#dns-manual-probe");
 const runDNS=async(result,input)=>{
  routerDNS.disabled=systemDNS.disabled=manualDNS.disabled=true;
  result.textContent="Проверяется…";
  try{
   const rows=await api("dns/probe","POST",input);
   if(!current())return;
   result.textContent=rows.map(row=>{
    const label=row.status==="ok"?"Есть DNS-ответ":row.error||"Нет подтверждённого ответа";
    const latency=["configured","unknown","unavailable"].includes(row.status)?"":` · ${row.milliseconds} мс`;
    return `${row.protocol} · ${row.server} · ${label}${latency}`;
   }).join("\n");
  }catch(error){if(current())result.textContent=error.message;}
  finally{if(current())routerDNS.disabled=systemDNS.disabled=manualDNS.disabled=false;}
 };
 routerDNS.addEventListener("click",()=>runDNS($("#dns-probe-result"),{protocol:"router"}));
 systemDNS.addEventListener("click",()=>runDNS($("#dns-system-result"),{protocol:"system"}));
 manualDNS.addEventListener("click",()=>runDNS($("#dns-manual-result"),{
  server:$("#dns-server").value,address:$("#dns-address").value,protocol:$("#dns-protocol").value,
 }));
}

function telegramTunnelPage(){
 const secure=location.protocol==="https:";
 const url=new URL(location.href);
 url.protocol="https:";
 url.port="9443";
 url.hash="telegram";
 return heading("Туннель Telegram","Отдельный WireGuard-туннель для IPv4-сетей Telegram.")+`<section class="panel">
 <p id="telegram-tunnel-status" role="status">Загрузка…</p>
 <div class="network-telemetry telegram-telemetry">
  <div class="telemetry-cell"><span>Профиль</span><strong id="telegram-profile-state">—</strong></div>
  <div class="telemetry-cell"><span>Интерфейс</span><strong id="telegram-interface-state">—</strong></div>
  <div class="telemetry-cell"><span>Ответ сервера</span><strong id="telegram-peer-state">—</strong><small id="telegram-peer-time"></small></div>
  <div class="telemetry-cell"><span>Счётчики WireGuard</span><strong id="telegram-peer-traffic">—</strong></div>
 </div>
 <div class="form-actions">
 <button type="button" id="telegram-tunnel-start" disabled>Запустить туннель</button>
 <button type="button" id="telegram-tunnel-stop" disabled>Остановить туннель</button>
 <button type="button" id="telegram-tunnel-delete" class="danger-button" disabled>Удалить туннель</button>
 <button type="button" id="telegram-tunnel-refresh">Обновить состояние</button>
 <button type="button" id="telegram-tunnel-measure" disabled>Проверить трафик</button>
 <button type="button" id="telegram-route-check" disabled>Проверить маршруты</button>
 </div>
 <label for="telegram-route-client">IPv4 устройства для сравнения маршрутов</label>
 <input id="telegram-route-client" maxlength="15" inputmode="decimal" placeholder="Например, 192.168.1.42" autocomplete="off" spellcheck="false">
 <p id="telegram-tunnel-measure-result" role="status" hidden></p>
 <section id="telegram-route-result" hidden>
  <p id="telegram-route-summary" role="status"></p>
  <p class="subtle">Проверяются два IPv4-адреса в каждой сети. Для устройства ядро моделирует входящий пакет с указанным IP. Метки, которые firewall присваивает живому трафику, в расчёт не входят.</p>
  <details id="telegram-route-details" hidden><summary>Адреса и интерфейсы</summary><ul id="telegram-route-list"></ul></details>
 </section>
 ${secure?'<form id="telegram-tunnel-form"><label>Клиентский профиль WireGuard<textarea name="profile" rows="7" maxlength="8192" required autocomplete="off" spellcheck="false"></textarea></label><button type="submit" disabled>Сохранить профиль</button></form>':`<p><a href="${esc(url.href)}">Открыть HTTPS-панель для сохранения профиля</a></p>`}
 <p class="subtle">Вставьте клиентский .conf WireGuard. Pilot подставит маршруты Telegram и сохранит текущий DNS роутера.</p>
 <details><summary>Пример клиентского профиля</summary>
 <pre>[Interface]
 PrivateKey = КЛЮЧ_КЛИЕНТА
 Address = 10.77.66.2/32

 [Peer]
 PublicKey = ПУБЛИЧНЫЙ_КЛЮЧ_VPS
 Endpoint = vps.example.org:51820
 AllowedIPs = 91.108.56.0/22,91.108.4.0/22,91.108.8.0/22,91.108.16.0/22,91.108.12.0/22,149.154.160.0/20,91.105.192.0/23,91.108.20.0/22,185.76.151.0/24
 PersistentKeepalive = 25</pre>
 <p>Подставьте адрес, назначенный на вашем VPS, и ключи WireGuard. После запуска проверьте Telegram на устройстве в домашней сети.</p>
 </details></section>`;
}
function bindTelegramTunnel(){
 const status=$("#telegram-tunnel-status");
 const form=$("#telegram-tunnel-form");
 const start=$("#telegram-tunnel-start");
 const stop=$("#telegram-tunnel-stop");
 const remove=$("#telegram-tunnel-delete");
 const refresh=$("#telegram-tunnel-refresh");
 const measure=$("#telegram-tunnel-measure");
 const measureResult=$("#telegram-tunnel-measure-result");
 const routeCheck=$("#telegram-route-check");
 const routeResult=$("#telegram-route-result");
 const routeClient=$("#telegram-route-client");
 const routeSummary=$("#telegram-route-summary");
 const routeDetails=$("#telegram-route-details");
 const routeList=$("#telegram-route-list");
 const save=form?.querySelector("button");
 const session=panelSession;
 let busy=false;
 let tunnel={};
 const current=()=>signedIn&&session===panelSession&&status===$("#telegram-tunnel-status");
 const buttons=()=>{
  refresh.disabled=busy;
  measure.disabled=busy||!tunnel.running||!tunnel.traffic;
  routeCheck.disabled=busy||!tunnel.running;
  routeClient.disabled=busy||!tunnel.running;
  start.disabled=busy||!tunnel.available||!tunnel.configured||tunnel.managed;
  stop.disabled=busy||!tunnel.managed;
  remove.disabled=busy||(!tunnel.configured&&!tunnel.managed);
  if(save)save.disabled=busy||!tunnel.can_save||tunnel.managed;
 };
 const showState=data=>{
  tunnel=data;
  const {traffic, handshake}=data;
  $("#telegram-profile-state").textContent=data.configured?"Сохранён":"Отсутствует";
  $("#telegram-interface-state").textContent=data.running?"Поднят":data.interface_present?"Выключен":data.managed?"Отсутствует":"Остановлен";
  $("#telegram-peer-state").textContent=handshake?"Было рукопожатие":traffic?"Ожидается":data.running?"Нет данных ядра":"—";
  $("#telegram-peer-time").textContent=handshake?new Date(handshake).toLocaleString("ru-RU"):"";
  $("#telegram-peer-traffic").textContent=traffic?`↓ ${prettyBytes(traffic.received_bytes)} · ↑ ${prettyBytes(traffic.sent_bytes)}`:"—";
 };
 const checkRoutes=async()=>{
  if(busy)return;
  busy=true;
  buttons();
  routeResult.hidden=false;
  routeDetails.hidden=true;
  routeSummary.textContent="Читаем таблицу маршрутизации…";
  try{
   const address=routeClient.value.trim();
   const response=await api(address?"telegram/routes?"+new URLSearchParams({client:address}):"telegram/routes");
   if(!current())return;
   const router=address?response.router:response;
   const client=address?response.client:null;
   const totals=report=>{
    const samples=report.flatMap(network=>network.samples);
    const through=samples.filter(sample=>sample.status==="tunnel").length;
    const other=samples.filter(sample=>sample.status==="other").length;
    return {through,other,unknown:samples.length-through-other,total:samples.length};
   };
   const format=({through,other,unknown,total})=>`Через туннель: ${through} из ${total} адресов. Другой интерфейс: ${other}. Маршрут не определён: ${unknown}.`;
   const localCounts=totals(router);
   routeSummary.replaceChildren();
   for(const [title,counts] of client? [["Роутер",localCounts],[`Устройство ${response.source} через ${response.ingress}`,totals(client)]] : [["",localCounts]]){
    const line=document.createElement("span");
    line.textContent=(title?title+". ":"")+format(counts);
    if(routeSummary.childNodes.length)routeSummary.append(document.createElement("br"));
    routeSummary.append(line);
   }
   const labels={tunnel:"туннель Pilot",other:"другой интерфейс",unavailable:"маршрут не определён"};
   const path=sample=>labels[sample.status]+(sample.outputs?.length?" ("+sample.outputs.join(", ")+")":"");
   let mismatches=0;
   routeList.replaceChildren(...router.map(({network,samples},i)=>{
    const item=document.createElement("li");
    item.textContent=network+" — "+samples.map((sample,j)=>{
     if(!client)return `${sample.address}: ${path(sample)}`;
     const clientPath=path(client[i].samples[j]), routerPath=path(sample);
     if(clientPath!==routerPath)mismatches++;
     return `${sample.address}: роутер — ${routerPath}, устройство — ${clientPath}`;
    }).join(" · ");
    return item;
   }));
   if(client){
    const difference=document.createElement("span");
    difference.textContent=`Путь отличается для ${mismatches} из ${localCounts.total} адресов.`;
    routeSummary.append(document.createElement("br"),difference);
   }
   routeDetails.hidden=false;
   routeDetails.open=mismatches>0||localCounts.other>0||localCounts.unknown>0;
  }catch(error){
   if(current())routeSummary.textContent=error.message;
  }finally{
   busy=false;
   if(current())buttons();
  }
 };
 const measureTraffic=async()=>{
  if(busy)return;
  busy=true;
  buttons();
  measureResult.hidden=false;
  measureResult.textContent="Считываем счётчики…";
  try{
   const before=await api("telegram/tunnel");
   if(!current())return;
   showState(before);
   if(!before.running||!before.traffic)throw new Error("Счётчики WireGuard недоступны.");
   measureResult.textContent="Откройте Telegram на устройстве и загрузите фото или отправьте сообщение. Замер займёт 10 секунд.";
   await new Promise(resolve=>setTimeout(resolve,10000));
   if(!current())return;
   const after=await api("telegram/tunnel");
   if(!current())return;
   showState(after);
   const first=before.traffic, last=after.traffic;
   if(!after.running||!last||first.interface_index!==last.interface_index||last.received_bytes<first.received_bytes||last.sent_bytes<first.sent_bytes){
    throw new Error("Туннель изменился во время замера. Повторите проверку.");
   }
   const rx=last.received_bytes-first.received_bytes, tx=last.sent_bytes-first.sent_bytes;
   const counts=`Получено ${prettyBytes(rx)} · передано ${prettyBytes(tx)} за 10 секунд.`;
   if(rx>0&&tx>0)measureResult.textContent=counts+" Есть трафик в обе стороны. Счётчики учитывают служебные пакеты, поэтому проверьте результат в самом Telegram.";
   else if(rx===0&&tx>0)measureResult.textContent=counts+" За время замера ответного трафика не было.";
   else if(rx===0&&tx===0)measureResult.textContent=counts+" За время замера счётчики не изменились.";
   else measureResult.textContent=counts;
  }catch(error){
   if(current())measureResult.textContent=error.message;
  }finally{
   busy=false;
   if(current())buttons();
  }
 };
 const run=async(action,profile)=>{
  if(busy)return;
  busy=true;
  buttons();
  status.textContent="Выполняется…";
  if(action){
   measureResult.hidden=true;
   routeResult.hidden=true;
  }
  try{
   const data=action?await api("telegram/tunnel","POST",{action,profile}):await api("telegram/tunnel");
   if(!current())return;
   showState(data);
   if(action==="save"||action==="delete")form?.reset();
   const handshake=data.handshake? ` · последнее рукопожатие ${new Date(data.handshake).toLocaleString("ru-RU")}`:"";
   if(data.running)status.textContent="Туннель запущен"+(handshake||" · ожидается рукопожатие WireGuard");
   else if(data.managed)status.textContent=(data.interface_present?"Интерфейс выключен.":"Интерфейс отсутствует.")+" Остановите туннель, чтобы снять правила перед повторным запуском.";
   else if(!data.can_save)status.textContent="Туннель доступен в режиме роутера.";
   else {
    const message=data.configured?"Профиль сохранён · туннель остановлен":"Добавьте профиль WireGuard.";
    const missing=data.missing?.length?` Для запуска не хватает: ${data.missing.join(", ")}.`:"";
    const next=action==="save"&&data.available?" Нажмите «Запустить туннель», чтобы применить маршруты.":"";
    status.textContent=(action==="delete"?"Туннель и профиль удалены. ": "")+message+missing;
   }
  }catch(error){
   if(current())status.textContent=error.message;
  }finally{
   busy=false;
   if(current())buttons();
  }
 };
 form?.addEventListener("submit",e=>{e.preventDefault();run("save",form.elements.profile.value);});
 start.onclick=()=>run("start");
 stop.onclick=()=>run("stop");
 remove.onclick=()=>{
  if(window.confirm("Остановить туннель Telegram и удалить сохранённый профиль?"))run("delete");
 };
 refresh.onclick=()=>run();
 measure.onclick=measureTraffic;
 routeCheck.onclick=checkRoutes;
 routeClient.oninput=()=>{routeResult.hidden=true;};
 routeClient.addEventListener("keydown",event=>{
  if(event.key==="Enter"&&!routeCheck.disabled)checkRoutes();
 });
 run();
}

function dnsRelayPage() {
  const fields = (name, title, port) => `<fieldset>
    <legend>${title}</legend>
    <label>IP сервера <input name="${name}_ip" placeholder="IP-адрес" autocomplete="off"></label>
    <label>Имя в TLS-сертификате <input name="${name}_host" placeholder="dns.example.com" autocomplete="off"></label>
    <label>Порт <input name="${name}_port" type="number" min="1" max="65535" placeholder="${port}"></label>
    ${name === "https" ? '<label>Путь DoH <input name="https_path" placeholder="/dns-query"></label>' : ""}
  </fieldset>`;
  return heading("DNS и Smart DNS", "Локальный резолвер Pilot, доменные маршруты и диагностика.") + smartDNSPanel() +
    `<details class="panel"><summary>Совместимые настройки DoQ</summary><form id="dns-relay-form">
      <p id="dns-relay-state" role="status">Читаем настройки…</p>
      ${fields("quic", "DoQ", 853)}
      ${fields("https", "Резервный DoH", 443)}
      ${fields("tls", "Резервный DoT", 853)}
      <div class="form-actions">
        <button type="button" data-relay-action="check" disabled>Проверить DNS</button>
        <button type="button" data-relay-action="enable" disabled>Установить и запустить</button>
        <button type="button" data-relay-action="disable" disabled>Остановить</button>
      </div>
      <p id="dns-relay-result" aria-live="polite"></p>
      <p id="dns-relay-upstream"></p>
    </form></details>` + externalDoqdPanel();
}

function smartDNSPanel() {
  const tabs = ["Обзор","DNS-серверы","Каталог Smart DNS","DNS по доменам","Умный DNS-AI","HOSTS и подписки","Диагностика","Настройки"];
  const pane = (index, content) => `<section class="panel" data-smart-pane="${index}" ${index ? "hidden" : ""}>${content}</section>`;
  return `<div id="smart-dns"><nav class="form-actions" aria-label="Разделы DNS">${tabs.map((name,i)=>`<button type="button" data-smart-tab="${i}" aria-pressed="${i===0}">${name}</button>`).join("")}</nav>
    <p id="smart-feedback" role="status">Загружаем настройки…</p>
    ${pane(0,'<h2>Состояние DNS</h2><p id="smart-overview"></p><p>Чтобы использовать Pilot, укажите его адрес и порт в DNS-настройках клиентов или шлюза. Pilot сохраняет существующие настройки KeeneticOS.</p>')}
    ${pane(1,`<h2>DNS-серверы</h2><div id="smart-servers"></div><form id="smart-add-server">
      <label>Имя в правилах<input name="id" required pattern="[a-z][a-z0-9_-]{0,31}" placeholder="my-dns"></label>
      <label>Протокол<select name="protocol"><option value="doh">DoH</option><option value="doh3">DoH3</option><option value="dot">DoT</option><option value="doq">DoQ</option><option value="system">Штатный DNS (TCP)</option></select></label>
      <div class="two-fields"><label>IP сервера<input name="ip" required></label><label>Имя сертификата<input name="host"></label></div>
      <div class="two-fields"><label>Порт<input name="port" type="number" min="1" max="65535"></label><label>Путь DoH<input name="path" placeholder="/dns-query"></label></div>
      <button type="submit">Добавить в черновик</button></form>
      <div class="two-fields"><label>Основной сервер<select id="smart-primary"></select></label><label>Резервный сервер<select id="smart-reserve"></select></label></div><label class="check-label"><input id="smart-plain-fallback" type="checkbox">Разрешить открытый DNS в резерве основного маршрута</label>`)}
    ${pane(2,'<h2>Каталог Smart DNS</h2><label>Поиск<input id="smart-filter" type="search"></label><label>Протокол<select id="smart-protocol"><option value="">Все</option><option value="doh">DoH</option><option value="doh3">DoH3</option><option value="dot">DoT</option><option value="doq">DoQ</option></select></label><p>Запись каталога требует проверки на вашем роутере.</p><div id="smart-catalog"></div>')}
    ${pane(3,`<h2>DNS по доменам</h2><div id="smart-rules"></div><form id="smart-add-rule">
      <label>Домен или маска<input name="pattern" required placeholder="*.example.com"></label>
      <label>Основной DNS<select name="primary"></select></label><label>Резервный DNS<select name="reserve"></select></label>
      <label>Страница для DNS-AI<select name="ai"></select></label><label class="check-label"><input name="allow_plain_fallback" type="checkbox">Разрешить открытый DNS в этом резерве</label>
      <label class="check-label"><input name="exclude" type="checkbox">Исключение использует маршрут по умолчанию</label>
      <button type="submit">Добавить правило</button></form><div class="form-actions"><label>Готовая группа<select id="smart-group"></select></label><button type="button" id="smart-group-add">Добавить её домены</button></div>`)}
    ${pane(4,'<h2>Умный DNS-AI</h2><label>Контрольная страница основного маршрута<select id="smart-ai"></select></label><p>Кандидат проходит проверку DNS, TLS и содержимого страницы. Для отдельной группы задайте профиль в правиле домена.</p><div id="smart-ai-state"></div>')}
    ${pane(5,`<h2>HOSTS и подписки</h2>
      <form id="smart-add-host"><label>Домен или маска<input name="pattern" required></label><label>Адреса A/AAAA через пробел<input name="addresses" required></label><button type="submit">Добавить запись</button></form>
      <form id="smart-import"><label>Тип<select name="kind"><option value="catalog">Каталог TXT/JSON</option><option value="hosts">HOSTS</option><option value="domains">Доменные правила</option></select></label>
      <label>HTTPS-источник<input name="url" type="url"></label><label class="check-label"><input name="periodic" type="checkbox">Обновлять черновик ежедневно</label>
      <label>Или вставьте текст<textarea name="text" rows="5"></textarea></label><button type="submit">Загрузить для просмотра</button></form>
      <div id="smart-drafts"></div>`)}
    ${pane(6,`<h2>Диагностика</h2><form id="smart-compare"><label>Домен<input name="domain" required placeholder="example.com"></label>
      <label>Сервер для сравнения<select name="server"></select></label><button type="submit">Сравнить DNS</button></form>
      <div class="form-actions"><button type="button" id="smart-metrics">Обновить показатели</button><button type="button" id="smart-export">Скачать JSON</button></div><pre id="smart-diagnostics" aria-live="polite"></pre>`)}
    ${pane(7,`<h2>Настройки Smart DNS</h2><div class="form-actions"><button type="button" id="smart-check">Проверить черновик</button><button type="button" id="smart-save">Применить и запустить</button><button type="button" id="smart-disable">Остановить</button><button type="button" id="smart-restore">Вернуть предыдущие настройки DNS</button></div>`)}
  </div>`;
}

async function bindSmartDNS() {
  const container = $("#smart-dns");
  if (!container) return;
  const get = selector => container.querySelector(selector);
  const feedback = get("#smart-feedback");
  let config, view, catalog;
  const probes=new Map();
  const groups={chatgpt:["chatgpt.com","openai.com","oaistatic.com","oaiusercontent.com"], claude:["claude.ai","anthropic.com"],
    gemini:["gemini.google.com"], grok:["grok.com"], youtube:["youtube.com","googlevideo.com","ytimg.com"], discord:["discord.com","discordapp.com","discordapp.net"]};
  const blank = () => ({servers:[], rules:[], primary:"", reserve:"", ai:""});
  const run = async fn => {
    try { await fn(); } catch (e) { feedback.textContent = e.message; }
  };
  const dropdown = (rows, selected, title = "Не выбран") =>
    `<option value="">${esc(title)}</option>` + rows.map(id => `<option value="${esc(id)}" ${id===selected?"selected":""}>${esc(id)}</option>`).join("");
  const probe = server => run(async()=>{
    const check=await api("dns/check-server","POST",server);
    probes.set(server.id,`Ответ · ${check.latency_ms} мс`);
    feedback.textContent=`${server.id} · ${probes.get(server.id)}`;
    draw();
  });
  const drawCatalog = () => {
    const query = get("#smart-filter").value.toLowerCase(), protocol = get("#smart-protocol").value;
    const entries = [...catalog.builtin, ...(catalog.drafts?.catalog?.servers || [])];
    get("#smart-catalog").innerHTML=entries.map((item,index)=>({item,index})).filter(({item})=>
      (!protocol || protocol===item.server.protocol) && (item.name+" "+item.url).toLowerCase().includes(query)
    ).map(({item,index})=>`<div class="form-actions"><span>${esc(item.name)} · ${esc(item.url)}</span><button type="button" data-smart-catalog="${index}">${item.server.ip&&item.server.id?"Добавить":"Заполнить форму"}</button>${item.server.ip?`<button type="button" data-smart-test-catalog="${index}">Проверить</button>`:""}</div>`).join("") || "<p>Совпадений нет.</p>";
    get("#smart-catalog").querySelectorAll("[data-smart-test-catalog]").forEach(button=>button.onclick=()=>probe(entries[Number(button.dataset.smartTestCatalog)].server));
    get("#smart-catalog").querySelectorAll("[data-smart-catalog]").forEach(button=>button.onclick=()=>{
      const entry=entries[Number(button.dataset.smartCatalog)].server;
      if(entry.ip && entry.id && !config.servers.some(s=>s.id===entry.id)) {config.servers.push({...entry}); if(!config.primary)config.primary=entry.id;draw();return;}
      const form=get("#smart-add-server");
      form.elements.id.value=entry.id || ("dns-"+entry.host.replace(/[^a-z0-9]+/g,"-")).slice(0,32);
      for(const field of ["protocol","host","ip","port","path"])form.elements[field].value=entry[field]||"";
      get('[data-smart-tab="1"]').click();
    });
  };
  const draw = () => {
    const ids=config.servers.map(server=>server.id);
    get("#smart-overview").textContent=view.running ? `Адрес ${view.address}. Активный сервер или протокол ${view.active||"ожидает запросов"}. Запросов ${view.smart_status?.requests||0}.` : "Служба остановлена.";
    get("#smart-servers").innerHTML=config.servers.map(s=>`<p>${esc(s.id)} · ${esc(s.protocol.toUpperCase())} · ${esc(s.host||s.ip)} · ${esc(probes.get(s.id)||view.smart_status?.servers?.[s.id]?.reason||"ожидает проверки")} <button type="button" data-smart-test-server="${esc(s.id)}">Проверить</button> <button type="button" data-smart-delete="${esc(s.id)}">Удалить</button></p>`).join("");
    get("#smart-rules").innerHTML=(config.rules||[]).map((r,i)=>`<p>${esc(r.pattern)} · ${esc(r.exclude?"исключение":r.addresses?.join(", ")||[r.primary,r.reserve,r.ai].filter(Boolean).join(" / "))} <button type="button" data-smart-remove-rule="${i}">Удалить</button></p>`).join("");
    get("#smart-primary").innerHTML=dropdown(ids,config.primary);
    get("#smart-reserve").innerHTML=dropdown(ids,config.reserve);
    get("#smart-ai").innerHTML=dropdown(catalog.profiles,config.ai,"Выключен");
    get("#smart-group").innerHTML=dropdown(Object.keys(groups),"");
    get("#smart-plain-fallback").checked=Boolean(config.allow_plain_fallback);
    get('#smart-add-rule [name="primary"]').innerHTML=dropdown(ids,config.primary);
    get('#smart-add-rule [name="reserve"]').innerHTML=dropdown(ids,"");
    get('#smart-add-rule [name="ai"]').innerHTML=dropdown(catalog.profiles,"","Выключен");
    get('#smart-compare [name="server"]').innerHTML=dropdown(ids,"","Без выбранного");
    get("#smart-ai-state").innerHTML=Object.entries(view.smart_status?.routes||{}).map(([name,value])=>`<p>${esc(name||"Основной маршрут")} · ${esc(value.active||"—")} · ${esc(value.reason||"")}</p>`).join("");
    get("#smart-drafts").innerHTML=Object.values(catalog.drafts||{}).map(d=>`<details><summary>${esc(d.kind)} · записей ${d.rules?.length||d.servers?.length||0}</summary><pre>${esc(JSON.stringify(d.rules||d.servers,null,2))}</pre>${d.rules?`<button type="button" data-smart-preview="${esc(d.kind)}">Заменить записи этой подписки в черновике</button>`:""}</details>`).join("");
    get("#smart-drafts").querySelectorAll("[data-smart-preview]").forEach(button=>button.onclick=()=>{
      const draft=catalog.drafts[button.dataset.smartPreview];
      const manualOrOther=config.rules.filter(rule=>rule.source!==draft.kind);
      const known=new Set(manualOrOther.map(rule=>rule.pattern));
      const replacements=draft.rules.filter(rule=>!known.has(rule.pattern)).map(rule=>draft.kind==="domains"?
        {...rule,source:draft.kind,primary:config.primary,reserve:config.reserve,allow_plain_fallback:config.allow_plain_fallback}:
        {...rule,source:draft.kind});
      const old=config.rules.filter(rule=>rule.source===draft.kind);
      config.rules=[...manualOrOther,...replacements];
      feedback.textContent=`Список в черновике заменён · было ${old.length}, стало ${replacements.length}. Примените после проверки.`;
      draw();
    });
    container.querySelectorAll("[data-smart-test-server]").forEach(button=>button.onclick=()=>probe(config.servers.find(s=>s.id===button.dataset.smartTestServer)));
    get("#smart-plain-fallback").onchange=e=>{config.allow_plain_fallback=e.target.checked;};
    container.querySelectorAll("[data-smart-delete]").forEach(button=>button.onclick=()=>{
      config.servers=config.servers.filter(s=>s.id!==button.dataset.smartDelete);draw();
    });
    container.querySelectorAll("[data-smart-remove-rule]").forEach(button=>button.onclick=()=>{
      config.rules.splice(Number(button.dataset.smartRemoveRule),1);draw();
    });
    for(const field of ["primary","reserve","ai"])get("#smart-"+field).onchange=e=>{config[field]=e.target.value;};
    drawCatalog();
  };
  container.querySelectorAll("[data-smart-tab]").forEach(button=>button.onclick=()=>{
    container.querySelectorAll("[data-smart-pane]").forEach(panel=>panel.hidden=panel.dataset.smartPane!==button.dataset.smartTab);
    container.querySelectorAll("[data-smart-tab]").forEach(tab=>tab.setAttribute("aria-pressed",String(tab===button)));
  });
  const reload = async () => {
    [view,catalog]=await Promise.all([api("doq"),api("dns/catalog")]);
    if(!container.isConnected)return;
    config=view.config.smart||blank();config.rules ||= [];draw();
    feedback.textContent=view.error|| (view.running?"Локальный DNS работает.":"Готово к настройке.");
  };
  await run(reload);
  if (!config || !container.isConnected) return;
  get("#smart-filter").oninput=drawCatalog;
  get("#smart-protocol").onchange=drawCatalog;
  const submit=(selector,fn)=>get(selector).onsubmit=event=>{event.preventDefault();run(()=>fn(Object.fromEntries(new FormData(event.currentTarget))));};
  submit("#smart-add-server",values=>{
    if(config.servers.some(s=>s.id===values.id))throw Error("Такое имя уже есть");
    config.servers.push({...values,port:Number(values.port||0)});if(!config.primary)config.primary=values.id;draw();
  });
  const addRule=rule=>{
    rule.pattern=rule.pattern.trim().toLowerCase().replace(/\.$/,"");
    if(config.rules.some(r=>r.pattern===rule.pattern))throw Error("Правило для этого домена уже есть");
    config.rules.push(rule);draw();
  };
  submit("#smart-add-rule",values=>addRule(values.exclude?{pattern:values.pattern,exclude:true}:{...values,allow_plain_fallback:Boolean(values.allow_plain_fallback)}));
  get("#smart-group-add").onclick=()=>run(()=>{
    const profile=get("#smart-group").value, domains=groups[profile];
    if(!domains || !config.primary)throw Error("Выберите группу и основной сервер");
    const known=new Set(config.rules.map(rule=>rule.pattern));
    for(const domain of domains)for(const pattern of [domain,"*."+domain])if(!known.has(pattern))
      config.rules.push({pattern,primary:config.primary,reserve:config.reserve,ai:profile});
    draw();
  });
  submit("#smart-add-host",values=>addRule({pattern:values.pattern,addresses:values.addresses.trim().split(/\s+/)}));
  submit("#smart-import",async values=>{
    const draft=await api("dns/import","POST",{...values,periodic:Boolean(values.periodic)});
    catalog.drafts[draft.kind]=draft;draw();feedback.textContent="Черновик готов. Проверьте записи в списке ниже.";
  });
  submit("#smart-compare",async values=>{get("#smart-diagnostics").textContent=JSON.stringify(await api("dns/compare","POST",values),null,2);});
  const payload=enabled=>({...view.config, enabled, smart:config});
  get("#smart-check").onclick=()=>run(async()=>{
    const result=await api("doq/check","POST",payload(true));feedback.textContent="DNS отвечает · "+result.active;
  });
  get("#smart-save").onclick=()=>run(async()=>{await api("doq","PUT",payload(true));await reload();});
  get("#smart-disable").onclick=()=>run(async()=>{await api("doq","PUT",{...view.config,enabled:false});await reload();});
  get("#smart-restore").onclick=()=>run(async()=>{await api("dns/restore","POST",{});await reload();});
  get("#smart-metrics").onclick=()=>run(async()=>{get("#smart-diagnostics").textContent=JSON.stringify(await api("dns/diagnostics"),null,2);});
  get("#smart-export").onclick=()=>run(async()=>{
    const report=await api("dns/diagnostics");
    const link=document.createElement("a");
    link.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));
    link.download="pilot-dns-diagnostics.json";
    link.click();
    setTimeout(()=>URL.revokeObjectURL(link.href),1000);
  });
}

function externalDoqdPanel() {
  return `<section class="panel">
    <h2>Внешний keenetic-doq</h2>
    <p id="external-doqd-status" aria-live="polite">Проверяем наличие doqd…</p>
    <div id="external-doqd-actions" class="form-actions" hidden>
      <label>Апстрим QUIC <input id="external-doqd-upstream" placeholder="quic://dns.example.com"></label>
      <label><input id="external-doqd-fallback" type="checkbox"> Добавить как резерв</label>
      <button type="button" data-doqd-action="test">Проверить адрес</button>
      <button type="button" data-doqd-action="add">Добавить апстрим</button>
      <button type="button" data-doqd-action="remove">Удалить апстрим</button>
      <button type="button" data-doqd-action="status">Статус</button>
      <button type="button" data-doqd-action="upstreams">Проверить апстримы</button>
      <button type="button" data-doqd-action="hosts-status">Статус hosts</button>
      <button type="button" data-doqd-action="hosts-check">Проверить hosts</button>
      <button type="button" data-doqd-action="hosts-reload">Перечитать hosts</button>
    </div>
    <pre id="external-doqd-output" class="log-view" aria-live="polite" hidden></pre>
  </section>`;
}

async function bindExternalDoqd() {
  const status = $("#external-doqd-status");
  const actions = $("#external-doqd-actions");
  const output = $("#external-doqd-output");
  try {
    const state = await api("doq/external");
    if (!status.isConnected) return;
    status.textContent = state.installed
      ? "Найден doqd в Entware. Команды ниже обращаются к нему."
      : "doqd в Entware не найден. Можно использовать встроенную пересылку Pilot.";
    actions.hidden = !state.installed;
  } catch (error) {
    if (status.isConnected) status.textContent = error.message;
  }
  actions.onclick = async (event) => {
    const action = event.target.dataset.doqdAction;
    if (!action) return;
    const takesUpstream = ["add", "remove", "test"].includes(action);
    const upstream = takesUpstream ? $("#external-doqd-upstream").value.trim() : "";
    if (takesUpstream && !upstream) { status.textContent = "Введите адрес QUIC-апстрима."; return; }
    if (["add", "remove"].includes(action) &&
        !window.confirm("Изменить список апстримов внешнего doqd? Его служба может перезапуститься.")) return;
    if (action === "hosts-reload" && !window.confirm("Перечитать правила hosts внешнего doqd?")) return;
    const buttons = actions.querySelectorAll("button");
    for (const button of buttons) button.disabled = true;
    output.hidden = false;
    output.textContent = "Выполняется проверка doqd…";
    try {
      const reply = await api("doq/external", "POST", {
        action, upstream, fallback: action === "add" && $("#external-doqd-fallback").checked,
      });
      output.textContent = [reply.error, reply.output].filter(Boolean).join("\n") || "Готово";
    } catch (error) {
      output.textContent = error.message;
    } finally {
      for (const button of buttons) button.disabled = false;
    }
  };
}

function paintDNSRelayState(form, view, populate = false) {
  if (!form.isConnected) return;
  $("#dns-relay-state").textContent = view.error || (view.running
    ? "Работает на " + view.address + (view.active ? " · последний ответ: " + view.active : " · ожидается DNS-запрос")
    : "Сервис выключен");
  $("#dns-relay-upstream").textContent = view.address.startsWith("127.")
    ? "Локальный адрес " + view.address + ". Для штатного DNS Keenetic запустите панель на LAN-адресе."
    : "Адрес для штатного DNS Keenetic: " + view.address + ". Регистрацию и отключение прежних серверов выполняйте после проверки.";
  const button = (action) => form.querySelector('[data-relay-action="' + action + '"]');
  button("enable").textContent = view.running ? "Сохранить и применить" : "Установить и запустить";
  button("enable").disabled = false;
  button("check").disabled = false;
  button("disable").disabled = !view.config.enabled;
  if (populate) {
    for (const name of ["quic", "https", "tls"]) {
      for (const field of ["ip", "host", "port", "path"]) {
        const input = form.elements[name + "_" + field];
        if (input) input.value = view.config[name]?.[field] || "";
      }
    }
  }
}

async function bindDNSRelay() {
  const form = $("#dns-relay-form");
  let view;
  let busy = false;
  const result = $("#dns-relay-result");
  try {
    view = await api("doq");
    paintDNSRelayState(form, view, true);
  } catch (error) {
    if (form.isConnected) result.textContent = error.message;
    return;
  }
  for (const button of form.querySelectorAll("[data-relay-action]")) {
    button.onclick = async () => {
      if (busy) return;
      busy = true;
      const action = button.dataset.relayAction;
      for (const control of form.querySelectorAll("button")) control.disabled = true;
      const upstream = (name) => ({
        ip: form.elements[name + "_ip"].value.trim(),
        host: form.elements[name + "_host"].value.trim(),
        port: Number(form.elements[name + "_port"].value),
        ...(name === "https" && {path: form.elements.https_path.value.trim()}),
      });
      const config = action === "disable" ? {...view.config, enabled: false} : {
        enabled: action === "enable",
        quic: upstream("quic"), https: upstream("https"), tls: upstream("tls"),
      };
      result.textContent = action === "check" ? "Проверяем DNS-ответ…" : "Применяем настройки…";
      try {
        if (action === "check") {
          const check = await api("doq/check", "POST", config);
          result.textContent = "Ответ получен через " + check.active;
        } else {
          view = await api("doq", "PUT", config);
          result.textContent = view.running ? "DNS-пересылка запущена." : "DNS-пересылка остановлена.";
        }
      } catch (error) {
        result.textContent = error.message;
      } finally {
        busy = false;
        paintDNSRelayState(form, view, action === "disable");
      }
    };
  }
  form.addEventListener("submit", (event) => event.preventDefault());
}

function routerAppsPage() {
  return heading("Приложения", "Небольшой каталог для Keenetic с Entware.",
    '<button type="button" id="router-apps-refresh">Проверить версии</button>') +
    `<details class="panel" id="router-apps-inventory">
      <summary>Установлено на роутере</summary>
      <div id="router-apps-installed" aria-live="polite">Читаем список Entware…</div>
    </details><div id="router-apps-list" aria-live="polite">Проверяем доступные версии…</div>`;
}

function bindRouterApps() {
  const target = $("#router-apps-list");
  const refreshButton = $("#router-apps-refresh");
  const inventory = $("#router-apps-installed");
  let running = false;
  async function loadInventory() {
    try {
      const result = await api("router-apps/installed");
      if (!inventory.isConnected) return;
      const items = Object.entries(result.packages || {}).sort(([a], [b]) => a.localeCompare(b));
      const rows = items.map(([name, version]) => `<li>${esc(name)} · ${esc(version)}</li>`).join("");
      inventory.innerHTML = `<p>Пакетов Entware: ${items.length}.</p>
        ${result.doqd ? "<p>Обнаружен внешний keenetic-doq.</p>" : ""}
        <ul>${rows}</ul>`;
    } catch (error) {
      if (inventory.isConnected) inventory.textContent = error.message;
    }
  }
  async function load(refresh = false) {
    refreshButton.disabled = true;
    try {
      const items = await api(refresh ? "router-apps?refresh=1" : "router-apps");
      if (!target.isConnected) return;
      target.innerHTML = items.map((app) =>
        `<section class="panel">
          <h2>${esc(app.title)}</h2>
          <p>На роутере: ${esc(app.installed || (app.detected ? "обнаружено вне Entware" : "не установлено"))} · Выпуск: ${esc(app.latest || "не проверен")}</p>
          ${app.error ? `<p role="status">${esc(app.error)}</p>` : ""}
          <div class="form-actions">
            ${app.action ? `<button type="button" data-router-app="${esc(app.id)}">${app.action === "upgrade" ? "Обновить" : "Установить"}</button>` : ""}
            <a href="${esc(app.source)}" target="_blank" rel="noopener noreferrer">${app.source.startsWith("https://bin.entware.net/") ? "Репозиторий Entware" : "Проект на GitHub"}</a>
          </div>
        </section>`).join("");
      for (const button of target.querySelectorAll("[data-router-app]")) {
        button.onclick = async () => {
          if (running) return;
          const app = items.find((item) => item.id === button.dataset.routerApp);
          if (!app || !window.confirm(`Установить ${app.title} ${app.latest}? Entware может установить зависимости и запустить службу.`)) return;
          running = true;
          refreshButton.disabled = true;
          for (const control of target.querySelectorAll("button")) control.disabled = true;
          button.textContent = "Устанавливается…";
          try {
            const result = await api("router-apps/install", "POST", { id: app.id, version: app.latest });
            if (target.isConnected) notify(`${app.title} ${result.installed} установлен.`);
          } catch (err) {
            if (target.isConnected) notify(err.message, true);
          } finally {
            running = false;
            if (target.isConnected) await Promise.all([load(), loadInventory()]);
          }
        };
      }
    } catch (err) {
      if (target.isConnected) target.textContent = err.message;
    } finally {
      refreshButton.disabled = running;
    }
  }
  refreshButton.onclick = () => Promise.all([load(true), loadInventory()]);
  loadInventory();
  load();
}

function subscriptionsPage() {
  const title = heading("Подписки VPS", "Управление доступом к защищённому DNS.");
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
  if (location.protocol !== "https:" && !loopback) {
    const url = new URL(location.href);
    url.protocol = "https:";
    url.port = "9443";
    return title + `<p class="panel"><a href="${esc(url.href)}">Открыть защищённую панель Pilot</a></p>`;
  }
  return title + `<section class="panel">
    <p id="vps-status" role="status">Проверяем настройки подключения…</p>
    <div class="form-actions">
      <button id="vps-connect" type="button" class="primary" hidden>Подключить</button>
      <button id="vps-disconnect" type="button" hidden>Отключить</button>
      <button id="vps-edit" type="button" hidden>Изменить подключение</button>
    </div>
    <form id="vps-connection" hidden>
      <div class="two-fields">
        <label>IP VPS<input name="host" required maxlength="45" spellcheck="false"></label>
        <label>Порт SSH<input name="port" type="number" min="1" max="65535" value="22" required></label>
        <label>Логин SSH<input name="sshUser" autocomplete="off" required maxlength="64"></label>
        <label>Пароль SSH<input name="sshPassword" type="password" autocomplete="off" required maxlength="512"></label>
      </div>
      <small>При первом входе Pilot найдёт ключ VPS и попросит подтвердить его.</small>
      <div class="two-fields">
        <label>Логин администратора подписок<input name="username" autocomplete="off" required maxlength="48"></label>
        <label>Пароль администратора подписок<input name="password" type="password" autocomplete="off" required maxlength="128"></label>
      </div>
      <button type="submit" class="primary">Сохранить и подключить</button>
    </form>
  </section><section id="vps-users" class="panel" hidden>
    <div class="panel-head"><h2>Пользователи</h2><button id="vps-refresh" type="button">Обновить</button></div>
    <form id="vps-issue">
      <div class="settings-grid">
        <label>Название ключа<input name="label" required maxlength="48"></label>
        <label>Дней доступа<input name="days" type="number" min="1" max="365" value="30" required></label>
        <label>DNS-запросов в сутки<input name="quota" type="number" min="0" max="1000000" value="0" required></label>
      </div>
      <button type="submit">Выдать ключ</button>
      <small>Лимит 0 означает без ограничений.</small>
    </form>
    <label id="vps-issued" hidden>Новый ключ
      <input readonly id="vps-key" autocomplete="off" spellcheck="false">
      <button id="vps-hide-key" type="button">Скрыть ключ</button>
    </label>
    <div class="table-scroll">
      <table class="probe-table">
        <thead><tr><th>Пользователь</th><th>Доступ</th><th>DNS сегодня</th><th>Последний запрос</th><th>Действия</th></tr></thead>
        <tbody id="vps-entries"></tbody>
      </table>
    </div>
  </section>`;
}

function bindSubscriptionsPage() {
  const form = $("#vps-connection");
  if (!form) return;
  const status = $("#vps-status");
  const connect = $("#vps-connect");
  const disconnect = $("#vps-disconnect");
  const edit = $("#vps-edit");
  const users = $("#vps-users");
  const issue = $("#vps-issue");
  const entries = $("#vps-entries");
  const session = panelSession;
  const current = () => form.isConnected && signedIn && session === panelSession;
  const call = (action, data) => api("vps/subscriptions", "POST", {action, ...data});
  let configured = false, connected = false, busy = false, rows = [];
  const date = time => time ? new Date(time * 1000).toLocaleString("ru-RU") : "—";
  const hideKey = () => {
    $("#vps-key").value = "";
    $("#vps-issued").hidden = true;
  };
  function renderRows(items) {
    rows = items;
    const labels = {renew:"Изменить срок", quota:"Изменить лимит", block:"Заблокировать", unblock:"Разблокировать", revoke:"Отозвать"};
    entries.innerHTML = rows.map(row => {
      const state = row.revoked ? "Отозван" : row.blocked ? "Заблокирован" :
        row.expires <= Date.now() / 1000 ? "Истёк" : "Действует до " + date(row.expires);
      const actions = row.revoked ? [] : ["renew", "quota", row.blocked ? "unblock" : "block", "revoke"];
      return `<tr><td>${esc(row.label)}</td><td>${esc(state)}</td><td>${esc(row.usage_today)}${row.quota ? " из " + esc(row.quota) : ""}</td>
        <td>${esc(date(row.last_seen))}</td><td><div class="form-actions">${actions.map(action =>
          `<button type="button" data-vps-action="${action}" data-vps-id="${esc(row.id)}">${labels[action]}</button>`).join("")}</div></td></tr>`;
    }).join("") || '<tr><td colspan="5">Ключей пока нет.</td></tr>';
  }
  function show(view) {
    configured = view.configured;
    connected = view.connected;
    if (view.host) form.elements.host.value = view.host;
    connect.hidden = !configured || connected;
    disconnect.hidden = !connected;
    edit.hidden = !configured;
    form.hidden = configured;
    users.hidden = !connected;
    status.textContent = connected ? "Подключено · " + (view.server || view.host) :
      configured ? "Подключение сохранено" : "Укажите данные VPS";
    if (view.entries) renderRows(view.entries);
    if (!connected) { hideKey(); renderRows([]); }
  }
  async function refreshAfterError(message) {
    try {
      const state = await call("status");
      if (!current()) return;
      show(state);
    } catch (_) {
      if (!current()) return;
      connected = false;
      users.hidden = true;
      disconnect.hidden = true;
      connect.hidden = !configured;
      hideKey();
      renderRows([]);
    }
    status.textContent = message;
  }
  async function run(action, data, quiet = false) {
    if (busy) return;
    busy = true;
    if (!quiet) status.textContent = action === "connect" ? "Подключаемся…" : "Выполняем…";
    try {
      if (action === "connect" && data?.connection) {
        const {host, port} = data.connection.ssh;
        status.textContent = "Ищем SSH-ключ VPS…";
        const key = await call("discover", {connection:{ssh:{host, port}}});
        if (!current()) return;
        if (!key.fingerprint) throw new Error("Pilot не получил ключ VPS");
        if (!key.trusted && !window.confirm(
          "Доверять VPS " + host + " (порт " + port + ")?\n\n" + key.fingerprint +
          "\n\nЕсли провайдер показывает отпечаток Ed25519, сверьте его перед подтверждением."
        )) {
          status.textContent = "Подключение отменено";
          return;
        }
        data.connection.fingerprint = key.fingerprint;
        form.elements.sshPassword.value = "";
        form.elements.password.value = "";
        status.textContent = "Подключаемся…";
      }
      const view = await call(action, data);
      if (!current()) return;
      show(view);
      if (view.issued) {
        $("#vps-key").value = view.issued.key;
        $("#vps-issued").hidden = false;
        issue.elements.label.value = "";
      }
      if (["issue", "renew", "quota", "block", "unblock", "revoke"].includes(action)) {
        status.textContent = "Изменения сохранены. Обновляем список…";
        try {
          const updated = await call("list");
          if (current()) show(updated);
        } catch (error) {
          if (current()) await refreshAfterError("Изменения сохранены. Список не обновился: " + error.message);
        }
      }
    } catch (error) {
      if (!current()) return;
      await refreshAfterError(error.message);
      if (current() && (action === "status" || data?.connection)) form.hidden = false;
    } finally {
      if (data?.connection) {
        form.elements.sshPassword.value = "";
        form.elements.password.value = "";
        data.connection.ssh.password = "";
        data.connection.password = "";
      }
      busy = false;
    }
  }
  form.onsubmit = event => {
    event.preventDefault();
    if (busy) return;
    const fields = form.elements;
    const connection = {
      ssh: {host: fields.host.value.trim(), port: fields.port.value, user: fields.sshUser.value.trim(), password: fields.sshPassword.value},
      username: fields.username.value.trim(), password: fields.password.value,
    };
    run("connect", {connection});
  };
  connect.onclick = () => run("connect");
  disconnect.onclick = () => run("disconnect");
  edit.onclick = () => { if (!busy) { form.hidden = false; form.elements.host.focus(); } };
  $("#vps-refresh").onclick = () => run("list");
  $("#vps-hide-key").onclick = hideKey;
  issue.onsubmit = event => {
    event.preventDefault();
    if (busy) return;
    const {label, days, quota} = issue.elements;
    const name = label.value.trim();
    if (rows.some(row => row.label === name) && !confirm("Заменить ключ «" + name + "»?")) return;
    hideKey();
    run("issue", {label:name, days:Number(days.value), quota:Number(quota.value)});
  };
  entries.onclick = event => {
    const button = event.target.closest("[data-vps-action]");
    if (!button || busy) return;
    const {vpsAction:action, vpsId:id} = button.dataset;
    const row = rows.find(item => item.id === id);
    if (!row) return;
    if (action === "revoke" && !confirm("Отозвать ключ «" + row.label + "»?")) return;
    const data = {id};
    if (action === "renew" || action === "quota") {
      const term = action === "renew";
      const raw = prompt(term ? "Дней доступа с сегодняшнего дня (1–365)" : "Запросов в сутки (0 — без ограничений)", term ? "30" : row.quota);
      if (raw === null) return;
      const value = Number(raw);
      if (!/^\d+$/.test(raw.trim()) || value < (term ? 1 : 0) || value > (term ? 365 : 1000000)) {
        status.textContent = "Проверьте введённое число";
        return;
      }
      data[term ? "days" : "quota"] = value;
    }
    run(action, data);
  };
  run("status").then(() => { if (current() && connected) run("list"); });
  function poll() {
    setTimeout(async () => {
      if (!current()) return;
      if (connected && form.hidden && document.visibilityState === "visible") {
        await run("list", undefined, true);
      }
      poll();
    }, 30000);
  }
  poll();
}

function renderPage() {
  if (batch && location.hash && location.hash !== "#overview") cancelBatch();
  page = location.hash.slice(1);
  if (page === "geo") page = "telegram";
  if (!labels[page]) page = "overview";
  $("#breadcrumb").textContent = labels[page];
  const navigation = document.querySelectorAll(".sidebar nav [data-page]");
  for (const link of navigation) {
    const current = link.dataset.page === page;
    const wasCurrent = link.classList.contains("active");
    link.classList.toggle("active", current);
    if (current) {
      link.setAttribute("aria-current", "page");
      const group = link.closest(".nav-group");
      if (group && !wasCurrent) group.open = true;
    } else {
      link.removeAttribute("aria-current");
    }
  }
  $("#content").innerHTML =
    page === "overview"
      ? overview()
      : page === "profiles"
        ? profiles()
        : page === "tune"
          ? tune()
          : page === "settings"
            ? settings()
            : page === "device" ? devicePage()
            : page === "updates" ? updatesPage()
            : page === "doq" ? dnsRelayPage()
            : page === "apps" ? routerAppsPage()
            : page === "subscriptions" ? subscriptionsPage()
            : page === "telegram" ? telegramTunnelPage()
            : page === "strategies"
              ? strategyCatalog()
              : page === "adaptive"
                ? heading(
                    "Коробки обхода",
                    "Группы наблюдений, найденные методы и история их проверки.",
                  ) +
                  `<div class="adaptive-heading"><details><summary>Как работают коробки</summary><p>Сходные признаки помогают выбирать кандидатов. Каждое новое соединение проверяется отдельно; группа не означает опознанное устройство провайдера.</p><p>«Скачать диагностику» сохраняет полный снимок методов и истории в JSON, независимо от фильтров. Файл содержит домены и имя WAN-интерфейса; пароли, токены, журналы и контрольные URL не включаются. На роутере ничего не меняется.</p></details><div class="adaptive-actions"><button id="adaptive-download" title="JSON с доменами и историей; без паролей и токенов">Скачать диагностику</button><button id="adaptive-health-check" type="button">Самодиагностика</button><button id="adaptive-refresh">Обновить</button><button id="adaptive-reset-all" class="danger-button" type="button">Очистить все коробки</button></div></div><section id="adaptive-health-result" class="panel" aria-live="polite" hidden></section>${adaptiveToolbar()}<div id="adaptive-results">Загрузка…</div>`
                : page === "connect"
                  ? connectPage()
                  : heading(
                      "Журнал",
                      "События контроллера и движка. Последние 200 строк.",
                      '<button id="refresh-logs">Обновить ↻</button>',
                    ) +
                    '<div class="panel"><h2>Уведомления текущего сеанса</h2><div id="notification-center"></div></div><div class="panel"><pre id="log-view" class="log-view">Загрузка…</pre></div>';
  bindActions();
  if (page === "subscriptions") bindSubscriptionsPage();
  if (page === "apps") bindRouterApps();
  if (page === "doq") { bindSmartDNS(); bindDNSRelay(); bindExternalDoqd(); }
  if(page==="telegram")bindTelegramTunnel();
  if(page==="overview"){loadTelemetry();loadOverviewBoxes();}
  if(page==="device"){loadDevice();bindDNSProbes();}
  if(page==="updates"){loadUpdates();loadSourceUpdates();}
  if (page === "logs") loadLogs();
  if (page === "adaptive") loadAdaptive();
  if (page === "connect" && !networkInfo)
    api("network")
      .then((info) => {
        networkInfo = info;
        if (page === "connect") renderPage();
      })
      .catch((e) => notify(e.message, true));
}
async function action(fn) {
  try {
    await fn();
    await refresh(true);
  } catch (e) {
    notify(e.message, true);
  }
}
function bindDomainRetry(){const button=$("#domain-retry");if(!button||button.dataset.bound)return;button.dataset.bound="true";button.addEventListener("click",()=>action(async()=>{await api("domain-search","POST",state.domain_job.scope);notify("Домен поставлен в очередь полного автоподбора");}));}
function bindActions() {
  bindDomainRetry();bindMethodViews();bindTrials();bindCheckActions();bindYoutubeVideoCheck();bindYoutubeRestore();bindTelegramNative();bindPerformanceRescue();
  $("#method-search")?.addEventListener("input",e=>{methodQuery=e.target.value;$("#method-results").innerHTML=methodResults();bindMethodViews();});
  $("#method-family")?.addEventListener("change",e=>{methodFamily=e.target.value;$("#method-results").innerHTML=methodResults();bindMethodViews();});
  $("#update-check")?.addEventListener("click",async e=>{const button=e.currentTarget;button.disabled=true;try{await api("updates/check","POST",{});await loadUpdates(true);}catch(error){notify(error.message,true);button.disabled=false;}});
  $("#update-install")?.addEventListener("click",e=>{if(updatesData?.available&&!updatesData.running)startMonitoredUpdate("updates/install",{version:updatesData.latest},"Подписанный канал",e.currentTarget);});
  $("#update-monitor-open")?.addEventListener("click",()=>openUpdateMonitor());
  $("#custom-service-form")?.addEventListener("submit",event=>{event.preventDefault();serviceAction(async()=>{
    const f=event.target,bytes=new Uint32Array(2);crypto.getRandomValues(bytes);const id="custom-"+[...bytes].map(v=>v.toString(16).padStart(8,"0")).join("");
    const url=f.elements.url.value.trim(),source=f.elements.source.value.trim(),domains=lines(f.elements.domains.value);
    if(!domains.length)domains.push(new URL(url).hostname.toLowerCase());
    const p={id,name:f.elements.name.value.trim(),strategy:"none",domains,targets:[{url,status:200,contains:f.elements.contains.value}],domain_source:source,auto_domains:Boolean(source&&f.elements.auto.checked)};
    await api("services/custom","POST",p);
    let message="Сервис добавлен";if(source){try{await api("services/"+id+"/domains","POST",{});}catch(e){message+="; домены пока не загружены: "+e.message;}}
    notify(message);f.reset();
  });});
  document.querySelectorAll("[data-hostlist-import]").forEach(input=>input.addEventListener("change",async()=>{
    const id=input.dataset.hostlistImport,file=input.files[0];if(!file)return;
    const session=panelSession;
    try{
      if(file.size>262144)throw Error("Файл больше 256 КиБ.");
      const parsed=parseLocalHostlist(await file.text());
      if(!signedIn||session!==panelSession||!input.isConnected)return;
      const draft=readProfileDraft(id);
      draft.domains=mergeLocalHostlist(draft.domains,parsed.domains);
      $("#domains-"+id).value=draft.domains.join("\n");profileDrafts.set(id,draft);
      notify("В черновике "+draft.domains.length+" доменов; пропущено "+parsed.skipped+". Нажмите «Сохранить».");
    }catch(e){if(session===panelSession)notify(e.message,true);}finally{input.value="";}
  }));
  document.querySelectorAll("[data-hostlist-export]").forEach(button=>button.addEventListener("click",()=>{
    const id=button.dataset.hostlistExport,draft=readProfileDraft(id);
    const url=URL.createObjectURL(new Blob([draft.domains.join("\n")+"\n"],{type:"text/plain"}));
    const link=document.createElement("a");link.href=url;link.download=id+"-hostlist.txt";link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  }));
  document.querySelectorAll("[data-expand-domains]").forEach(button=>button.addEventListener("click",()=>serviceAction(async()=>{
    const id=button.dataset.expandDomains,c=structuredClone(state.config),draft=readProfileDraft(id),preset=state.service_presets.find(s=>s.profile.id===id);
    if(!preset)throw new Error("Сервис отсутствует в каталоге");
    draft.domains=expandedProfileDomains(draft,preset,c.profiles);c.profiles[c.profiles.findIndex(p=>p.id===id)]=draft;
    await api("config","PUT",c);profileDrafts.delete(id);notify("Домены дополнены: "+draft.domains.length+". Стратегия и контрольные запросы сохранены.");
  })));
  document.querySelectorAll("[data-domain-sync]").forEach(button=>button.addEventListener("click",()=>serviceAction(async()=>{
    const id=button.dataset.domainSync,c=structuredClone(state.config),draft=readProfileDraft(id);if(!draft.domain_source)throw new Error("Выберите источник доменов");c.profiles[c.profiles.findIndex(p=>p.id===id)]=draft;
    await api("config","PUT",c);profileDrafts.delete(id);await api("services/"+id+"/domains","POST",{});notify("Домены загружены и проверены");
  })));

  $("#adaptive-refresh")?.addEventListener("click", loadAdaptive);
  $("#adaptive-download")?.addEventListener("click", downloadDiagnostics);
  $("#adaptive-health-check")?.addEventListener("click", showDiagnosticHealth);
  $("#adaptive-reset-all")?.addEventListener("click", (event) => {
    if (!window.confirm("Удалить накопленное обучение и историю всех коробок? Ручные правила сохранятся. Возможен краткий перерыв обхода. Новые подключения начнут обучение заново.")) return;
    const button = event.currentTarget;
    button.disabled = true;
    action(async () => {
      try {
        await api("adaptive/domain", "POST", {host:"", action:"reset_all"});
        adaptiveDetails.clear(); adaptiveDrafts.clear();
        await loadAdaptive();
        notify("Обучение всех коробок очищено; ручные правила сохранены");
      } finally { button.disabled = false; }
    });
  });
  $("#adaptive-search")?.addEventListener("input", (event) => {
    adaptiveQuery = event.target.value;
    adaptiveRevealSaved = true;
    renderAdaptive();
  });
  $("#adaptive-filter")?.addEventListener("change", (event) => {
    adaptiveFilter = event.target.value;
    adaptiveRevealSaved = true;
    renderAdaptive();
  });
  $("#catalog-update")?.addEventListener("click", () =>
    action(async () => {
      await api("catalog/update", "POST", {});
      notify(
        "Каталог загружен и проверен. Запустите подбор для применения новых вариантов.",
      );
    }),
  );
  $("#connect-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector("button");
    button.disabled = true;
    const tune = $("#connect-tune").checked;
    try {
      const c = structuredClone(state.config);
      c.wan = $("#connect-wan").value;
      await api("config", "PUT", c);
      await api("service", "POST", { enabled: true });
      if (tune && c.profiles.some((p) => p.id === "youtube"))
        await api("tune", "POST", { profile: "youtube" });
      await refresh();
      location.hash = tune ? "tune" : "overview";
      notify("Обход включён");
    } catch (e) {
      $("#connect-error").textContent = e.message;
      button.disabled = false;
    }
  });
  $("#service-toggle")?.addEventListener("click", () =>
    action(() => api("service", "POST", { enabled: !state.config.enabled })),
  );
  $("#tune-start")?.addEventListener("click", () =>
    action(() => api("tune", "POST", { profile: $("#tune-profile").value })),
  );
  $("#tune-cancel")?.addEventListener("click", () =>
    action(() => api("tune/cancel", "POST", {})),
  );
  $("#refresh-logs")?.addEventListener("click", loadLogs);
  document.querySelectorAll("[data-tune-profile]").forEach((button) =>
    button.addEventListener("click", () =>
      action(async () => {
        await api("tune", "POST", { profile: button.dataset.tuneProfile });
        location.hash = "tune";
      }),
    ),
  );
  document.querySelectorAll("[data-save-profile]").forEach((button) => button.addEventListener("click", () => serviceAction(async () => {
    const id = button.dataset.saveProfile, c = structuredClone(state.config);
    const submitted = readProfileDraft(id);
    c.profiles[c.profiles.findIndex((p) => p.id === id)] = submitted;
    await api("config", "PUT", c);
    if (JSON.stringify(profileDrafts.get(id) || submitted) === JSON.stringify(submitted)) profileDrafts.delete(id);
    notify("Профиль сохранён");
  })));
  document.querySelectorAll("[data-remove-service]").forEach((button) => button.addEventListener("click", () => serviceAction(async () => {
    const id = button.dataset.removeService;
    await api("services/" + encodeURIComponent(id), "DELETE");
    profileDrafts.delete(id); profileOpen.delete(id);
    if (selectedTuneProfile === id) selectedTuneProfile = "";
    notify("Профиль удалён; ручные правила и обучение сохранены");
  })));
  document.querySelectorAll("[data-profile-card]").forEach((card) => {
    const id = card.dataset.profileCard;
    card.addEventListener("toggle", () => profileOpen.set(id, card.open));
    card.addEventListener("input", () => profileDrafts.set(id, readProfileDraft(id)));
    card.addEventListener("change", () => profileDrafts.set(id, readProfileDraft(id)));
  });
  $("#service-catalog")?.addEventListener("toggle", (event) => { serviceCatalogOpen = event.currentTarget.open; });
  $("#service-search")?.addEventListener("input", (event) => {
    serviceCatalogQuery = event.target.value;
    $("#service-preset-list").innerHTML = presetRows();
    bindPresetActions($("#service-preset-list"));
  });
  $("#tune-profile")?.addEventListener("change", (event) => {
    selectedTuneProfile = event.target.value;
    $("#tune-profile-note").textContent = presetNote(selectedTuneProfile);
  });
  bindPresetActions(document);
  bindSettingsBackup();
  renderNotifications();
  updateServiceButtons();
  $("#settings-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    action(async () => {
      const c = structuredClone(state.config);
      c.wan = $("#wan").value.trim();
      [
        "ipv6",
        "ppe",
        "quic",
        "discord_voice",
        "youtube_stable",
        "auto",
        "auto_catalog",
        "adaptive",
        "adaptive_reuse",
        "adaptive_active",
        "background_paused",
        "lightweight",
        "background_other_domains",
        "adaptive_fast_start",
        "probe_load_guard",
      ].forEach((key) => (c[key] = $(`#${key}`).checked));
      c.adaptive_global_max_switches = Number($("#adaptive-global-max").value);
      c.adaptive_cooldown_seconds = Number($("#adaptive-cooldown").value);
      c.adaptive_max_switches = Number($("#adaptive-max-switches").value);
      c.interval_minutes = Number($("#interval").value);
      c.timeout_seconds = Number($("#timeout").value);
      c.attempts = Number($("#attempts").value);
      c.history_retention_days=Number($("#history-retention").value);
      c.exclusions = lines($("#exclusions").value);
      await api("config", "PUT", c);
      notify("Настройки сохранены");
    });
  });
}
const symptomLabels = {
  rst: "Ранний сброс соединения",
  retransmission: "Повторные передачи",
  tls_alert: "Ранний TLS alert",
  unknown: "Признак пока не определён",
};
const originLabels = {
  initial: "Начальный метод",
  pool: "Из общего набора",
  learned: "По опыту коробки",
  restored: "Сохранённый метод",
  manual: "Выбран вручную",
};
const tlsLabels = {
  tls12: "TLS 1.2",
  tls13: "TLS 1.3",
  legacy: "Другой TLS",
  unknown: "TLS не определён",
};
function observedStatus(s) {
  if (s === "held") return "Смена отложена";
  return s === "connected"
    ? "Есть ответ"
    : s === "failed"
      ? "Неудача"
      : s === "selected"
        ? "Выбран для проверки"
        : "Пробуется";
}
function eventReason(r) {
  if (r.status === "held")
    return (
      (r.hold_reason === "limit"
        ? "Лимит смен домена или движка за 10 минут"
        : "Пауза между сменами") +
      " · до " +
      new Date(r.hold_until * 1000).toLocaleTimeString("ru-RU")
    );
  if (r.origin === "manual") return "Метод выбран вручную";
  if (r.status === "connected") return "Наблюдалась передача данных";
  return symptomLabels[r.symptom] || symptomLabels.unknown;
}
function currentHold(r, enabled = true, now = Date.now() / 1000) {
  if (!enabled || r.applied_strategy || r.paused || r.pinned || !(r.hold_until > now)) return null;
  if (r.hold_reason !== "limit" && r.hold_reason !== "cooldown") return null;
  return {
    reason: r.hold_reason,
    label: r.hold_reason === "limit" ? "Лимит смен домена или движка за 10 минут" : "Пауза между сменами",
    until: r.hold_until,
  };
}
const observationFreshSeconds = 24 * 60 * 60;
function observationStale(r, now = Date.now() / 1000) {
  return !(r.updated > 0) || now - r.updated >= observationFreshSeconds;
}
function observationHasContext(r) {
  const wan = state?.config?.wan;
  return Boolean(r.network && r.network !== "-" && r.port > 0 && (!wan || r.network === wan));
}
function boxHasRecentTraffic(b) {
  return [...b.hosts, ...b.history].some((r) => observationHasContext(r) && !observationStale(r));
}
// Aggregate repeated outcomes only until the next state transition in this
// domain/group/context. Other domains can be interleaved without breaking a run.
function groupedHistory(rows) {
  const groups = [], lastByContext = new Map();
  rows.forEach((r, index) => {
    const context = JSON.stringify([r.host, r.group, r.network, r.port]);
    const signature = JSON.stringify([r.strategy, r.status, r.symptom, r.origin,
      r.status === "held" ? r.hold_reason : null,
      r.status === "held" ? r.hold_until : null]);
    let group = lastByContext.get(context);
    if (group?.signature === signature) {
      group.row = { ...r, event_count: group.row.event_count + (r.event_count || 1), first_updated: group.row.first_updated };
      group.index = index;
    } else {
      group = { signature, index, row: { ...r, event_count: r.event_count || 1, first_updated: r.first_updated ?? r.updated } };
      groups.push(group);
      lastByContext.set(context, group);
    }
  });
  return groups.sort((a, b) => b.index - a.index).map((g) => g.row);
}
function retryObservationText(r,enabled=true,now=Date.now()/1000){
  if(!enabled||!state?.config?.adaptive_active||!r.retry_at||r.paused||r.pinned||!observationHasContext(r))return "";
  return r.retry_at>now?"Повтор домена не раньше "+new Date(r.retry_at*1000).toLocaleString("ru-RU"):"Домен в очереди повторной проверки";
}
function currentObservationStatus(r, enabled = true) {
  if (r.paused) return "Приостановлен";
  if (r.pinned && r.pinned !== r.strategy) return "Ожидает наблюдений";
  if (r.https_measured) return "HTTPS подтверждён";
  if (retryObservationText(r,enabled)) return "Повторная проверка";
  if (r.applied_strategy && r.applied_strategy !== r.strategy) return "Ожидает новых подключений";
  if (currentHold(r, enabled)) return "Смена отложена";
  if (observationStale(r)) return "Нет свежих наблюдений";
  if (!observationHasContext(r)) return "Сохранённое наблюдение";
  return observedStatus(r.status);
}
function currentObservationReason(r, enabled = true) {
  if (r.paused) return "Действует ручное исключение";
  if (r.pinned && r.pinned !== r.strategy) return "Для закреплённого метода ещё нет наблюдений";
  if (r.https_measured) return "Собственные HTTPS-пробы роутера подтвердили метод. Видео и голос отдельно не проверены.";
  if (r.applied_strategy && r.applied_strategy !== r.strategy) return "Для новых подключений применяется другой метод; строка содержит прежнее наблюдение";
  const hold = currentHold(r, enabled);
  if (hold) return `${hold.label} · до ${new Date(hold.until * 1000).toLocaleString("ru-RU")}`;
  if (observationStale(r)) return "За последние сутки нет записанных наблюдений; метод сохранён.";
  if (!observationHasContext(r)) return "Наблюдение относится к прежнему или неполному контексту подключения";
  return eventReason(r);
}
function observationTone(r, history, enabled) {
  if (!history) {
    if (r.paused || currentHold(r, enabled) || retryObservationText(r,enabled) || (r.pinned && r.pinned !== r.strategy)) return "warn";
    if (observationStale(r) || !observationHasContext(r)) return "neutral";
  }
  return r.status === "failed" ? "fail" : r.status === "connected" ? "" : "warn";
}
function observationTable(rows, history = false, enabled = true) {
  if (!rows.length) return '<p class="subtle">Наблюдений пока нет.</p>';
  return `<table class="probe-table"><thead><tr><th>Сайт / метод</th><th>Результат</th><th>Причина / источник</th><th>Время</th></tr></thead><tbody>${rows.map((r) => `<tr><td>${esc(r.host)}<br><small>${esc(strategyName(history ? r.strategy : r.pinned || r.applied_strategy || r.strategy))}</small></td><td>${badge(history ? observedStatus(r.status) : currentObservationStatus(r, enabled), observationTone(r, history, enabled))}${history && r.event_count > 1 ? `<br><small>Событий: ${r.event_count}</small>` : ""}${!history && r.https_measured ? '<br><small>HTTPS подтверждён роутером</small>' : ""}${!history && r.pinned ? '<br><small>Закреплён вручную</small>' : ""}${retryObservationText(r,enabled)?`<br><small>${esc(retryObservationText(r,enabled))}</small>`:""}</td><td>${esc(history ? eventReason(r) : currentObservationReason(r, enabled))}<br><small>${esc(originLabels[r.origin] || originLabels.restored)}</small></td><td>${history && r.event_count > 1 && r.first_updated !== r.updated ? `${esc(new Date(r.first_updated * 1000).toLocaleString("ru-RU"))}<br>— ` : ""}${esc(new Date(r.updated * 1000).toLocaleString("ru-RU"))}</td></tr>`).join("")}</tbody></table>`;
}
function controlScope(b) {
  return {
    tls: tlsLabels[b.tls] ? b.tls : "any",
    family: ["ipv4", "ipv6"].includes(b.family) ? b.family : "any",
    port: b.port || 0,
  };
}
function scopeText(p) {
  return `${tlsLabels[p.tls] || "Любой TLS"} · ${p.family === "ipv4" ? "IPv4" : p.family === "ipv6" ? "IPv6" : "Любой IP"} · ${p.port || "обрабатываемые порты"}`;
}
function matchingPin(host, scope) {
  return (state.config.domain_pins || []).find(
    (p) =>
      p.host === host &&
      (p.tls === "any" || p.tls === scope.tls) &&
      (p.family === "any" || p.family === scope.family) &&
      (!p.port || p.port === scope.port),
  );
}
function controlData(host, scope) {
  return `data-host="${esc(host)}" data-tls="${esc(scope.tls)}" data-family="${esc(scope.family)}" data-port="${scope.port}"`;
}
function domainControls(b, domains) {
  const scope = controlScope(b);
  return `<details class="domain-management" data-view-key="${esc(b.id)}/controls"><summary>Управление доменами</summary><p class="subtle">Закрепление: ${esc(scopeText(scope))}. Пауза охватывает домен и поддомены. Сброс удаляет опыт только выбранного имени во всех контекстах.</p>${domains
    .map((host) => {
      const pin = matchingPin(host, scope),
        ownPause = (state.config.paused_domains || []).includes(host),
        excluded = [
          ...state.config.exclusions,
          ...(state.config.paused_domains || []),
        ].find((d) => host === d || host.endsWith("." + d));
      const current =
        pin?.strategy ||
        b.hosts.find((r) => r.host === host)?.strategy ||
        "none";
      return `<form class="domain-control" ${controlData(host, pin || scope)}><strong>${esc(host)}</strong><label>Метод для закрепления<select name="strategy">${strategyOptions(current)}</select></label><div class="domain-buttons"><button type="submit" ${manualBlocked() ? "disabled" : ""}>${pin ? "Изменить закрепление" : "Закрепить метод"}</button>${pin ? `<button type="button" data-domain-action="unpin" ${controlData(host, pin)}>Снять закрепление</button>` : ""}${ownPause ? '<button type="button" data-domain-action="resume">Возобновить обработку</button>' : !excluded ? '<button type="button" data-domain-action="pause">Приостановить</button>' : ""}<button type="button" data-domain-action="reset">Сбросить обучение</button></div>${excluded ? `<small>Обработка приостановлена правилом ${esc(excluded)}. ${!ownPause ? "Правила исключения — в настройках." : ""}</small>` : ""}</form>`;
    })
    .join("")}</details>`;
}
function manualRules() {
  const pins = state.config.domain_pins || [],
    paused = state.config.paused_domains || [];
  return `<details class="panel adaptive-rules" data-view-key="manual-rules"><summary>Ручные правила · ${pins.length} закреплений · ${paused.length} пауз</summary><p>Изменения правил и сброс обучения перезапускают работающий движок; возможен краткий перерыв. Закрепления действуют и при выключенном автоподборе по трафику.</p>${pins.map((p) => `<div class="manual-rule"><div><strong>${esc(p.host)}</strong><small>${esc(strategyName(p.strategy))} · ${esc(scopeText(p))}</small></div><button type="button" data-domain-action="unpin" ${controlData(p.host, p)}>Снять закрепление</button></div>`).join("")}${paused.map((host) => `<div class="manual-rule"><div><strong>${esc(host)}</strong><small>Пауза обработки по имени, включая поддомены</small></div><button type="button" data-domain-action="resume" data-host="${esc(host)}">Возобновить</button></div>`).join("")}${!pins.length && !paused.length ? '<p class="subtle">Выберите «Управление доменами» в карточке коробки, чтобы добавить правило.</p>' : ""}</details>`;
}
function bindDomainControls(root) {
  const submit = (button, data) =>
    action(async () => {
      button.disabled = true;
      try {
        await api("adaptive/domain", "POST", data);
        for (const key of adaptiveDrafts.keys()) {
          if (JSON.parse(key).host === data.host) adaptiveDrafts.delete(key);
        }
        notify(
          data.action === "reset"
            ? "Обучение домена сброшено; ручные правила сохранены"
            : "Правило домена сохранено",
        );
      } finally {
        button.disabled = false;
      }
    });
  root.querySelectorAll(".domain-control").forEach((form) =>
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const data = {
        ...form.dataset,
        port: Number(form.dataset.port),
        action: "pin",
        strategy: form.elements.strategy.value,
      };
      submit(form.querySelector("[type=submit]"), data);
    }),
  );
  root.querySelectorAll("[data-domain-action]").forEach((button) =>
    button.addEventListener("click", () => {
      const source = button.dataset.host
        ? button
        : button.closest(".domain-control");
      const data = {
        host: source.dataset.host,
        action: button.dataset.domainAction,
      };
      if (data.action === "unpin") {
        data.tls = source.dataset.tls;
        data.family = source.dataset.family;
        data.port = Number(source.dataset.port);
      }
      submit(button, data);
    }),
  );
}
function currentBoxMethods(rows, enabled = true, compact = false) {
  if (!rows.length)
    return '<p class="subtle">В этой коробке осталась только история. Текущих наблюдений нет.</p>';
  const groups = new Map();
  for (const r of rows) {
    const method = r.pinned || r.applied_strategy || r.strategy;
    const status = currentObservationStatus(r, enabled);
    const hold = currentHold(r, enabled);
    const key = JSON.stringify([method, status, Boolean(r.pinned), hold?.reason]);
    const item = groups.get(key) || {
      method, status, pinned: Boolean(r.pinned), count: 0,
      hold, earliest: hold?.until, latest: hold?.until,
    };
    if (hold) {
      item.earliest = Math.min(item.earliest, hold.until);
      item.latest = Math.max(item.latest, hold.until);
    }
    item.count++;
    groups.set(key, item);
  }
  const priority = { "Смена отложена": 0, "Ожидает наблюдений": 1, "Пробуется": 2,
    "Выбран для проверки": 2, "Ожидает новых подключений": 2, "HTTPS подтверждён": 3, "Есть ответ": 3, "Приостановлен": 4,
    "Сохранённое наблюдение": 5, "Нет свежих наблюдений": 6 };
  const methods = [...groups.values()].sort((a, b) => (priority[a.status] ?? 7) - (priority[b.status] ?? 7));
  return methods.slice(0, compact ? 2 : methods.length).map((m) =>
    `<div class="box-method"><div class="box-method-line"><strong>${esc(m.method === "none" ? "Без вмешательства" : strategyName(m.method))}</strong>${badge(m.status, m.status === "Есть ответ" ? "" : "neutral")}</div><small>Доменов: ${m.count}${m.pinned ? " · закреплено вручную" : ""}</small>${m.hold ? `<small>${esc(m.hold.label)}<br>Снятие ограничения: ${esc(new Date(m.earliest * 1000).toLocaleString("ru-RU"))}${m.latest !== m.earliest ? " — " + esc(new Date(m.latest * 1000).toLocaleString("ru-RU")) : ""}</small>` : ""}</div>`
  ).join("") + (compact && methods.length > 2 ? `<small class="subtle">Остальные методы и состояния — в разделе «Домены и методы».</small>` : "");
}
function boxExperienceEmpty(b) {
  if (!b.hosts.length) return "Текущих наблюдений нет; прежние попытки доступны в истории.";
  const active = b.hosts.filter((r) => !r.paused);
  if (!active.length) return "Обработка доменов приостановлена ручными правилами.";
  if (active.every((r) => (r.pinned || r.applied_strategy || r.strategy) === "none" && r.status === "connected"))
    return "Наблюдался ответ без вмешательства. Такой метод не пополняет опыт обхода.";
  return "Методов обхода с наблюдаемым ответом пока нет. Текущие методы показаны выше; для проверки нужны новые подключения к сайту.";
}
function boxCard(b, enabled = true) {
  const domains = [
    ...new Set([...b.hosts, ...b.history].map((r) => r.host)),
  ].sort();
  const history = groupedHistory(b.history.filter(r=>r.updated>=historyCutoff && (!historyHours || r.updated>=Date.now()/1000-historyHours*3600)));
  const eventTotal = history.reduce((sum,r)=>sum+(r.event_count||1),0);
  const allEvents = b.history.reduce((sum,r)=>sum+(r.event_count||1),0);
  return `<article class="panel bypass-box" data-box="${esc(b.id)}">
    <div class="panel-head"><h2>${esc(tlsLabels[b.tls] || tlsLabels.unknown)} · ${esc(b.family === "ipv6" ? "IPv6" : b.family === "ipv4" ? "IPv4" : "IP не определён")}</h2><span class="subtle">Домены: ${domains.length}</span></div>
    <p class="box-health">${esc(boxHealthLabel(b,enabled))} · смены в записанных 10-минутных окнах: ${boxHealth(b,enabled).switches}</p>
    <p class="box-context">${esc(symptomLabels[b.symptom] || symptomLabels.unknown)} · ${esc(b.network === "-" ? "WAN не записан" : b.network)}${b.port ? ":" + b.port : ""}</p>
    <p class="box-domains">${domains.slice(0, 2).map((d) => `<span title="${esc(d)}">${esc(d)}</span>`).join("")}${domains.length > 2 ? `<small>ещё ${domains.length - 2}</small>` : ""}</p>
    <div class="box-methods box-current" aria-label="Текущие методы доменов">${currentBoxMethods(b.hosts, enabled, true)}</div>
    <details data-view-key="${esc(b.id)}/observations"><summary>Домены и методы · ${domains.length}</summary>${currentBoxMethods(b.hosts, enabled)}${observationTable(b.hosts, false, enabled)}</details>
    <details data-view-key="${esc(b.id)}/experience"><summary>Опыт обхода · ${b.methods.length}</summary><div class="box-methods">${b.methods.length ? b.methods.map((m) => `<div class="box-method"><div class="box-method-line"><strong>${esc(m.name)}</strong>${badge(m.reusable ? "Кандидат по опыту" : "Сохранённое наблюдение", m.reusable ? "" : "neutral")}</div><small>${esc(familyLabels[m.family] || familyLabels.other)} · ответ на ${m.hosts} доменах</small></div>`).join("") : `<p class="subtle">${esc(boxExperienceEmpty(b))}</p>`}</div></details>
    ${domainControls(b, domains)}
    <details data-view-key="${esc(b.id)}/history"><summary>История · ${history.length} строк · событий: ${eventTotal} из ${allEvents}</summary><p class="subtle">Это накопленные попытки, не число недоступных сайтов. Фильтр выбирает группы по последнему событию; счётчик группы может включать старые попытки.</p>${observationTable(history, true)}</details>
    <small class="box-updated">Наблюдение: ${esc(new Date(b.updated * 1000).toLocaleString("ru-RU"))}</small>
  </article>`;
}
async function showDiagnosticHealth(event) {
  const button = event.currentTarget, target = $("#adaptive-health-result");
  if (!target) return;
  button.disabled = true;
  target.hidden = false;
  target.textContent = "Читаем состояние роутера…";
  try {
    const report = await api("diagnostics");
    if (target !== $("#adaptive-health-result") || !signedIn) return;
    const summary = report.history_summary;
    if (!summary || !Array.isArray(report.health_findings)) {
      target.textContent = "Этот сервер ещё не поддерживает расширенную диагностику.";
      return;
    }
    const labels = {
      enabled_service_not_running: "Служба включена, но не запущена",
      service_reported_error: "Служба сообщила об ошибке",
      observation_read_error: "Не удалось прочитать наблюдения",
      observation_slot_needs_review: "Один из файлов наблюдений требует проверки",
      no_recent_saved_observations: "Нет сохранённых наблюдений за последние сутки; это не доказывает сбой",
      active_search_client_hello_missing: "Последний поиск не получил ClientHello",
      low_opt_free_space: "На /opt менее 32 МиБ свободного места",
      other_packet_engines_detected: "Обнаружены другие обработчики пакетов; возможный конфликт требует проверки"
    };
    const windows = {3600:"Час",86400:"Сутки",604800:"Неделя"};
    target.innerHTML = `<h2>Самодиагностика</h2><p class="subtle">Снимок: ${esc(new Date(report.generated_at).toLocaleString("ru-RU"))}. Только чтение, без сетевых проб и изменения настроек.</p><ul>${report.health_findings.length ? report.health_findings.map(code=>`<li>${esc(labels[code]||code)}</li>`).join("") : "<li>В этом снимке известных предупреждений нет.</li>"}</ul><h3>История попыток</h3><p>Записей: ${esc(summary.rows)} · событий: ${esc(summary.events)} · неудачных попыток: ${esc(summary.failed_attempts)}</p><table class="probe-table"><thead><tr><th>Период</th><th>Событий (диапазон)</th><th>Смешанных групп</th></tr></thead><tbody>${(summary.windows||[]).map(w=>`<tr><td>${esc(windows[w.seconds]||w.seconds)}</td><td>${esc(w.confirmed_events===w.possible_events?String(w.confirmed_events):w.confirmed_events+"–"+w.possible_events)}</td><td>${esc(w.mixed_rows)}</td></tr>`).join("")}</tbody></table><small>История ограничена сохранёнными группами. Неудачная попытка не означает недоступность сайта. Диапазон отражает отсутствие точных времён отдельных событий.</small>`;
  } catch (e) {
    if (target === $("#adaptive-health-result")) target.textContent = "Самодиагностика недоступна: " + e.message;
  } finally {
    button.disabled = false;
  }
}
async function downloadDiagnostics(event) {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    const report = await api("diagnostics");
    const blob = new Blob([JSON.stringify(report, null, 2) + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(blob), link = document.createElement("a");
    link.href = url;
    link.download = "keenetic-pilot-diagnostics-" + new Date(report.generated_at).toISOString().replace(/[:.]/g, "-") + ".json";
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    notify("Диагностика подготовлена. Файл содержит домены и историю соединений.");
  } catch (error) {
    notify("Не удалось скачать диагностику: " + error.message, true);
  } finally {
    button.disabled = false;
  }
}
let adaptiveData = null,
  adaptiveQuery = "",
  adaptiveFilter = "all",
  adaptiveLoading = false,
  adaptiveRevealSaved = false;
let historyHours=0,historyCutoff=0;
const adaptiveDetails = new Map(), adaptiveDrafts = new Map();
function adaptiveToolbar() {
  const filters = { all: "Все состояния", stale: "Нет свежих наблюдений", probing: "Пробуется", held: "Смена отложена", connected: "Есть ответ", pinned: "Закреплён", paused: "Приостановлен" };
  return `<div class="panel adaptive-toolbar"><label>Поиск по домену<input type="search" id="adaptive-search" placeholder="Например: youtube.com" value="${esc(adaptiveQuery)}"></label><label>Состояние домена<select id="adaptive-filter">${Object.entries(filters).map(([id, name]) => `<option value="${id}" ${id === adaptiveFilter ? "selected" : ""}>${name}</option>`).join("")}</select></label><p id="adaptive-update" class="subtle" role="status">Обновление каждые 4 секунды, пока страница открыта.</p></div>`;
}
function boxMatches(b, query, filter, enabled) {
  const matchesDomain = (r) => r.host.toLowerCase().includes(query.trim().toLowerCase());
  if (filter === "all") return [...b.hosts, ...b.history].some(matchesDomain);
  return b.hosts.some((r) => {
    if (!matchesDomain(r)) return false;
    if (filter === "stale") return observationStale(r);
    if (filter === "pinned") return Boolean(r.pinned);
    if (filter === "paused") return r.paused;
    if (filter === "held") return Boolean(currentHold(r, enabled));
    if (filter === "connected") return ["Есть ответ","HTTPS подтверждён"].includes(currentObservationStatus(r, enabled));
    return filter === "probing" && ["Пробуется", "Выбран для проверки", "Ожидает наблюдений", "Ожидает новых подключений"].includes(currentObservationStatus(r, enabled));
  });
}
function adaptiveFormKey(form) {
  return JSON.stringify({ box: form.closest("[data-box]").dataset.box, ...form.dataset });
}
function saveAdaptiveView(target) {
  target.querySelectorAll("details[data-view-key]").forEach((detail) => {
    adaptiveDetails.set(detail.dataset.viewKey, detail.open);
  });
}
function renderAdaptive(force = false) {
  const target = $("#adaptive-results");
  if (!target || !adaptiveData) return;
  // Keep native selects and buttons in place while the user interacts with them.
  if (target.querySelector(".domain-control:focus-within") || (!force && target.querySelector("#history-hours:focus"))) {
    $("#adaptive-update").textContent = "Новые данные будут показаны после выхода из выбранного элемента.";
    return;
  }
  saveAdaptiveView(target);
  const data = adaptiveData, boxes = data.boxes || [];
  const visible = boxes.filter((b) => boxMatches(b, adaptiveQuery, adaptiveFilter, data.enabled));
  const recent = visible.filter(boxHasRecentTraffic).sort(problemFirst);
  const saved = visible.filter((b) => !boxHasRecentTraffic(b));
  if (adaptiveRevealSaved && (saved.length || (!adaptiveQuery.trim() && adaptiveFilter === "all"))) {
    if (saved.length && (adaptiveQuery.trim() || adaptiveFilter !== "all")) adaptiveDetails.set("saved-boxes", true);
    adaptiveRevealSaved = false;
  }
  target.innerHTML =
    loadControlPanel() + manualRules() +
    `<div class="panel"><label>История попыток<select id="history-hours">${[[0,"Всё время"],[1,"Последний час"],[24,"Последние сутки"],[168,"Последняя неделя"]].map(([v,t])=>`<option value="${v}" ${historyHours===v?"selected":""}>${t}</option>`).join("")}</select></label><div class="form-actions"><button id="history-hide" type="button">Скрыть старую историю</button><button id="history-show" type="button">Вернуть всю историю</button><button id="history-clear" type="button" class="danger-button">Очистить старые попытки</button><button id="history-restore" type="button">Восстановить опыт до очистки</button></div><small>Только отображение в текущей сессии; опыт, настройки и файл диагностики сохраняются.</small></div>` +
    (!data.enabled
      ? '<div class="notice">Включите «Автоподбор по трафику» в настройках. Текущие стратегии сохранятся.</div>'
      : '<p class="adaptive-note">«Есть ответ» — передача данных, без подтверждения видео и голоса. Свежие наблюдения — за последние сутки. Отсутствие свежих записей не останавливает автоподбор: он продолжится при новых сбоях трафика.</p>') +
    (data.error ? `<p class="fail-text">${esc(data.error)}</p>` : "") +
    `<div class="box-summary"><span>Показано коробок: <b>${visible.length} из ${boxes.length}</b></span><span>Обнаружено новых доменов: <b>${data.discovered.length}</b></span><span>Использование опыта: <b>${data.reuse ? "включено" : "выключено"}</b></span></div>` +
    (visible.length
      ? `${recent.length ? `<div class="box-grid">${recent.map((b) => boxCard(b, data.enabled)).join("")}</div>` : '<p class="subtle">Свежих наблюдений с актуальным контекстом подключения нет.</p>'}${saved.length ? `<details class="panel saved-boxes" data-view-key="saved-boxes"><summary>Сохранённый опыт и история · коробок: ${saved.length}</summary><p class="subtle">Здесь нет свежих записей с текущим WAN и известным портом. Методы сохранены; новые результаты наблюдений снова появятся в основном списке. Этот раздел ничего не отключает.</p><div class="box-grid">${saved.map((b) => boxCard(b, data.enabled)).join("")}</div></details>` : ""}`
      : boxes.length
        ? '<div class="panel empty"><h3>Совпадений нет</h3><p>Измените домен или выберите другое состояние. Поиск и состояние должны совпасть у одного домена. Карточка показывает весь контекст коробки.</p></div>'
        : '<div class="panel empty"><h3>Коробки пока не сформированы</h3><p>Включите автоподбор по трафику и откройте нужный сайт. Наблюдения появятся после ошибок или ответов настроенных сервисов. Прежние сохранённые методы продолжают действовать.</p></div>');
  target.querySelector("#history-hours")?.addEventListener("change",e=>{historyHours=Number(e.target.value);renderAdaptive(true);});
  target.querySelector("#history-hide")?.addEventListener("click",()=>{historyCutoff=Math.floor(Date.now()/1000)+1;renderAdaptive();});
  target.querySelector("#history-clear")?.addEventListener("click",()=>{if(!window.confirm("Удалить попытки старше 10 минут? Свежие результаты, текущие наблюдения и правила сохранятся. Возможен краткий перезапуск движка; резервная копия останется на роутере."))return;action(async()=>{await api("adaptive/domain","POST",{host:"",action:"clear_history"});notify("Старая история очищена");await loadAdaptive();});});
  target.querySelector("#history-restore")?.addEventListener("click",()=>{if(!window.confirm("Восстановить наблюдения и историю из последней копии перед очисткой? Более новые наблюдения будут заменены, текущие настройки не изменятся. Возможен краткий перезапуск движка."))return;action(async()=>{await api("adaptive/domain","POST",{host:"",action:"restore_history"});notify("Опыт восстановлен");await loadAdaptive();});});
  target.querySelector("#history-show")?.addEventListener("click",()=>{historyCutoff=0;historyHours=0;renderAdaptive();});
  target.querySelectorAll("details[data-view-key]").forEach((detail) => {
    const key = detail.dataset.viewKey;
    detail.open = adaptiveDetails.get(key) || false;
    detail.addEventListener("toggle", () => adaptiveDetails.set(key, detail.open));
  });
  target.querySelectorAll(".domain-control").forEach((form) => {
    const key = adaptiveFormKey(form), select = form.elements.strategy;
    const draft = adaptiveDrafts.get(key);
    if (draft && [...select.options].some((option) => option.value === draft)) select.value = draft;
    select.addEventListener("change", () => adaptiveDrafts.set(key, select.value));
    form.addEventListener("focusout", () => setTimeout(renderAdaptive, 0));
  });
  bindDomainControls(target);
  $("#adaptive-update").textContent = "Обновлено: " + new Date(data.receivedAt).toLocaleTimeString("ru-RU") + ". Автообновление каждые 4 секунды.";
}
async function loadAdaptive() {
  const target = $("#adaptive-results");
  if (!target || adaptiveLoading) return;
  adaptiveLoading = true;
  try {
    const data = await api("adaptive");
    // A response from a previous page must not overwrite a newly opened view.
    if (target !== $("#adaptive-results") || !signedIn) return;
    adaptiveData = { ...data, receivedAt: Date.now() };
    renderAdaptive();
  } catch (e) {
    if (target === $("#adaptive-results"))
      $("#adaptive-update").textContent = "Не удалось обновить наблюдения: " + e.message + ". Показаны последние полученные данные.";
  } finally {
    adaptiveLoading = false;
  }
}
const cpuSamples=[];
let telemetryLoading=false,overviewBoxesLoading=false;
function cpuChart(){const values=cpuSamples.filter(v=>v.value!=null);if(values.length<2)return '<p class="subtle">График появится после двух замеров CPU.</p>';const now=Date.now(),start=now-60000,points=values.map(v=>`${Math.max(0,Math.min(300,(v.at-start)/200))},${Math.max(0,Math.min(70,70-v.value*.7))}`).join(" ");return `<svg class="cpu-chart" viewBox="0 0 300 90" role="img" aria-label="Общая загрузка CPU за последние 60 секунд"><path d="M0 0V70H300M0 35H300" class="chart-grid"/><polyline points="${points}"/><text x="0" y="87">−60 с</text><text x="240" y="87">сейчас</text></svg>`;}
function telemetryMarkup(d){return `<div class="telemetry-cell"><span>CPU</span><strong>${d.cpu_percent==null?"—":d.cpu_percent.toFixed(1)+" %"}</strong><small>${d.cpu_percent==null?"Нет замера CPU":"Общая загрузка роутера"}</small></div><div class="telemetry-cell"><span>Память</span><strong>${d.memory_available==null?"—":prettyBytes(d.memory_total-d.memory_available)}</strong><small>из ${prettyBytes(d.memory_total||null)}</small>${d.memory_available!=null&&d.memory_total?`<meter min="0" max="${d.memory_total}" value="${d.memory_total-d.memory_available}" aria-label="Занятая память"></meter>`:""}</div><div class="telemetry-cell"><span>Температура</span>${d.temperatures.length?d.temperatures.map(t=>`<div class="sensor-value"><small>${esc(t.name)}</small><strong>${t.celsius.toFixed(1)} °C</strong></div>`).join(""):'<strong>—</strong><small>Датчики не предоставлены</small>'}</div><div class="telemetry-cell"><span>WAN · ${esc(d.wan||"не задан")}</span><strong>↓ ${prettyRate(d.rx_bytes_per_second)}</strong><strong>↑ ${prettyRate(d.tx_bytes_per_second)}</strong><small>Текущая скорость</small></div>`;}
function prettyRate(bytes){return bytes==null?"—":(bytes*8/1000000).toLocaleString("ru-RU",{maximumFractionDigits:1})+" Мбит/с";}
async function loadTelemetry(){const target=$("#network-telemetry");if(!target||telemetryLoading||document.hidden)return;telemetryLoading=true;try{const d=await api("device");if(!signedIn||target!==$("#network-telemetry"))return;deviceData=d;const now=Date.now();cpuSamples.push({at:now,value:d.cpu_percent});while(cpuSamples.length>16||cpuSamples[0]?.at<now-60000)cpuSamples.shift();target.innerHTML=telemetryMarkup(d);const chart=$("#cpu-chart");if(chart)chart.innerHTML=cpuChart();}catch(e){if(target===$("#network-telemetry"))target.textContent="Показатели недоступны: "+e.message;}finally{telemetryLoading=false;}}
function boxHealth(b,enabled=true){const stats={connected:0,probing:0,held:0,paused:0,pinned:0,stale:0,switches:0};const now=Date.now()/1000;for(const r of b.hosts){if(r.window_start>0&&r.window_start<=now&&r.window_start+600>now)stats.switches+=r.switches||0;if(r.paused)stats.paused++;else if(observationStale(r))stats.stale++;else if(currentHold(r,enabled))stats.held++;else if(r.status==="connected")stats.connected++;else if(r.pinned)stats.pinned++;else stats.probing++;}return stats;}
function boxHealthLabel(b,enabled){if(!enabled)return `Автоподбор выключен · сохранено наблюдений: ${b.hosts.length}`;const v=boxHealth(b,enabled);return `Ответ: ${v.connected} · проверяются: ${v.probing} · ждут: ${v.held} · пауза: ${v.paused} · закреплены: ${v.pinned} · старые: ${v.stale}`;}
function problemFirst(a,b){const av=boxHealth(a),bv=boxHealth(b);return (bv.probing+bv.held)-(av.probing+av.held)||b.updated-a.updated;}
let boxesLastTarget=null,boxesLastFetch=0;
async function loadOverviewBoxes(){const target=$("#overview-boxes");if(!target||overviewBoxesLoading||document.hidden||(target===boxesLastTarget&&Date.now()-boxesLastFetch<12000))return;overviewBoxesLoading=true;boxesLastTarget=target;boxesLastFetch=Date.now();try{const d=await api("adaptive");if(!signedIn||target!==$("#overview-boxes"))return;const boxes=d.boxes||[],recent=boxes.filter(boxHasRecentTraffic).map(b=>({b,h:boxHealth(b)})).sort((a,b)=>(b.h.probing+b.h.held)-(a.h.probing+a.h.held)||b.b.updated-a.b.updated).map(v=>v.b),saved=boxes.length-recent.length;target.innerHTML=(recent.length?`<div class="table-scroll"><table class="box-overview-table"><thead><tr><th>Группа</th><th>Домены</th><th>Состояния</th></tr></thead><tbody>${recent.map(b=>`<tr><td><a href="#adaptive">${esc(tlsLabels[b.tls]||tlsLabels.unknown)} · ${esc(b.family)}</a></td><td>${new Set(b.hosts.map(r=>r.host)).size}</td><td>${esc(boxHealthLabel(b,d.enabled))}</td></tr>`).join("")}</tbody></table></div>`:'<p>Свежих наблюдений пока нет. При новых подключениях автоподбор продолжится.</p>')+`<small>Сохранённая история: ${saved} коробок. ${!d.enabled?"Автоподбор по трафику выключен.":""}</small>`;}catch(e){if(target===$("#overview-boxes"))target.textContent="Наблюдения недоступны: "+e.message;}finally{overviewBoxesLoading=false;}}
let deviceData=null,deviceLoading=false,updatesData=null,updatesLoading=false,updatesSerial=0;
let sourceUpdatesData=null,sourceUpdatesLoading=false,sourceUpdatesSerial=0;
const lastSourceChecks=new Map(),sourceCheckErrors=new Map();
const releaseNotes={
 "0.2.0-beta.32":["Исправлено обновление после замены работающего бинарника Pilot (deleted)"],
 "0.2.0-beta.31":["Восстановление управления контроллером при потерянном PID-файле перед обновлением"],
 "0.2.0-beta.29":["Исправлена остановка прежнего контроллера при обновлении Entware","Проверка фактического файла процесса и отказ до замены файлов при неподтверждённом PID"],
 "0.2.0-beta.28":["Сброс сессии VPS при смене SSH-ключа и неудачном повторном входе","Панель синхронизирует состояние подключения после ошибки"],
 "0.2.0-beta.27":["Pilot сам находит отпечаток SSH-ключа VPS. При первом подключении подтвердите его в панели."],
 "0.2.0-beta.26":["Подписки VPS управляются из Pilot: сохранённое подключение, выдача ключей, блокировка, срок и лимиты","Для управления подписками обновите службу на VPS, сохранив её базу"],
 "0.2.0-beta.3":["Контрольный выпуск для KN-1811","Коробки, Geo Routing, исправления панели"],
 "0.2.0-beta.4":["DNS-тестер: системный резолвер, DoH, DoT и DoQ","Фильтры истории без удаления обучения","Темы Matrix, тёмная, светлая, Aero, Luna и свои цвета","Сведения о последних проверках обновлений; движок не менялся"],
 "0.2.0-beta.5":["Самодиагностика, предупреждения и диапазоны количества событий","Закрытие всплывающих окон вне области и по Esc; описание версии сохраняет раскрытие","Ручная очистка старой истории и восстановление наблюдений из копии; срок хранения 1–365 суток, по умолчанию выключено","Резервное копирование и восстановление настроек; облегчённый режим фоновых проверок","Импорт одной VPN-подписки, ручное и опциональное ежедневное обновление; без запуска туннелей","Уведомления текущего сеанса","Защитный откат при отказе службы или повторной потере двух контрольных HTTPS-подключений во время обновления; не проверяет скорость"],
 "0.2.0-beta.6":["Импорт и экспорт HostList для каждого сервиса; применение только после сохранения","Импорт локального файла VPN-подписки и предварительный просмотр TXT/base64; без запуска VPN","Приоритет ручных операций над фоновым поиском","Geo Routing: план маршрутов Telegram через существующий туннель; независимый VPS-туннель пока не реализован"],
 "0.2.0-beta.7":["Smart VPN Auto: поле пароля, проверка SSH-входа через защищённую панель; туннель автоматически не запускается","Экспериментальный CLI-помощник WireGuard для IPv4-сетей Telegram; требуется настроенный VPS и проверка на роутере","Ограниченный API Telegram-бота: состояние, управление обходом, проверка и подбор YouTube; отдельный ключ, доступ только через localhost"],
 "0.2.0-beta.22":["Сравнение путей Telegram с роутера и по IPv4 конкретного устройства"],
 "0.2.0-beta.21":["Проверка маршрутов Telegram через ядро роутера и список выходных интерфейсов"],
 "0.2.0-beta.20":["Проверка трафика туннеля Telegram за 10 секунд","Отдельные показатели профиля, интерфейса и рукопожатия WireGuard"],
 "0.2.0-beta.19":["Совместимый формат передачи сетей Telegram в WireGuard ядра","Сообщение об этапе настройки, на котором возникла ошибка"],
 "0.2.0-beta.18":["Исправлен вход на HTTP после посещения HTTPS","Туннель через WireGuard ядра без wg, wg-quick и bash","Удаление туннеля и сохранённого профиля"],
 "0.2.0-beta.17":["Импорт обычного .conf WireGuard с автоматической настройкой маршрутов Telegram","Сохранение профиля до установки компонентов для запуска"],
 "0.2.0-beta.16":["Отдельный WireGuard-туннель для IPv4-сетей Telegram","Снятие правил экспериментальной VLESS-маршрутизации","Проверка DNS перенесена в раздел «Роутер»"],
 "0.2.0-beta.15":["Защищённая панель для ввода VLESS и выбора устройств и сервисов","Экспериментальная маршрутизация TCP/IPv4 через Xray после проверки соединения"],
 "0.2.0-beta.14":["Pilot запускает VLESS TCP/RAW с TLS или REALITY через установленный Xray","Проверка HTTPS через локальный SOCKS и проброс на ПК по SSH"],
 "0.2.0-beta.13":["Вставка одной или нескольких vless:// ссылок с предпросмотром прямо в браузере","Сохранение вставленного списка через защищённую панель"],
 "0.2.0-beta.12":["Прямая проверка DNS Keenetic простым A-запросом","Диагностика показывает код ответа DNS или сетевую ошибку"],
 "0.2.0-beta.11":["Обновления Codex для общей бета-ветки Pilot","Отдельная проверка системного DNS процесса Pilot для сравнения с ответом Keenetic"],
 "0.2.0-beta.10":["Отдельная проверка DNS самого роутера по адресу панели","Текущие резолверы KeeneticOS из show dns-proxy","Ручные DoH, DoT и DoQ в отдельном разделе"],
 "0.2.0-beta.8":["Убран встроенный AdGuard: по умолчанию проверяется реальный DNS роутера без kdig","Чтение глобальных upstream DoH/DoT/DoQ из KeeneticOS, без изменения настроек и раскрытия URL-путей","Smart VPN Auto: ввод и вставка пароля доступны в HTTP-панели; отправка только через защищённый канал"],
 "0.2.0-beta.9":["DNS: точные команды установки kdig и CA-сертификатов для Keenetic с Entware; инструкция в примечании панели","Все исправления DNS и ввода пароля из beta.8"]
};
const releaseNotesOpen=new Map();
function rememberReleaseNotes(root){
 root.querySelectorAll("details[data-release-notes]").forEach(el=>releaseNotesOpen.set(el.dataset.releaseNotes,el.open));
}
document.addEventListener("toggle",e=>{
 const el=e.target;
 if(el instanceof Element&&el.isConnected&&el.matches("details[data-release-notes]"))releaseNotesOpen.set(el.dataset.releaseNotes,el.open);
},true);
function releaseNotesHTML(version,scope="installed",defaultOpen=false){
 const key=scope+":"+String(version||"unknown");
 const codexVersions=["0.2.0-beta.26","0.2.0-beta.27"];
 const notes=(scope==="Codex"&&!codexVersions.includes(version))||(scope==="ChatGPT"&&codexVersions.includes(version))?null:releaseNotes[version];
 const open=releaseNotesOpen.has(key)?releaseNotesOpen.get(key):defaultOpen;
 return `<details class="release-notes" data-release-notes="${esc(key)}" ${open?"open":""}><summary>Что нового${version?" · "+esc(version):""}</summary>${Array.isArray(notes)?`<ul>${notes.map(note=>`<li>${esc(note)}</li>`).join("")}</ul><small>Локальное описание выпуска, не подтверждение источника установленного пакета.</small>`:"<p>Описание этого выпуска пока отсутствует в панели.</p>"}</details>`;
}
const prettyBytes=n=>n==null?"недоступно":n>=1048576?(n/1048576).toFixed(1)+" МиБ":n>=1024?(n/1024).toFixed(1)+" КиБ":Math.round(n)+" Б";
function devicePage(){return heading("Роутер","Данные устройства, на котором запущен Pilot. Недоступные датчики не заменяются примерными значениями.")+`<p class="panel-address">Адрес этой панели · <a href="#overview">${esc(location.origin)}</a></p><div id="device-data">Загрузка…</div><section class="panel"><h2>Проверка среды Keenetic / Entware</h2><p class="subtle">Пассивная проверка по идеям MY.KN. Никакие службы, правила NFQUEUE и подключённые носители не изменяются.</p><div id="preflight-data">Загрузка…</div></section>`+dnsProbePanel();}
async function loadDevice(){const target=$("#device-data");if(!target||deviceLoading)return;deviceLoading=true;try{const d=await api("device");if(target!==$("#device-data"))return;deviceData=d;target.innerHTML=`<div class="stats-grid"><div class="panel"><h3>Процессор</h3><strong>${d.cpu_percent==null?(d.cpu_sample_available?"ожидается второй замер":"недоступно"):d.cpu_percent.toFixed(1)+" %"}</strong><p>Ядер: ${d.cpu_cores}</p><small>Load 1/5/15 мин: ${d.load.length?d.load.map(v=>v.toFixed(2)).join(" / "):"недоступно"}</small><p class="subtle">Из общего CPU: Pilot ${d.pilot_cpu_percent==null?"ожидается замер":d.pilot_cpu_percent.toFixed(1)+" %"} · nfqws2 ${d.engine_cpu_percent==null?"не измерено":d.engine_cpu_percent.toFixed(1)+" %"}</p><small>Доли от всех ядер суммарно, не от одного ядра. Остальная нагрузка — системные и другие процессы.</small></div><div class="panel"><h3>Память</h3><strong>${d.memory_available==null?"недоступно":prettyBytes(d.memory_total-d.memory_available)+" занято"}</strong><p>Всего: ${prettyBytes(d.memory_total||null)}</p><small>Доступно: ${prettyBytes(d.memory_available)}</small></div><div class="panel"><h3>Температура</h3>${d.temperatures.length?d.temperatures.map(t=>`<p><strong>${t.celsius.toFixed(1)} °C</strong> · ${esc(t.name)}</p>`).join(""):'<p>Недоступно: прошивка не предоставляет датчик Pilot.</p>'}</div></div><div class="panel"><h3>${esc(d.model||"Модель не предоставлена прошивкой")}</h3><p>${esc(d.platform)} · ядро ${esc(d.kernel||"неизвестно")}</p><p>Время работы: ${d.uptime_seconds==null?"недоступно":Math.floor(d.uptime_seconds/86400)+" д "+Math.floor(d.uptime_seconds%86400/3600)+" ч "+Math.floor(d.uptime_seconds%3600/60)+" мин"}</p><p>WAN ${esc(d.wan||"не задан")}: получено ${prettyBytes(d.rx_bytes)}, передано ${prettyBytes(d.tx_bytes)}</p><p>Сейчас: ↓ ${prettyBytes(d.rx_bytes_per_second)}/с · ↑ ${prettyBytes(d.tx_bytes_per_second)}/с</p></div>`;}catch(e){if(target===$("#device-data"))target.textContent="Не удалось получить данные: "+e.message;}finally{deviceLoading=false;loadPreflight();}}
let preflightCached="",preflightUpdated=0,preflightLoading=false;
async function loadPreflight(){
  const el=$("#preflight-data");
  if(!el||document.hidden)return;
  if(preflightCached&&Date.now()-preflightUpdated<60000){if(el.innerHTML!==preflightCached)el.innerHTML=preflightCached;return;}
  if(preflightLoading)return;
  preflightLoading=true;
  const session=panelSession;
  try{
    const d=await api("preflight");
    if(el!==$("#preflight-data")||session!==panelSession||!signedIn)return;
    const other=(d.other_engines||[]);
    const installed=(d.installed_services||[]);
    const free=d.opt_free_bytes==null?"нет замера":prettyBytes(d.opt_free_bytes);
    const processSummary=d.process_list_available
      ?(other.length?"Другие запущенные обработчики: "+other.map(esc).join(", "):"Других известных обработчиков не обнаружено")
      :"Список процессов прочитан не полностью — отсутствие конфликтов не подтверждено";
    el.innerHTML=`<p><strong>${esc(processSummary)}</strong></p>
      <p>Доступно на /opt: ${esc(free)} · тип накопителя: ${esc(d.storage_kind||"неизвестен")}</p>
      <p>Обнаружены установленные службы: ${installed.length?installed.map(esc).join(", "):"не обнаружены"}</p>
      ${(d.notes||[]).map(n=>`<p class="subtle">${esc(n)}</p>`).join("")}
      <small>Наличие файла службы не означает её запуск. Тип накопителя не доказывает, что это внутренняя память.</small>`;
    preflightCached=el.innerHTML;
    preflightUpdated=Date.now();
  }catch(err){if(el===$("#preflight-data")&&session===panelSession&&signedIn)el.textContent="Проверка среды недоступна: "+err.message;}
  finally{preflightLoading=false;}
}

let updateMonitor=null, updateMonitorTimer=null;
const updateStepNames=["Ожидание","Загрузка и проверка","Установка / перезапуск","Проверка версии"];
function updateProgressView(d){
 const titles={waiting:"Ожидание завершения операции",downloading:"Загрузка и проверка пакета",installing:"Установка и перезапуск службы",completed:"Установка завершена",failed:"Установка не завершена",interrupted:"Процесс прерван"};
 const phases={"log-open":"Открытие журнала",waiting:"Завершение текущей операции",prepare:"Подготовка пакета","worker-start":"Запуск установщика",install:"Установка приложения и движка","version-check":"Проверка версии"};
 const bad=d.stage==="failed"||d.stage==="interrupted";
 const confirmed=d.stage==="completed"&&!!d.target&&d.current===d.target;
 const position=confirmed?4:d.stage==="installing"?(d.phase==="version-check"?3:2):d.stage==="downloading"?1:d.stage==="waiting"?0:-1;
 return {title:d.stage==="completed"&&!confirmed?"Установленная версия не подтверждена":titles[d.stage]||"Ожидание статуса",phase:phases[d.phase]||"",position,bad,terminal:bad||d.stage==="completed",confirmed};
}
function ensureUpdateDialog(){
 let dialog=$("#update-monitor");
 if(dialog)return dialog;
 dialog=document.createElement("dialog");
 dialog.id="update-monitor";
 dialog.setAttribute("aria-labelledby","update-monitor-title");
 dialog.innerHTML='<h2 id="update-monitor-title">Обновление Keenetic Pilot</h2><p id="update-monitor-version" class="subtle"></p><p id="update-monitor-state" role="status" aria-live="polite"></p><progress id="update-monitor-progress" aria-label="Выполняется обновление"></progress><ol id="update-monitor-steps"></ol><p id="update-monitor-detail" class="subtle"></p><div class="form-actions"><button id="update-monitor-copy" type="button">Скачать диагностику</button><button id="update-monitor-close" type="button">Свернуть</button></div><small>Закрытие окна не отменяет обновление. Не отключайте питание роутера во время установки.</small>';
 document.body.appendChild(dialog);
 $("#update-monitor-close").onclick=()=>dialog.close();
 // A backdrop click minimizes the monitor only; polling and installation continue.
 let pressedOutside=false;
 const outside=e=>{const r=dialog.getBoundingClientRect();return e.target===dialog&&(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom);};
 dialog.addEventListener("pointerdown",e=>{pressedOutside=e.button===0&&outside(e);});
 dialog.addEventListener("pointercancel",()=>{pressedOutside=false;});
 dialog.addEventListener("click",e=>{const dismiss=pressedOutside&&outside(e);pressedOutside=false;if(dismiss&&dialog.open)dialog.close();});
 dialog.addEventListener("close",()=>{pressedOutside=false;});
 $("#update-monitor-copy").onclick=()=>{
  if(!updateMonitor)return;
  const m=updateMonitor,d=m.last||{};
  const report={target:m.target,source:m.source,current:d.current||null,stage:d.stage||null,phase:d.phase||null,exit_code:d.exit_code||null,connection:m.connection,checked_at:m.checkedAt||null};
  const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));
  const a=document.createElement("a");a.href=url;a.download="pilot-update-status.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
 };
 return dialog;
}
function paintUpdateMonitor(){
 const m=updateMonitor;if(!m)return;
 ensureUpdateDialog();
 const d=m.last||{},v=updateProgressView(d);
 $("#update-monitor-version").textContent=(m.source?m.source+" · ":"")+"Цель: "+(m.target||d.target||"не определена")+(d.current?" · Установлено: "+d.current:"");
 $("#update-monitor-state").textContent=m.rejected?"Запрос установки отклонён":m.connection==="lost"?"Нет связи с панелью. Ожидаем восстановления; итог ещё неизвестен.":m.pending?"Запрос установки отправляется…":v.title;
 $("#update-monitor-progress").hidden=m.rejected||(!m.pending&&v.terminal);
 $("#update-monitor-detail").textContent=[v.phase,d.exit_code?"Код завершения: "+d.exit_code:"",m.rejected?"Запрос не принят. Проверь сообщение панели.":"",v.bad?"Проверь состояние службы. Автоматический откат не подтверждён.":"",m.checkedAt?"Последний ответ: "+new Date(m.checkedAt).toLocaleTimeString("ru-RU"):""].filter(Boolean).join(" · ");
 const steps=$("#update-monitor-steps");steps.replaceChildren();
 updateStepNames.forEach((name,i)=>{const li=document.createElement("li");li.textContent=(v.bad?"— ":i<v.position?"✓ ":i===v.position?"▶ ":"○ ")+name;steps.appendChild(li);});
 $("#update-monitor-close").textContent=v.terminal||m.rejected?"Закрыть":"Свернуть";
}
function stopUpdateMonitor(){
 clearTimeout(updateMonitorTimer);updateMonitorTimer=null;updateMonitor=null;
 const dialog=$("#update-monitor");if(dialog?.open)dialog.close();
}
function openUpdateMonitor(target="",source=""){
 if(!updateMonitor||target&&updateMonitor.target!==target){
  clearTimeout(updateMonitorTimer);
  updateMonitor={target,source,last:null,pending:false,rejected:false,connection:"unknown",checkedAt:null,delay:3000};
 }
 const dialog=ensureUpdateDialog();
 paintUpdateMonitor();if(!dialog.open)dialog.showModal();
 scheduleUpdateMonitor(0);
}
function scheduleUpdateMonitor(delay){
 clearTimeout(updateMonitorTimer);
 if(updateMonitor&&!updateMonitor.rejected)updateMonitorTimer=setTimeout(pollUpdateMonitor,delay);
}
async function pollUpdateMonitor(){
 const m=updateMonitor;if(!m||!signedIn||m.polling)return;
 m.polling=true;
 const session=panelSession;
 try{
  const d=await api("updates");
  if(updateMonitor!==m||session!==panelSession||!signedIn)return;
  m.connection="ok";m.checkedAt=Date.now();m.delay=3000;
  if(!m.target&&d.target)m.target=d.target;
  if(!m.target||d.target===m.target)m.last=d;
  paintUpdateMonitor();
 }catch(e){
  if(updateMonitor!==m||session!==panelSession||!signedIn)return;
  m.connection="lost";m.delay=Math.min(15000,m.delay*2);paintUpdateMonitor();
 }finally{
  m.polling=false;
  if(updateMonitor===m&&signedIn&&!m.rejected&&(m.pending||m.connection==="lost"||!m.last||m.last.running||!updateProgressView(m.last).terminal)){
   if(!m.target&&m.last?.stage==="idle"&&!m.pending)return;
   scheduleUpdateMonitor(m.delay);
  }
 }
}
async function startMonitoredUpdate(path,payload,source,button){
 if(updateMonitor?.pending)return;
 button.disabled=true;
 openUpdateMonitor(payload.version,source);
 const m=updateMonitor;m.pending=true;m.rejected=false;m.last=null;paintUpdateMonitor();
 try{
  await api(path,"POST",payload);
  await Promise.all([loadUpdates(true),loadSourceUpdates(true)]);
 }catch(e){
  if(updateMonitor!==m)return;
  if(e.status>=400&&e.status<500){m.rejected=true;notify(e.message,true);}
  else{m.connection="lost";notify("Ответ на запуск не получен; проверяем состояние.",true);}
 }finally{
  if(updateMonitor===m){m.pending=false;paintUpdateMonitor();if(!m.rejected)scheduleUpdateMonitor(0);}
  if(button.isConnected)button.disabled=m.rejected?false:Boolean(updatesData?.running||sourceUpdatesData?.running||!m.last||!updateProgressView(m.last).terminal);
 }
}

function updatesPage(){return heading("Обновления","Обновление Pilot, панели и закреплённого nfqws2 с сохранением настроек.")+`<div class="panel"><h3>Установленная версия</h3><div id="installed-release-notes">${releaseNotesHTML(state.version,"installed",true)}</div></div><div class="panel"><div id="update-info">Загрузка…</div><div class="form-actions"><button id="update-check">Проверить версию</button><button id="update-install" class="primary" disabled>Установить обновление</button><button id="update-monitor-open" type="button">Ход обновления</button></div><p class="subtle">Выпуск проверяется по подписи и SHA-256. Перед остановкой службы проверяются пакет и конфигурация; установщик сохраняет прежнюю версию для отката при ошибке. Текущий подбор будет отменён перед установкой. Будет краткий перерыв. После перезапуска войдите с прежним паролем.</p></div><div class="panel"><h3>ChatGPT / Codex · отдельные обновления</h3><p class="subtle">Это дополнительный канал GitHub HTTPS + SHA-256, без независимой подписи Ed25519. Автор указан издателем в GitHub, а не подтверждён криптографически. Старый подписанный канал выше оставлен без изменений.</p><div id="source-update-info">Загрузка сведений об источниках…</div></div><div class="panel"><h3>Каталог методов</h3><p>Подписанные стратегии можно загрузить отдельно от приложения.</p><button id="catalog-update">Загрузить стратегии сейчас</button></div>`;}
async function loadSourceUpdates(force=false){
  const target=$("#source-update-info");
  if(!target||(sourceUpdatesLoading&&!force))return;
  sourceUpdatesLoading=true;
  const serial=++sourceUpdatesSerial;
  try{
    const d=await api("updates/sources");
    if(target!==$("#source-update-info")||serial!==sourceUpdatesSerial)return;
    sourceUpdatesData=d;
    rememberReleaseNotes(target);
    target.innerHTML=(d.sources||[]).map(item=>{
      const src=esc(item.source);
      if(item.checked){lastSourceChecks.set(item.source,{version:item.latest,commit:item.commit});}
      const previous=lastSourceChecks.get(item.source);
      const latest=item.checked?esc(item.latest):"Не проверено";
      const status=!item.checked?"Для поиска нажмите «Проверить»":item.available?"Есть новая версия":"Новых выпусков нет";
      return `<div class="source-update-row" data-source-row="${src}">
        <div class="panel-head"><strong>${src}</strong><span>${esc(status)}</span></div>
        <p>Версия: ${latest}${item.checked&&item.commit?" · коммит "+esc(item.commit.slice(0,8)):""}</p>
        ${releaseNotesHTML(item.checked?item.latest:previous?.version,item.source)}
        ${!item.checked&&previous?`<p>Последний подтверждённый ранее выпуск: ${esc(previous.version)} · ${esc(previous.commit?.slice(0,8))}. Установка недоступна до новой проверки.</p>`:""}
        ${sourceCheckErrors.has(item.source)?`<p class="fail-text">${esc(sourceCheckErrors.get(item.source))}</p>`:""}
        <div class="form-actions">
          <button data-source-update-check="${src}" ${d.running?"disabled":""}>Проверить ${src}</button>
          <button data-source-update-install="${src}" ${!d.supported||!item.available||d.running?"disabled":""}>Установить ${latest} [${src}]</button>
        </div>
      </div>`;
    }).join("");
    target.querySelectorAll("[data-source-update-check]").forEach(button=>button.addEventListener("click",async()=>{
      button.disabled=true;
      try{await api("updates/sources/check","POST",{source:button.dataset.sourceUpdateCheck});sourceCheckErrors.delete(button.dataset.sourceUpdateCheck);await loadSourceUpdates(true);}
      catch(err){sourceCheckErrors.set(button.dataset.sourceUpdateCheck,err.message);notify("Ошибка проверки: "+err.message,true);await loadSourceUpdates(true);button.disabled=false;}
    }));
    target.querySelectorAll("[data-source-update-install]").forEach(button=>button.addEventListener("click",async()=>{
      const source=button.dataset.sourceUpdateInstall;
      const item=sourceUpdatesData?.sources?.find(x=>x.source===source);
      if(!item?.available||!item.latest)return;
      if(!window.confirm("Установить "+item.latest+" ["+source+"] из GitHub? Проверка HTTPS + SHA-256; НЕ независимая подпись. Перед перезапуском проверяются пакет и конфигурация."))return;
      button.disabled=true;
      await startMonitoredUpdate("updates/sources/install",{source,version:item.latest},source,button);
    }));
  }catch(e){if(target===$("#source-update-info"))target.textContent="Не удалось получить сведения об источниках: "+e.message;}
  finally{if(serial===sourceUpdatesSerial)sourceUpdatesLoading=false;}
}
async function loadUpdates(force=false){const target=$("#update-info");if(!target||(updatesLoading&&!force))return;updatesLoading=true;const serial=++updatesSerial;try{const d=await api("updates");if(target!==$("#update-info")||serial!==updatesSerial)return;updatesData=d;const installed=$("#installed-release-notes");if(installed){const key="installed:"+String(d.current||"unknown");if(installed.querySelector("details")?.dataset.releaseNotes!==key){rememberReleaseNotes(installed);installed.innerHTML=releaseNotesHTML(d.current,"installed",true);}}const stages={idle:"Готово к проверке",downloading:"Загрузка и проверка пакета",installing:"Установка и перезапуск службы",waiting:"Ожидание завершения текущего подбора перед обновлением",completed:"Обновление завершено",failed:"Обновление не завершено. Подробности — в /opt/etc/keenetic-pilot/update.log; проверьте состояние службы.",interrupted:"Процесс обновления прерван; проверьте состояние службы перед повтором."};target.innerHTML=`<h3>Pilot ${esc(d.current)}</h3><p>nfqws2: ${esc(d.engine||"версия не получена")}</p><p>${esc(stages[d.stage]||d.stage)}</p>${d.stage==="failed"||d.stage==="interrupted"?`<p>${d.phase?"Этап: "+esc(({"log-open":"открытие журнала",prepare:"подготовка пакета",waiting:"завершение текущей операции","worker-start":"запуск установки",install:"установка приложения и движка","version-check":"проверка установленной версии"})[d.phase]||"неизвестен"):""}${d.exit_code?" · код завершения: "+esc(d.exit_code):""}</p>`:""}<p>${d.latest?"Последний проверенный выпуск: "+esc(d.latest)+(d.latest_engine?" · nfqws2 "+esc(d.latest_engine):""):"Проверка новых выпусков ещё не выполнялась"}</p>${!d.supported?'<p class="subtle">Установка из панели доступна для управляемой установки на роутере.</p>':""}`;$("#update-install").disabled=!d.supported||!d.available||d.running;$("#update-install").textContent=d.available?"Установить "+d.latest:"Установить обновление";$("#update-check").disabled=d.running||d.checking;}catch(e){if(target===$("#update-info"))target.textContent="Связь с панелью временно недоступна: "+e.message;}finally{if(serial===updatesSerial)updatesLoading=false;}}
async function loadLogs() {
  try {
    const logs = await api("logs");
    if ($("#log-view"))
      $("#log-view").textContent = logs.length
        ? logs.join("\n")
        : "Событий пока нет.";
  } catch (e) {
    notify(e.message, true);
  }
}
async function enter() {
  const session = panelSession;
  await refresh();
  if (session !== panelSession) return;
  signedIn = true;
  if (token) sessionStorage.setItem("pilot-token", token);
  $("#login").classList.add("hidden");
  $("#shell").classList.remove("hidden");
  renderPage();
}
async function loadAuth() {
  const response = await fetch("/auth/status");
  if (!response.ok)
    throw new Error(
      "Не удалось связаться с панелью. Обновите страницу или проверьте службу.",
    );
  authInfo = await response.json();
  const setup = !authInfo.configured;
  $("#pairing-field").classList.toggle("hidden", !setup);
  $("#pairing-code").required = setup;
  $("#password").minLength = setup ? 10 : 1;
  $("#password").autocomplete = setup ? "new-password" : "current-password";
  $("#password-label").textContent = setup
    ? "Придумайте пароль панели"
    : "Пароль";
  $("#login-submit").textContent = setup
    ? "Создать пароль и открыть панель ↗"
    : "Войти в панель ↗";
  $("#login-hint").textContent = setup
    ? authInfo.pairing_available
      ? "Введите код, который показала установка, и задайте свой пароль."
      : "Код истёк или ещё не создан. В SSH выполните: /opt/keenetic-pilot/bin/pilot --pair"
    : "Введите пароль, который задали при первом входе.";
  return authInfo;
}
$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("#login-submit").disabled = true;
  try {
    const response = await fetch(
      authInfo.configured ? "/auth/login" : "/auth/setup",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code: $("#pairing-code").value.trim(),
          password: $("#password").value,
        }),
      },
    );
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Вход не выполнен");
    authInfo.configured = true;
    token = "";
    sessionStorage.removeItem("pilot-token");
    await enter();
    $("#password").value = "";
    $("#pairing-code").value = "";
    $("#login-error").textContent = "";
  } catch (e) {
    $("#login-error").textContent = e.message;
  } finally {
    $("#login-submit").disabled = false;
  }
});
$("#logout").addEventListener("click", logout);
$("#logout-mobile").addEventListener("click", logout);
window.addEventListener("hashchange", () => {
  if (state && signedIn) renderPage();
});
loadAuth()
  .then((info) => {
    if (info.authenticated || token) return enter();
  })
  .catch((e) => {
    $("#login-error").textContent = e.message;
  });
let polling = false, pollDelay = 4000, pollTimer;
function schedulePoll() {
  clearTimeout(pollTimer);
  pollTimer = setTimeout(pollStatus, pollDelay);
}
async function pollStatus() {
  if (polling) return;
  if (!signedIn || document.hidden || statusReads) {
    schedulePoll();
    return;
  }
  polling = true;
  try {
    await refresh(false, true);
    pollDelay = 4000;
  } catch {
    pollDelay = Math.min(32000, pollDelay * 2);
  } finally {
    polling = false;
    schedulePoll();
  }
}
$("#retry-connection").addEventListener("click", pollStatus);
document.addEventListener("visibilitychange", () => { if (!document.hidden) pollStatus(); });
schedulePoll();

(function initPilotTheme(){
 const select=$("#pilot-theme");if(!select)return;
 const root=document.documentElement,fields=["accent","bg","panel","text"];
 const defaults={theme:"matrix",accent:"#57f68b",bg:"#101318",panel:"#1b2028",text:"#e2f3e8"};
 let prefs={...defaults};
 try{const saved=JSON.parse(localStorage.getItem("pilot-theme-v1")||"{}");if(saved&&typeof saved==="object"){if(["matrix","dark","light","aero","luna","custom"].includes(saved.theme))prefs.theme=saved.theme;for(const k of fields)if(/^#[0-9a-f]{6}$/i.test(saved[k]))prefs[k]=saved[k];}}catch{}
 function apply(){
  select.value=prefs.theme;root.dataset.pilotTheme=prefs.theme;$("#theme-custom").hidden=prefs.theme!=="custom";
  for(const k of fields){$("#theme-"+k).value=prefs[k];if(prefs.theme==="custom")root.style.setProperty("--"+k,prefs[k]);else root.style.removeProperty("--"+k);}
  try{localStorage.setItem("pilot-theme-v1",JSON.stringify(prefs));}catch{}
 }
 select.addEventListener("change",()=>{prefs.theme=select.value;apply();});
 for(const k of fields)$("#theme-"+k).addEventListener("input",e=>{prefs[k]=e.target.value;apply();});
 $("#theme-reset").addEventListener("click",()=>{prefs={...defaults};apply();});
 apply();
})();

 // Close only transient header popovers, not inline details or editable forms.
 const transientPopovers=()=>document.querySelectorAll("#pilot-music[open],.theme-picker[open]");
 document.addEventListener("click",e=>{
  if(!(e.target instanceof Node))return;
  for(const panel of transientPopovers())if(!panel.contains(e.target))panel.open=false;
 });
 document.addEventListener("keydown",e=>{
  if(e.key!=="Escape"||e.defaultPrevented||document.querySelector("dialog[open]"))return;
  for(const panel of transientPopovers()){
   const restore=panel.contains(document.activeElement);
   panel.open=false;
   if(restore)panel.querySelector("summary")?.focus();
  }
 });

function renderNotifications(){
 const target=$("#notification-center");if(!target)return;
 target.innerHTML=panelNotifications.length?'<ul>'+panelNotifications.map(n=>'<li>'+esc(n.at)+' · '+(n.error?'Ошибка: ':'')+esc(n.message)+'</li>').join("")+'</ul>':'<p>Уведомлений пока нет.</p>';
}
function bindSettingsBackup(){
 $("#settings-backup-download")?.addEventListener("click",()=>action(async()=>{
  const data=await api("settings-backup");const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));
  const a=document.createElement("a");a.href=url;a.download="pilot-settings-backup.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
 }));
 $("#settings-backup-restore")?.addEventListener("click",()=>action(async()=>{
  const file=$("#settings-backup-file")?.files[0];if(!file||file.size>65536)throw Error("Выберите резервную копию до 64 КБ.");
  const data=JSON.parse(await file.text());
  if(!window.confirm("Восстановить настройки из "+file.name+"? Текущая конфигурация будет сохранена в config.json.previous. Возможен перезапуск движка."))return;
  await api("settings-backup/restore","POST",data);notify("Настройки восстановлены");
 }));
}
