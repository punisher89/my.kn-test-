"use strict";
const $ = (id) => document.getElementById(id);
const status = $("status");
const adminEntry = location.pathname === "/admin";
if (adminEntry) {
  $("page-title").textContent = "Админка Pilot VPS";
  $("entry-help").textContent = "Войдите с логином и паролем администратора портала или с ключом из файла admin-key.";
  $("entry-switch").textContent = "Вход участника";
  $("entry-switch").href = "/";
}
let authorization = "";

async function request(path, method = "GET", data) {
  const sentAuthorization = authorization;
  const headers = { Authorization: sentAuthorization };
  if (data) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method, headers, body: data && JSON.stringify(data), redirect: "error",
    credentials: "omit", cache: "no-store",
  });
  if (authorization !== sentAuthorization) throw new Error("Сеанс завершён");
  if (response.status === 204) return;
  const result = await response.json();
  if (authorization !== sentAuthorization) throw new Error("Сеанс завершён");
  if (!response.ok) throw new Error(result.error || "Служба недоступна");
  return result;
}

function hideKey() {
  $("issued").hidden = true;
  $("issued-key").value = "";
}

function logout() {
  if (authorization.startsWith("Bearer session.")) {
    fetch("/api/admin/session", {method: "DELETE", headers: {Authorization: authorization},
      credentials: "omit", redirect: "error"}).catch(() => {});
  }
  authorization = "";
  hideKey();
  $("account").hidden = true;
  $("admin").hidden = true;
  $("subscriber").hidden = true;
  $("subscriptions").replaceChildren();
  $("admin-summary").replaceChildren();
  $("subscription-search").value = "";
  $("login-forms").hidden = false;
  status.textContent = "";
}

function formatDate(seconds) {
  return new Date(seconds * 1000).toLocaleString("ru-RU");
}

function actionButton(label, run) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = label;
  button.onclick = async () => {
    button.disabled = true;
    try {
      await run();
    } catch (error) {
      if (authorization) status.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  };
  return button;
}

let subscriptions = [];

function filterSubscriptions() {
  const filter = $("subscription-search").value.trim().toLocaleLowerCase();
  for (const item of $("subscriptions").children) {
    item.hidden = !item.dataset.name.includes(filter);
  }
}
$("subscription-search").oninput = filterSubscriptions;

function renderSummary(entries, now) {
  const summary = $("admin-summary");
  const format = new Intl.NumberFormat("ru-RU");
  summary.replaceChildren();
  for (const [label, value] of [
    ["Ключи", entries.length],
    ["Действующие", entries.filter((entry) => !entry.revoked && !entry.blocked && entry.expires > now).length],
    ["DNS-запросы сегодня", entries.reduce((sum, entry) => sum + entry.usage_today, 0)],
  ]) {
    const box = document.createElement("div");
    const key = document.createElement("dt");
    const total = document.createElement("dd");
    key.textContent = label;
    total.textContent = format.format(value);
    box.append(key, total);
    summary.append(box);
  }
}

async function listSubscriptions() {
  subscriptions = await request("/api/subscriptions");
  const counts = new Intl.NumberFormat("ru-RU");
  const now = Date.now() / 1000;
  renderSummary(subscriptions, now);
  const items = subscriptions.map((entry) => {
    const item = document.createElement("li");
    item.dataset.name = entry.label.toLocaleLowerCase();
    const title = document.createElement("h3");
    const summary = document.createElement("p");
    const usage = document.createElement("p");
    const actions = document.createElement("div");
    actions.className = "key-actions";
    const path = "/api/subscriptions/" + entry.id;
    title.textContent = entry.label;
    const state = entry.revoked ? "Отозван" : entry.blocked ? "Заблокирован" :
      entry.expires <= now ? "Истёк" : "Действует до " + formatDate(entry.expires);
    const activity = entry.last_seen ? formatDate(entry.last_seen) : "запросов пока нет";
    summary.textContent = state + " · Последняя активность: " + activity;
    const quota = entry.quota ? " из " + counts.format(entry.quota) : "";
    usage.textContent = "Сегодня: " + counts.format(entry.usage_today) + quota +
      " · Всего запросов: " + counts.format(entry.requests) +
      " · DNS: принято " + counts.format(entry.received_bytes) +
      " Б, отправлено " + counts.format(entry.sent_bytes) + " Б";
    item.append(title, summary, usage, actions);

    async function moderate(action, data) {
      await request(path + "/" + action, "POST", data);
      await listSubscriptions();
    }
    if (!entry.revoked) {
      actions.append(actionButton(entry.blocked ? "Разблокировать" : "Заблокировать",
        () => moderate(entry.blocked ? "unblock" : "block", {})));
      actions.append(actionButton("Изменить лимит", async () => {
        const value = prompt("Запросов за сутки (0 — без лимита)", String(entry.quota));
        if (value === null) return;
        if (!/^\d{1,7}$/.test(value.trim()) || Number(value) > 1000000) {
          throw new Error("Укажи целое число от 0 до 1 000 000");
        }
        await moderate("quota", {quota: Number(value)});
      }));
      actions.append(actionButton("Отозвать ключ", async () => {
        if (!confirm("Окончательно отозвать ключ «" + entry.label + "»?")) return;
        await request(path, "DELETE");
        hideKey();
        await listSubscriptions();
      }));
    }
    actions.append(actionButton("Добавить варн", async () => {
      const reason = prompt("Причина предупреждения");
      if (reason === null) return;
      await moderate("warn", {reason: reason.trim()});
    }));
    const history = document.createElement("details");
    const header = document.createElement("summary");
    header.textContent = "Варны (" + entry.warning_count + ")";
    const warnings = document.createElement("ol");
    history.append(header, warnings);
    history.ontoggle = async () => {
      if (!history.open) return;
      try {
        const entries = await request(path + "/warnings");
        warnings.replaceChildren(...entries.map((warning) => {
          const line = document.createElement("li");
          line.textContent = formatDate(warning.created) + " · " + warning.reason;
          return line;
        }));
      } catch (error) {
        if (authorization) status.textContent = error.message;
      }
    };
    item.append(history);
    return item;
  });
  $("subscriptions").replaceChildren(...items);
  filterSubscriptions();
}

$("refresh-subscriptions").onclick = async () => {
  try { await listSubscriptions(); }
  catch (error) { if (authorization) status.textContent = error.message; }
};

const keyLogin = $("login");
const passwordLogin = $("password-login");
const secureEntry = location.protocol === "https:" || location.hostname === "127.0.0.1";
let signingIn = false;
function showPasswordLogin(show) {
  if (signingIn) return;
  keyLogin.hidden = show;
  passwordLogin.hidden = !show;
  $("use-password").hidden = !adminEntry;
  keyLogin.reset();
  passwordLogin.reset();
}
if (adminEntry) showPasswordLogin(true);
$("use-key").onclick = () => showPasswordLogin(false);
$("use-password").onclick = () => showPasswordLogin(true);
for (const form of [keyLogin, passwordLogin]) form.querySelector('[type="submit"]').disabled = !secureEntry;
if (!secureEntry) status.textContent = "Для входа откройте HTTPS или локальный адрес SSH-туннеля.";

async function signIn(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const loginButton = form.querySelector('[type="submit"]');
  if (!secureEntry || signingIn) return;
  signingIn = true;
  loginButton.disabled = true;
  try {
    if (form === passwordLogin) {
      const credentials = {username: form.elements.username.value.trim(), password: form.elements.password.value};
      form.reset();
      const session = await request("/api/admin/session", "POST", credentials);
      authorization = "Bearer " + session.token;
    } else {
      authorization = "Bearer " + form.elements.key.value.trim();
      form.reset();
    }
    const access = await request(adminEntry ? "/api/admin/access" : "/api/access");
    if (access.role === "admin") {
      await listSubscriptions();
      $("server").textContent = access.server + " · на связи";
      $("admin").hidden = false;
    } else {
      $("expiry").textContent = "Ключ действует до " + formatDate(access.expires);
      $("endpoint").textContent = location.origin + "/dns-query";
      $("subscriber").hidden = false;
    }
    status.textContent = "";
    $("login-forms").hidden = true;
    $("account").hidden = false;
  } catch (error) {
    authorization = "";
    status.textContent = error.message;
  } finally {
    signingIn = false;
    loginButton.disabled = false;
  }
}
keyLogin.onsubmit = signIn;
passwordLogin.onsubmit = signIn;
$("logout").onclick = logout;
$("hide-key").onclick = hideKey;
$("issue").onsubmit = async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button");
  const label = form.elements.label.value.trim();
  if (subscriptions.some((entry) => entry.label === label)
      && !confirm("Заменить ключ «" + label + "»?")) return;
  button.disabled = true;
  hideKey();
  try {
    const result = await request("/api/subscriptions", "POST", {
      label, days: Number(form.elements.days.value), quota: Number(form.elements.quota.value),
    });
    $("issued-key").value = result.key;
    $("issued").hidden = false;
    status.textContent = "Подписка выдана.";
    await listSubscriptions();
  } catch (error) {
    status.textContent = error.message;
  } finally {
    button.disabled = false;
  }
};
