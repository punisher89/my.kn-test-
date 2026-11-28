"use strict";
const $ = (id) => document.getElementById(id);
const status = $("status");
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

function hidePassword() {
  $("issued").hidden = true;
  $("issued-password").value = "";
}

function logout() {
  authorization = "";
  hidePassword();
  $("account").hidden = true;
  $("admin").hidden = true;
  $("subscriber").hidden = true;
  $("subscriptions").replaceChildren();
  $("login").hidden = false;
  status.textContent = "";
}

function formatDate(seconds) {
  return new Date(seconds * 1000).toLocaleString("ru-RU");
}

async function listSubscriptions() {
  const rows = await request("/api/subscriptions");
  const items = rows.map(({ id, username, expires, revoked }) => {
    const item = document.createElement("li");
    item.textContent = username + " · " + (revoked ? "отозвана" : "до " + formatDate(expires));
    if (!revoked) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = "Отозвать";
      button.onclick = async () => {
        button.disabled = true;
        try {
          await request("/api/subscriptions/" + id, "DELETE");
          hidePassword();
          await listSubscriptions();
          status.textContent = "Доступ отозван.";
        } catch (error) {
          button.disabled = false;
          status.textContent = error.message;
        }
      };
      item.append(button);
    }
    return item;
  });
  $("subscriptions").replaceChildren(...items);
}

const login = $("login");
const loginButton = login.querySelector("button");
if (location.protocol === "https:") loginButton.disabled = false;
else status.textContent = "Вход доступен через HTTPS.";

login.onsubmit = async (event) => {
  event.preventDefault();
  if (location.protocol !== "https:" || loginButton.disabled) return;
  loginButton.disabled = true;
  authorization = "Bearer " + login.elements.username.value + "." + login.elements.password.value;
  login.reset();
  try {
    const access = await request("/api/access");
    if (access.role === "admin") {
      await listSubscriptions();
      $("server").textContent = access.server + " · на связи";
      $("admin").hidden = false;
    } else {
      $("expiry").textContent = "Доступ для " + access.username + " до " + formatDate(access.expires);
      $("endpoint").textContent = location.origin + "/dns-query";
      $("subscriber").hidden = false;
    }
    status.textContent = "";
    login.hidden = true;
    $("account").hidden = false;
  } catch (error) {
    authorization = "";
    status.textContent = error.message;
  } finally {
    loginButton.disabled = false;
  }
};
$("logout").onclick = logout;
$("hide-password").onclick = hidePassword;
$("issue").onsubmit = async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button");
  const username = form.elements.username.value;
  if (Array.from($("subscriptions").children).some((item) => item.textContent.startsWith(username + " · "))
      && !confirm("Заменить пароль для " + username + "?")) return;
  button.disabled = true;
  hidePassword();
  try {
    const result = await request("/api/subscriptions", "POST", {
      username, days: Number(form.elements.days.value),
    });
    $("issued-password").value = result.password;
    $("issued").hidden = false;
    status.textContent = "Подписка выдана.";
    await listSubscriptions();
  } catch (error) {
    status.textContent = error.message;
  } finally {
    button.disabled = false;
  }
};
