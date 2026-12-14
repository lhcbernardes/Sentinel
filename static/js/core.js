// Shared helpers. Text only ever enters the page through text nodes and
// attributes set by `h`, so nothing captured from the network can run as code.

export const LANGS = { pt: "Português", en: "English", es: "Español" };
const order = ["pt", "en", "es"];
const saved = localStorage.getItem("locale");
export const lang = order.includes(saved) ? saved
  : order.find((l) => navigator.language.startsWith(l)) || "en";
const index = order.indexOf(lang);
const locale = { pt: "pt-BR", en: "en-GB", es: "es" }[lang];
document.documentElement.lang = locale;

/** Picks the text for the current language: T(portuguese, english, spanish). */
export const T = (...texts) => texts[index];

export function setLang(next) {
  localStorage.setItem("locale", next);
  location.reload();
}

const SVG = new Set(["svg", "path", "rect", "circle", "title", "line", "polyline"]);

export function h(tag, props = {}, ...children) {
  const el = SVG.has(tag)
    ? document.createElementNS("http://www.w3.org/2000/svg", tag)
    : document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value == null || value === false) continue;
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key === "value" || key === "checked") el[key] = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  el.append(...children.flat(Infinity).filter((c) => c != null && c !== false));
  return el;
}

export class ApiError extends Error {}

export async function api(path, method = "GET", body) {
  let response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers: body === undefined ? {} : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(T("O Sentinel não respondeu. Confira se o serviço está no ar.",
      "Sentinel did not answer. Check that the service is running.",
      "Sentinel no respondió. Comprueba que el servicio esté activo."));
  }
  if (response.status === 401 && path !== "/login") {
    location.href = "/login";
    return new Promise(() => {});
  }
  const data = await response.json().catch(() => null);
  if (!response.ok || !data?.success) {
    throw new ApiError(data?.error || `${T("O pedido falhou", "The request failed", "La solicitud falló")} (${response.status})`);
  }
  return data.data;
}

// ── formatting ──────────────────────────────────────

const number = new Intl.NumberFormat(locale);
export const num = (n) => number.format(n);
export const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : many}`;

export function bytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${new Intl.NumberFormat(locale, { maximumFractionDigits: n < 10 && i ? 1 : 0 }).format(n)} ${units[i]}`;
}

/** Time alone for today, with the date for anything older. */
export function when(ms, seconds = false) {
  if (!ms) return T("nunca", "never", "nunca");
  const d = new Date(ms);
  const time = { hour: "2-digit", minute: "2-digit", ...(seconds && { second: "2-digit" }) };
  const today = d.toDateString() === new Date().toDateString();
  return d.toLocaleString(locale, today ? time : { day: "2-digit", month: "2-digit", ...time });
}

export function duration(seconds) {
  const d = Math.floor(seconds / 86400), hr = Math.floor(seconds / 3600) % 24, m = Math.floor(seconds / 60) % 60;
  if (d) return `${d} d ${hr} h`;
  if (hr) return `${hr} h ${m} min`;
  return m ? `${m} min` : T("menos de 1 min", "under 1 min", "menos de 1 min");
}

const regions = new Intl.DisplayNames([locale], { type: "region" });
export function country(code) {
  if (!code) return "–";
  try { return regions.of(code); } catch { return code; }
}

/** Addresses that only exist inside a local network. */
export const isLocal = (ip) =>
  /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|f[cd]|fe[89ab]|::1$)/i.test(ip);

// ── pieces of interface ─────────────────────────────

export function toast(message, bad = false) {
  const el = h("div", { class: `toast${bad ? " bad" : ""}` }, message);
  document.getElementById("toasts").append(el);
  setTimeout(() => el.remove(), bad ? 8000 : 4000);
}

export const head = (title, lead) =>
  h("div", { class: "head" }, h("h1", {}, title), lead && h("p", {}, lead));

export const panel = (title, ...children) =>
  h("section", { class: "panel" }, title && h("h2", {}, title), ...children);

/** Panel with controls on the same line as the title. */
export const panelWith = (title, controls, ...children) =>
  h("section", { class: "panel" },
    h("div", { class: "panel-head" }, h("h2", {}, title), h("div", { class: "row" }, controls)), ...children);

export const tag = (text, kind = "") => h("span", { class: `tag ${kind}` }, text);

export const empty = (title, text) => h("div", { class: "empty" }, h("b", {}, title), text);

export const notice = (title, text) =>
  h("div", { class: "notice" },
    h("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" },
      h("circle", { cx: 12, cy: 12, r: 9 }), h("path", { d: "M12 7.5v5.5M12 16.4v.1" })),
    h("p", {}, h("b", {}, title), " ", text));

/** columns: [label, class?]; rows: arrays of cells. */
export function table(columns, rows, blank) {
  if (!rows.length) return blank;
  return h("div", { class: "scroll", tabindex: 0, role: "region", "aria-label": T("Tabela", "Table", "Tabla") },
    h("table", {},
      h("thead", {}, h("tr", {}, columns.map(([label, cls]) => h("th", { class: cls, scope: "col" }, label)))),
      h("tbody", {}, rows.map((cells) => row(columns, cells)))));
}

export const row = (columns, cells, cls) =>
  h("tr", { class: cls }, cells.map((cell, i) => h("td", { class: columns[i]?.[1] }, cell)));

export function rank(items, format = num) {
  const top = Math.max(1, ...items.map((i) => i[1]));
  return h("ul", { class: "rank" }, items.map(([name, value]) =>
    h("li", {}, h("span", { class: "name" }, name), h("span", { class: "value" }, format(value)),
      h("progress", { max: top, value, "aria-hidden": "true" }))));
}

export const facts = (items) =>
  h("dl", { class: "facts" }, items.map(([label, value]) => h("div", {}, h("dt", {}, label), h("dd", {}, value))));

export const field = (label, input, help, cls = "") =>
  h("label", { class: `field ${cls}` }, h("span", {}, label), input, help && h("small", {}, help));

export const check = (label, help, props) =>
  h("label", { class: "check" }, h("input", { type: "checkbox", ...props }),
    h("span", {}, label, help && h("small", {}, help)));

export const select = (options, value, props = {}) => {
  const el = h("select", props, options.map(([v, label]) => h("option", { value: v }, label)));
  el.value = value;
  return el;
};

/** Runs `work` while the button shows it is busy, and reports any failure. */
export async function busy(button, work) {
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  try {
    return await work();
  } catch (e) {
    if (!(e instanceof ApiError)) console.error(e);
    toast(e.message, true);
    return undefined;
  } finally {
    button.disabled = false;
    button.removeAttribute("aria-busy");
  }
}

export const button = (label, work, cls = "", props = {}) =>
  h("button", { type: "button", class: `btn ${cls}`, ...props, onclick: (e) => busy(e.currentTarget, work) }, label);

/** Asks for a second press instead of opening a dialog. */
export function confirmButton(label, sure, work, cls = "quiet small") {
  let armed;
  const el = h("button", { type: "button", class: `btn ${cls}` }, label);
  const disarm = () => {
    clearTimeout(armed);
    armed = undefined;
    el.textContent = label;
    el.classList.remove("sure");
  };
  el.addEventListener("click", () => {
    if (armed) {
      disarm();
      return busy(el, work);
    }
    el.textContent = sure;
    el.classList.add("sure");
    armed = setTimeout(disarm, 4000);
  });
  el.addEventListener("blur", () => armed && disarm());
  return el;
}

/** Form whose error appears beside the fields, not in a passing message. */
/** Without a label there is nothing to submit: the form only shows its values. */
export function form(fields, submitLabel, work, cls = "form") {
  const error = h("p", { class: "error", role: "alert", hidden: true });
  const submit = h("button", { class: "btn" }, submitLabel);
  const el = h("form", {
    class: cls,
    onsubmit: async (e) => {
      e.preventDefault();
      error.hidden = true;
      submit.disabled = true;
      submit.setAttribute("aria-busy", "true");
      try {
        await work(Object.fromEntries(new FormData(el)), el);
      } catch (err) {
        error.textContent = err.message;
        error.hidden = false;
      } finally {
        submit.disabled = false;
        submit.removeAttribute("aria-busy");
      }
    },
  }, fields, submitLabel && submit, error);
  return el;
}

export const ADMIN_ONLY = () =>
  T("Só administradores podem alterar.", "Only administrators can change this.", "Solo los administradores pueden cambiarlo.");
