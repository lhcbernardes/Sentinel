import { T, h, api, head, empty, button } from "./core.js";
import { overview, honeypot } from "./overview.js";
import { devices, alerts, packets, dnsQueries, dnsRewrite, threatIntel } from "./network.js";
import { blocking, parental, deviceGroups, alertRules, mlBaselines } from "./protection.js";
import { notifications, users, backups, logs, settings } from "./admin.js";

const groups = [
  {
    "/": [T("Visão geral", "Overview", "Resumen"), overview],
    "/honeypot": [T("Armadilhas", "Traps", "Trampas"), honeypot],
    "/alerts": [T("Alertas", "Alerts", "Alertas"), alerts],
    "/devices": [T("Dispositivos", "Devices", "Dispositivos"), devices],
    "/packets": [T("Tráfego", "Traffic", "Tráfico"), packets],
    "/blocking": [T("Bloqueios", "Blocking", "Bloqueos"), blocking],
    "/threat-intel": [T("Ameaças conhecidas", "Known threats", "Amenazas conocidas"), threatIntel],
  },
  {
    "/dns-queries": [T("Consultas DNS", "DNS queries", "Consultas DNS"), dnsQueries],
    "/dns-rewrite": [T("Nomes locais", "Local names", "Nombres locales"), dnsRewrite],
    "/parental": [T("Controle parental", "Parental control", "Control parental"), parental],
    "/device-groups": [T("Grupos", "Groups", "Grupos"), deviceGroups],
  },
  {
    "/notifications": [T("Notificações", "Notifications", "Notificaciones"), notifications],
    "/alert-rules": [T("Regras de alerta", "Alert rules", "Reglas de alerta"), alertRules],
    "/ml-baselines": [T("Padrões de uso", "Usage patterns", "Patrones de uso"), mlBaselines],
    "/users": [T("Usuários", "Users", "Usuarios"), users],
    "/backups": [T("Backups", "Backups", "Copias"), backups],
    "/logs": [T("Registro", "Log", "Registro"), logs],
    "/settings": [T("Configurações", "Settings", "Configuración"), settings],
  },
];

const main = document.getElementById("main");
const rail = document.getElementById("rail");
const [label, page] = Object.assign({}, ...groups)[location.pathname];
document.title = `${label} · Sentinel-RS`;
document.querySelector(".skip").textContent = T("Pular para o conteúdo", "Skip to content", "Saltar al contenido");

const skeleton = () => h("div", { class: "skeleton", "aria-label": T("Carregando", "Loading", "Cargando") }, h("i"), h("i"), h("i"));

/** One connection for the whole page; screens ask for the events they use. */
function live(status) {
  const source = new EventSource("/events");
  source.onopen = () => status(true);
  source.onerror = () => {
    status(false);
    // The browser retries by itself; a closed session needs a new sign-in.
    api("/me").catch(() => {});
  };
  return (name, fn) => {
    const listener = (e) => fn(JSON.parse(e.data));
    source.addEventListener(name, listener);
    return () => source.removeEventListener(name, listener);
  };
}

async function start() {
  main.append(skeleton());
  const me = await api("/me");
  me.admin = me.role === "admin";

  const liveText = h("span");
  const liveBox = h("div", { class: "live off" },
    h("svg", { viewBox: "0 0 14 14", "aria-hidden": "true" }, h("circle", { cx: 7, cy: 7, r: 5 })), liveText);
  const status = (on) => {
    liveBox.classList.toggle("off", !on);
    liveText.textContent = on ? T("Ao vivo", "Live", "En vivo") : T("Reconectando", "Reconnecting", "Reconectando");
  };
  status(false);

  const menu = h("button", {
    class: "menu", type: "button", "aria-expanded": "false", "aria-controls": "rail",
    "aria-label": T("Menu", "Menu", "Menú"),
    onclick: () => menu.setAttribute("aria-expanded", String(rail.classList.toggle("open"))),
  }, h("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, h("path", { d: "M4 7h16M4 12h16M4 17h16" })));

  rail.append(
    h("div", { class: "bar-top" },
      h("a", { class: "brand", href: "/" }, h("img", { src: "/static/icon.svg", alt: "" }), "Sentinel-RS"), menu),
    ...groups.map((group) => h("nav", {}, Object.entries(group).map(([path, [text]]) =>
      h("a", { href: path, "aria-current": path === location.pathname && "page" }, text)))),
    h("div", { class: "rail-foot" }, liveBox,
      h("div", { class: "who" }, h("b", {}, me.username),
        h("button", {
          type: "button",
          onclick: async () => { await api("/logout", "POST"); location.href = "/login"; },
        }, T("Sair", "Sign out", "Salir")))));

  const listen = live(status);
  let undo = [];
  /** `on` and `every` last until the screen is drawn again. */
  const on = (name, fn) => undo.push(listen(name, fn));
  const every = (ms, fn) => {
    const timer = setInterval(() => document.hidden || fn().catch(() => {}), ms);
    undo.push(() => clearInterval(timer));
  };
  const render = async () => {
    undo.forEach((f) => f());
    undo = [];
    try {
      const content = await page({ me, on, every, refresh: render });
      main.replaceChildren(...content);
    } catch (e) {
      console.error(e);
      main.replaceChildren(head(label),
        h("section", { class: "panel" }, empty(T("Não deu para carregar esta tela.", "This screen could not be loaded.", "No se pudo cargar esta pantalla."), e.message),
          button(T("Tentar de novo", "Try again", "Reintentar"), render, "quiet")));
    }
  };
  await render();
}

start();
