import { T, LANGS, lang, setLang, h, api, field, form } from "./core.js";

// Someone already signed in may land here by following a link.
fetch("/api/v1/me").then((r) => r.ok && location.replace("/"));

const username = h("input", { name: "username", autocomplete: "username", required: true, autocapitalize: "none", spellcheck: "false" });
const password = h("input", { name: "password", type: "password", autocomplete: "current-password", required: true });

document.getElementById("main").append(
  h("div", { class: "brand" }, h("img", { src: "/static/icon.svg", alt: "" }), "Sentinel-RS"),
  h("section", { class: "panel" },
    form([
      h("h1", {}, T("Entrar no painel", "Sign in to the panel", "Entrar al panel")),
      field(T("Usuário", "User", "Usuario"), username),
      field(T("Senha", "Password", "Contraseña"), password),
    ], T("Entrar", "Sign in", "Entrar"), async (data) => {
      try {
        await api("/login", "POST", data);
      } catch (e) {
        password.value = "";
        password.focus();
        throw e;
      }
      location.replace("/");
    }, "")),
  h("div", { class: "lang", role: "group", "aria-label": "Idioma / Language" }, Object.entries(LANGS).map(([code, name]) =>
    h("button", { type: "button", lang: code, "aria-pressed": String(code === lang), onclick: () => setLang(code) }, name))),
);
username.focus();
