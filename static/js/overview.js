import {
  T, h, api, num, plural, when, bytes, duration, country, isLocal, toast, head, panel, panelWith, tag, empty, notice,
  table, row, rank, facts, field, select, button, confirmButton, form, ADMIN_ONLY,
} from "./core.js";

const TRAP_ERRORS = {
  in_use: () => T("Fora do ar: outro programa usa esta porta", "Off: another program uses this port", "Inactiva: otro programa usa este puerto"),
  permission: () => T("Fora do ar: falta permissão de administrador", "Off: administrator permission is missing", "Inactiva: falta permiso de administrador"),
};

const hits = (n) => plural(n, T("toque", "hit", "toque"), T("toques", "hits", "toques"));

/** The 24-hour record of one trap: one bar per hour, the last one is now. */
function strip(trap, max, hot) {
  const name = h("b", {}, trap.service, " ", h("span", {}, trap.port));
  if (!trap.listening) {
    return h("div", { class: "trap" }, name, h("span", { class: "down" }, TRAP_ERRORS[trap.error]?.() || trap.error), h("span"));
  }
  const hourOf = (i) => when(Date.now() - (23 - i) * 3600e3).replace(/:\d\d/, "h");
  return h("div", { class: "trap" }, name,
    h("svg", {
      viewBox: "0 0 240 44", preserveAspectRatio: "none", role: "img",
      "aria-label": `${trap.service} ${trap.port}: ${hits(trap.hits)} ${T("em 24 horas", "in 24 hours", "en 24 horas")}`,
    }, trap.hourly.map((n, i) => {
      const height = n ? Math.max(4, (n / max) * 42) : 2;
      const bar = h("rect", {
        class: n ? `bar${i === 23 && hot ? " now" : ""}` : "zero",
        x: i * 10 + 1, width: 8, y: 44 - height, height,
      }, h("title", {}, `${hourOf(i)}: ${hits(n)}`));
      bar.style.animationDelay = `${i * 8}ms`;
      return bar;
    })),
    h("span", { class: "total" }, num(trap.hits)));
}

function strips(o) {
  const max = Math.max(1, ...o.traps.flatMap((t) => t.hourly));
  const hour = (ago) => `${new Date(Date.now() - ago * 3600e3).getHours()}h`;
  if (!o.traps.length) {
    return empty(T("As armadilhas estão desligadas.", "The traps are turned off.", "Las trampas están apagadas."),
      T("Ligue com HONEYPOT_ENABLED=true e reinicie o Sentinel.", "Set HONEYPOT_ENABLED=true and restart Sentinel.", "Actívalas con HONEYPOT_ENABLED=true y reinicia Sentinel."));
  }
  return [
    h("div", { class: "traps" }, o.traps.map((t) => strip(t, max, o.candidates.length > 0))),
    h("div", { class: "axis", "aria-hidden": "true" }, [hour(23), hour(17), hour(11), hour(5), T("agora", "now", "ahora")].map((x) => h("span", {}, x))),
  ];
}

const COLUMNS = () => [
  [T("Hora", "Time", "Hora"), "keep"], [T("Origem", "Source", "Origen"), "keep"], [T("Situação", "Status", "Estado"), "keep"],
  [T("Armadilha", "Trap", "Trampa"), "keep"], [T("País", "Country", "País")], [T("O que tentou", "What it tried", "Qué intentó")],
];

function statusOf(event, o, blocked) {
  if (blocked.has(event.source_ip)) return tag(T("Bloqueado", "Blocked", "Bloqueado"), "good");
  if (o.candidates.some((c) => c.ip === event.source_ip)) {
    return tag(T("Passou do limite", "Over the limit", "Superó el límite"), "hot");
  }
  if (event.is_threat) return tag(T("Ameaça conhecida", "Known threat", "Amenaza conocida"), "hot");
  if (isLocal(event.source_ip)) return tag(T("Dentro da rede", "Inside the network", "Dentro de la red"), "hot");
  return tag(T("Observado", "Observed", "Observado"));
}

const eventCells = (e, o, blocked) => [
  when(e.timestamp), e.source_ip, statusOf(e, o, blocked), `${e.service} ${e.port}`, country(e.country),
  e.detail || T("Só conectou", "Connected only", "Solo se conectó"),
];

const block = async (ip, refresh) => {
  await api("/blocklist/ips", "POST", { ip });
  toast(T(`${ip} bloqueado.`, `${ip} blocked.`, `${ip} bloqueado.`));
  await refresh();
};
const trust = async (ip, refresh) => {
  await api("/trusted", "POST", { ip, reason: T("Marcado no painel", "Marked in the panel", "Marcado en el panel") });
  toast(T(`${ip} agora é confiável.`, `${ip} is now trusted.`, `${ip} ahora es de confianza.`));
  await refresh();
};

function decision(o, system, me, refresh) {
  const limit = o.policy.threshold;
  const auto = o.policy.mode === "auto";
  const [worst, ...others] = o.candidates;
  if (worst) {
    const local = isLocal(worst.ip);
    return h("section", { class: "decide hot" },
      h("h2", {}, T(`Bloquear ${worst.ip}?`, `Block ${worst.ip}?`, `¿Bloquear ${worst.ip}?`)),
      h("p", {}, T(`${hits(worst.hits)} na última hora. O limite é ${limit}.`, `${hits(worst.hits)} in the last hour. The limit is ${limit}.`, `${hits(worst.hits)} en la última hora. El límite es ${limit}.`)),
      h("p", {}, local
        ? T("É um aparelho da sua própria rede: pode estar infectado. Ele nunca é bloqueado sozinho.", "This device is inside your own network and may be infected. It is never blocked automatically.", "Es un aparato de tu propia red: puede estar infectado. Nunca se bloquea solo.")
        : auto ? T("O bloqueio automático tentou e não conseguiu. Veja o registro.", "Automatic blocking tried and failed. Check the log.", "El bloqueo automático lo intentó y falló. Revisa el registro.")
        : T("O bloqueio automático está desligado.", "Automatic blocking is off.", "El bloqueo automático está apagado.")),
      !system.firewall.enabled && h("p", {}, h("b", {}, T("O firewall está inativo, então nada pode ser bloqueado agora.", "The firewall is inactive, so nothing can be blocked right now.", "El firewall está inactivo, así que ahora no se puede bloquear nada."))),
      me.admin
        ? h("div", { class: "row" },
          button(T("Bloquear", "Block", "Bloquear"), () => block(worst.ip, refresh), "", { disabled: !system.firewall.enabled }),
          button(T("É confiável", "It is trusted", "Es de confianza"), () => trust(worst.ip, refresh), "quiet"))
        : h("p", {}, ADMIN_ONLY()),
      others.length > 0 && h("a", { href: "/honeypot" }, T(`Ver mais ${others.length}`, `See ${others.length} more`, `Ver ${others.length} más`)));
  }
  return h("section", { class: "decide" },
    h("h2", {}, T("Nada para decidir agora", "Nothing to decide right now", "Nada que decidir ahora")),
    h("p", {}, auto
      ? T(`Quem tocar ${limit} vezes em uma hora é bloqueado sozinho.`, `Anyone with ${limit} hits in one hour is blocked automatically.`, `Quien toque ${limit} veces en una hora se bloquea solo.`)
      : T(`Quem tocar ${limit} vezes em uma hora aparece aqui para você decidir.`, `Anyone with ${limit} hits in one hour shows up here for you to decide.`, `Quien toque ${limit} veces en una hora aparece aquí para que decidas.`)),
    h("a", { href: "/honeypot" }, T("Ajustar o bloqueio automático", "Adjust automatic blocking", "Ajustar el bloqueo automático")));
}

function answer(o, deviceCount) {
  const up = o.traps.filter((t) => t.listening).length;
  const known = deviceCount
    ? T(`${plural(deviceCount, "dispositivo ativo", "dispositivos ativos")} na rede.`, `${plural(deviceCount, "active device", "active devices")} on the network.`, `${plural(deviceCount, "dispositivo activo", "dispositivos activos")} en la red.`)
    : T("Nenhum dispositivo visto ainda.", "No device seen yet.", "Ningún dispositivo visto todavía.");
  const n = o.candidates.length;
  if (n) {
    const c = o.candidates[0];
    return head(n === 1
      ? T("Há um visitante insistente nas armadilhas.", "One visitor keeps coming back to the traps.", "Hay un visitante insistente en las trampas.")
      : T(`Há ${n} visitantes insistentes nas armadilhas.`, `${n} visitors keep coming back to the traps.`, `Hay ${n} visitantes insistentes en las trampas.`),
    [h("strong", {}, c.ip), " ", T(`fez ${hits(c.hits)} na última hora. `, `made ${hits(c.hits)} in the last hour. `, `hizo ${hits(c.hits)} en la última hora. `), known]);
  }
  if (!up) {
    return head(T("As armadilhas não estão no ar.", "The traps are not running.", "Las trampas no están activas."),
      T("Sem elas, ninguém é pego tentando entrar. ", "Without them, nobody is caught trying to get in. ", "Sin ellas, nadie queda registrado intentando entrar. ") + known);
  }
  if (!o.total) {
    return head(T("Ninguém tocou nas armadilhas em 24 horas.", "Nobody touched the traps in 24 hours.", "Nadie tocó las trampas en 24 horas."), known);
  }
  return head(
    T(`${plural(o.unique_ips, "visitante passou", "visitantes passaram")} pelas armadilhas. Ninguém insistiu.`,
      `${plural(o.unique_ips, "visitor", "visitors")} touched the traps. Nobody insisted.`,
      `${plural(o.unique_ips, "visitante pasó", "visitantes pasaron")} por las trampas. Nadie insistió.`),
    T(`${hits(o.total)} nas últimas 24 horas. `, `${hits(o.total)} in the last 24 hours. `, `${hits(o.total)} en las últimas 24 horas. `) + known);
}

const firewallText = (fw) => !fw.enabled ? T("Inativo", "Inactive", "Inactivo")
  : fw.backend === "simulated" ? T("Simulado", "Simulated", "Simulado")
  : T(`Ativo, ${plural(fw.blocked_count, "bloqueado", "bloqueados")}`, `Active, ${num(fw.blocked_count)} blocked`, `Activo, ${plural(fw.blocked_count, "bloqueado", "bloqueados")}`);

const firewallNotice = (fw) => fw.enabled
  ? fw.backend === "simulated" && notice(T("Firewall em modo de simulação.", "Firewall in simulation mode.", "Firewall en modo de simulación."),
    T("Os bloqueios aparecem no painel, mas nada é barrado de verdade.", "Blocks show up in the panel, but nothing is really stopped.", "Los bloqueos aparecen en el panel, pero nada se detiene de verdad."))
  : notice(T("O firewall está inativo: nada é bloqueado.", "The firewall is inactive: nothing is blocked.", "El firewall está inactivo: nada se bloquea."),
    T("Inicie o Sentinel como administrador e com FIREWALL_ENABLED=true.", "Start Sentinel as administrator with FIREWALL_ENABLED=true.", "Inicia Sentinel como administrador y con FIREWALL_ENABLED=true."));

/** Redraws after live trap events, at most once every few seconds. */
function redrawOnTrap(on, refresh, body, describe) {
  let pending;
  on("trap", (event) => {
    if (body?.isConnected) {
      body.prepend(describe(event));
      if (body.children.length > 50) body.lastChild.remove();
    }
    pending ||= setTimeout(() => {
      pending = undefined;
      // Never pull the page from under someone who is typing or deciding.
      const active = document.activeElement;
      if (!active?.closest("main form, main .decide")) refresh();
    }, 4000);
  });
}

export async function overview({ me, on, every, refresh }) {
  const [o, events, blocked, status, traffic, system] = await Promise.all([
    api("/honeypot/overview"), api("/honeypot/events?limit=12"), api("/blocklist/ips"),
    api("/status"), api("/traffic/stats"), api("/system"),
  ]);
  const blockedSet = new Set(blocked.map((b) => b.ip));
  const columns = COLUMNS();
  const records = table(columns, events.map((e) => eventCells(e, o, blockedSet)),
    empty(T("Nenhum registro ainda.", "No records yet.", "Aún no hay registros."),
      T("Quando alguém tocar em uma armadilha, aparece aqui na hora.", "When someone touches a trap, it shows up here right away.", "Cuando alguien toque una trampa, aparecerá aquí al instante.")));
  redrawOnTrap(on, refresh, records.querySelector("tbody"), (e) => row(columns, eventCells(e, o, blockedSet), "fresh"));

  const state = h("div");
  const draw = (s, t, sys) => state.replaceChildren(facts([
    [T("Dispositivos ativos", "Active devices", "Dispositivos activos"), num(s.device_count)],
    [T("Alertas guardados", "Stored alerts", "Alertas guardadas"), num(s.alert_count)],
    [T("Pacotes vistos", "Packets seen", "Paquetes vistos"), num(t.total_packets)],
    [T("Tráfego agora", "Traffic now", "Tráfico ahora"), `${bytes(t.bytes_per_second)}/s`],
    [T("Firewall", "Firewall", "Firewall"), firewallText(sys.firewall)],
    [T("Processador", "Processor", "Procesador"), `${num(Math.round(sys.usage.cpu_percent))}%`],
    [T("Memória", "Memory", "Memoria"), T(`${bytes(sys.usage.memory_used)} de ${bytes(sys.usage.memory_total)}`, `${bytes(sys.usage.memory_used)} of ${bytes(sys.usage.memory_total)}`, `${bytes(sys.usage.memory_used)} de ${bytes(sys.usage.memory_total)}`)],
    [T("No ar há", "Running for", "Activo desde hace"), duration(sys.uptime_seconds)],
  ]));
  draw(status, traffic, system);
  every(5000, async () => draw(...await Promise.all([api("/status"), api("/traffic/stats"), api("/system")])));

  return [
    answer(o, status.device_count),
    h("div", { class: "stack" },
      firewallNotice(system.firewall),
      h("div", { class: "split" },
        panel(T("Quem passou pelas armadilhas nas últimas 24 horas", "Who touched the traps in the last 24 hours", "Quién pasó por las trampas en las últimas 24 horas"), strips(o)),
        decision(o, system, me, refresh)),
      panelWith(T("Últimos registros", "Latest records", "Últimos registros"), h("a", { href: "/honeypot" }, T("Ver todos", "See all", "Ver todos")), records),
      panel(T("Rede e servidor", "Network and server", "Red y servidor"), state)),
  ].filter(Boolean);
}

export async function honeypot({ me, on, refresh }) {
  const params = new URLSearchParams(location.search);
  const ip = params.get("ip") || "";
  let page = 1;
  const query = () => api(`/honeypot/events?limit=50&page=${page}${ip ? `&ip=${encodeURIComponent(ip)}` : ""}`);
  const [o, events, trusted, blocked, system] = await Promise.all([
    api("/honeypot/overview"), query(), api("/trusted"), api("/blocklist/ips"), api("/system"),
  ]);
  const blockedSet = new Set(blocked.map((b) => b.ip));
  const columns = COLUMNS();
  const up = o.traps.filter((t) => t.listening).length;

  const records = h("div");
  const draw = (list) => records.replaceChildren(
    table(columns, list.map((e) => eventCells(e, o, blockedSet)), empty(
      ip ? T(`Nenhum registro de ${ip}.`, `No records from ${ip}.`, `Ningún registro de ${ip}.`) : T("Nenhum registro.", "No records.", "Ningún registro."),
      T("Registros ficam guardados por 30 dias.", "Records are kept for 30 days.", "Los registros se guardan 30 días."))),
    h("div", { class: "row" },
      page > 1 && button(T("Mais recentes", "Newer", "Más recientes"), async () => { page--; draw(await query()); }, "quiet small"),
      list.length === 50 && button(T("Mais antigos", "Older", "Más antiguos"), async () => { page++; draw(await query()); }, "quiet small")));
  draw(events);
  if (!ip) redrawOnTrap((name, fn) => on(name, (e) => page === 1 && fn(e)), refresh, records.querySelector("tbody"), (e) => row(columns, eventCells(e, o, blockedSet), "fresh"));

  const mode = select([
    ["observe", T("Só avisar", "Only warn", "Solo avisar")],
    ["auto", T("Bloquear sozinho", "Block automatically", "Bloquear solo")],
  ], o.policy.mode, { name: "mode", disabled: !me.admin });

  return [
    head(T("Armadilhas", "Traps", "Trampas"), T(
      "Portas falsas que nenhum aparelho honesto usa. Quem encosta nelas está procurando uma entrada.",
      "Fake ports no honest device uses. Whoever touches them is looking for a way in.",
      "Puertos falsos que ningún aparato honesto usa. Quien los toca busca una entrada.")),
    h("div", { class: "stack" },
      firewallNotice(system.firewall),
      h("div", { class: "split" },
        panel(T(`${up} de ${o.traps.length} no ar`, `${up} of ${o.traps.length} running`, `${up} de ${o.traps.length} activas`), strips(o)),
        decision(o, system, me, refresh)),
      h("div", { class: "split even" },
        panel(T("O que fazer com quem insiste", "What to do with insistent visitors", "Qué hacer con quien insiste"),
          form([
            field(T("Ao passar do limite", "When over the limit", "Al superar el límite"), mode),
            field(T("Limite", "Limit", "Límite"), h("input", { type: "number", name: "threshold", min: 1, max: 1000, required: true, value: o.policy.threshold, disabled: !me.admin }),
              T("toques por hora", "hits per hour", "toques por hora"), "short"),
          ], me.admin && T("Salvar", "Save", "Guardar"), async (data) => {
            await api("/honeypot/policy", "PUT", { mode: data.mode, threshold: Number(data.threshold) });
            toast(T("Salvo.", "Saved.", "Guardado."));
            await refresh();
          }),
          h("p", { class: "hint" }, T(
            "Aparelhos da sua rede, o roteador e os IPs confiáveis nunca são bloqueados sozinhos.",
            "Devices on your network, the router and trusted addresses are never blocked automatically.",
            "Los aparatos de tu red, el router y las IP de confianza nunca se bloquean solos."))),
        panel(T("IPs confiáveis", "Trusted addresses", "IP de confianza"),
          me.admin && form([
            field(T("Endereço IP", "IP address", "Dirección IP"), h("input", { name: "ip", required: true, placeholder: "192.168.0.10", autocomplete: "off" })),
            field(T("Motivo", "Reason", "Motivo"), h("input", { name: "reason", maxlength: 120 })),
          ], T("Adicionar", "Add", "Añadir"), async (data) => { await api("/trusted", "POST", data); await refresh(); }),
          table([[T("IP", "IP", "IP"), "keep"], [T("Motivo", "Reason", "Motivo")], ["", "act"]],
            trusted.map((t) => [t.ip, t.reason || "–", me.admin && confirmButton(T("Remover", "Remove", "Quitar"), T("Confirmar", "Confirm", "Confirmar"),
              async () => { await api(`/trusted/${encodeURIComponent(t.ip)}`, "DELETE"); await refresh(); })]),
            h("p", { class: "hint" }, T("Nenhum IP confiável cadastrado.", "No trusted address registered.", "No hay IP de confianza registradas."))))),
      h("div", { class: "split even" },
        panel(T("Quem mais tocou em 24 horas", "Most active in 24 hours", "Quién más tocó en 24 horas"),
          o.top.length ? rank(o.top.map((t) => [h("a", { href: `/honeypot?ip=${encodeURIComponent(t.ip)}` }, t.ip), t.hits]))
            : h("p", { class: "hint" }, T("Ninguém.", "Nobody.", "Nadie."))),
        panel(T("De onde vieram", "Where they came from", "De dónde vinieron"),
          o.countries.length ? rank(o.countries.map(([code, n]) => [country(code), n]))
            : h("p", { class: "hint" }, system.geoip_loaded
              ? T("Nenhum país identificado.", "No country identified.", "Ningún país identificado.")
              : T("Para ver países, baixe a base GeoLite2 e aponte GEOIP_DB_PATH para ela.", "To see countries, download the GeoLite2 database and point GEOIP_DB_PATH to it.", "Para ver países, descarga la base GeoLite2 y apunta GEOIP_DB_PATH a ella.")))),
      panelWith(ip ? T(`Registros de ${ip}`, `Records from ${ip}`, `Registros de ${ip}`) : T("Registros", "Records", "Registros"),
        ip && [
          h("a", { href: "/honeypot" }, T("Ver de todos", "See everyone", "Ver de todos")),
          me.admin && !blockedSet.has(ip) && button(T("Bloquear este IP", "Block this address", "Bloquear esta IP"), () => block(ip, refresh), "small", { disabled: !system.firewall.enabled }),
        ].filter(Boolean) || [], records)),
  ];
}
