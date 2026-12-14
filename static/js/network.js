import {
  T, h, api, num, plural, when, bytes, toast, head, panel, panelWith, tag, empty, notice, table, rank, facts,
  field, select, button, confirmButton, form, ADMIN_ONLY,
} from "./core.js";

const RISK = {
  Low: [T("Baixo", "Low", "Bajo"), "good"], Medium: [T("Médio", "Medium", "Medio"), ""],
  High: [T("Alto", "High", "Alto"), "hot"], Critical: [T("Crítico", "Critical", "Crítico"), "hot"],
};

/** Search box that filters as you type; `match` receives one item and the text. */
function search(label, draw) {
  return h("input", { type: "search", placeholder: label, "aria-label": label, oninput: (e) => draw(e.target.value.trim().toLowerCase()) });
}

export async function devices() {
  const list = (await api("/devices?limit=500")).sort((a, b) => b.last_seen - a.last_seen);
  const body = h("div");
  const draw = (text = "") => {
    const found = list.filter((d) => [d.hostname, d.manufacturer, d.ip_address, d.mac_address].some((v) => v?.toLowerCase().includes(text)));
    body.replaceChildren(table([
      [T("Aparelho", "Device", "Aparato")], ["IP", "keep"], ["MAC", "keep"], [T("Risco", "Risk", "Riesgo"), "keep"],
      [T("Portas abertas", "Open ports", "Puertos abiertos")], [T("Tráfego", "Traffic", "Tráfico"), "num"], [T("Visto", "Seen", "Visto"), "num"],
    ], found.map((d) => [
      [d.hostname || d.manufacturer || T("Sem nome", "Unnamed", "Sin nombre"),
        d.is_local && h("small", {}, T("MAC aleatório, comum em celulares", "Random MAC, common on phones", "MAC aleatoria, común en móviles"))].filter(Boolean),
      d.ip_address || "–", d.mac_address, tag(...RISK[d.risk_level]), d.open_ports.join(", ") || "–", bytes(d.total_bytes), when(d.last_seen),
    ]), list.length
      ? empty(T("Nada encontrado.", "Nothing found.", "Nada encontrado."), T("Tente outro nome, IP ou MAC.", "Try another name, IP or MAC.", "Prueba otro nombre, IP o MAC."))
      : empty(T("Nenhum dispositivo visto ainda.", "No device seen yet.", "Ningún dispositivo visto todavía."),
        T("A captura precisa de permissão de administrador e da interface certa em INTERFACE.", "Capture needs administrator permission and the right interface in INTERFACE.", "La captura necesita permiso de administrador y la interfaz correcta en INTERFACE."))));
  };
  draw();
  return [
    head(T("Dispositivos", "Devices", "Dispositivos"), T(
      `${plural(list.length, "aparelho ativo", "aparelhos ativos")} nos últimos 5 minutos.`,
      `${plural(list.length, "device", "devices")} active in the last 5 minutes.`,
      `${plural(list.length, "aparato activo", "aparatos activos")} en los últimos 5 minutos.`)),
    panelWith(T("Na rede agora", "On the network now", "En la red ahora"), search(T("Nome, IP ou MAC", "Name, IP or MAC", "Nombre, IP o MAC"), draw), body),
  ];
}

const ALERT_TYPES = {
  NewDevice: T("Dispositivo novo", "New device", "Dispositivo nuevo"),
  PortScan: T("Varredura de portas", "Port scan", "Escaneo de puertos"),
  BruteForce: T("Tentativas de senha", "Password attempts", "Intentos de contraseña"),
  SuspiciousTraffic: T("Tráfego suspeito", "Suspicious traffic", "Tráfico sospechoso"),
  BlockedCountry: T("País vigiado", "Watched country", "País vigilado"),
  Honeypot: T("Armadilha", "Trap", "Trampa"),
};
const SEVERITY = {
  Info: [T("Informação", "Info", "Información"), ""], Warning: [T("Atenção", "Warning", "Atención"), ""], Critical: [T("Crítico", "Critical", "Crítico"), "hot"],
};

/** The service writes alerts in English; the known ones are told in the user's language. */
function describe({ message }) {
  const known = [
    [/^\S+ touched the (.+) trap on port (\d+)$/, (s, p) => T(`Tocou na armadilha ${s}, porta ${p}`, `Touched the ${s} trap, port ${p}`, `Tocó la trampa ${s}, puerto ${p}`)],
    [/- (\d+) ports scanned$/, (n) => T(`Testou ${n} portas em sequência`, `Probed ${n} ports in a row`, `Probó ${n} puertos seguidos`)],
    [/on port (\d+) \((\d+) attempts\)$/, (p, n) => T(`${n} tentativas na porta ${p}`, `${n} attempts on port ${p}`, `${n} intentos en el puerto ${p}`)],
    [/^New device detected/, () => T("Apareceu na rede pela primeira vez", "Showed up on the network for the first time", "Apareció en la red por primera vez")],
    [/blocked country (\w+)/, (c) => T(`Tráfego vindo de ${c}`, `Traffic coming from ${c}`, `Tráfico procedente de ${c}`)],
  ];
  for (const [pattern, text] of known) {
    const found = message.match(pattern);
    if (found) return text(...found.slice(1));
  }
  return message;
}

export async function alerts({ on, refresh }) {
  const list = await api("/alerts?limit=500");
  const body = h("div");
  let filter = "";
  const draw = () => body.replaceChildren(table(
    [[T("Hora", "Time", "Hora"), "keep"], [T("Tipo", "Type", "Tipo"), "keep"], [T("Origem", "Source", "Origen"), "keep"], [T("O que houve", "What happened", "Qué pasó")], [T("Gravidade", "Severity", "Gravedad"), "keep"]],
    list.filter((a) => !filter || a.severity === filter).map((a) => [when(a.timestamp), ALERT_TYPES[a.alert_type], a.source_ip, describe(a), tag(...SEVERITY[a.severity])]),
    empty(T("Nenhum alerta.", "No alerts.", "Sin alertas."), T("Alertas ficam guardados por 30 dias.", "Alerts are kept for 30 days.", "Las alertas se guardan 30 días."))));
  draw();
  on("alert", (a) => { list.unshift(a); draw(); });
  const critical = list.filter((a) => a.severity === "Critical").length;
  return [
    head(T("Alertas", "Alerts", "Alertas"), critical
      ? T(`${plural(critical, "crítico", "críticos")} entre os ${num(list.length)} mais recentes.`, `${num(critical)} critical among the ${num(list.length)} most recent.`, `${plural(critical, "crítico", "críticos")} entre los ${num(list.length)} más recientes.`)
      : T("Nenhum crítico.", "None critical.", "Ninguna crítica.")),
    panelWith(T("Mais recentes", "Most recent", "Más recientes"),
      h("label", { class: "row" }, T("Mostrar", "Show", "Mostrar"),
        select([["", T("Todos", "All", "Todas")], ["Critical", SEVERITY.Critical[0]], ["Warning", SEVERITY.Warning[0]], ["Info", SEVERITY.Info[0]]], "", { onchange: (e) => { filter = e.target.value; draw(); } })),
      body),
  ];
}

export async function packets({ on, every }) {
  const [first, initial] = await Promise.all([api("/packets?limit=60"), api("/traffic/stats")]);
  let list = first;
  let paused = false;
  let text = "";
  const body = h("div");
  const end = (ip, port) => port ? `${ip.includes(":") ? `[${ip}]` : ip}:${port}` : ip;
  const draw = () => body.replaceChildren(table(
    [[T("Hora", "Time", "Hora"), "keep"], [T("Origem", "Source", "Origen")], [T("Destino", "Destination", "Destino")], [T("Protocolo", "Protocol", "Protocolo"), "keep"], [T("Tamanho", "Size", "Tamaño"), "num"]],
    list.filter((p) => `${p.src_ip} ${p.dst_ip} ${p.src_port} ${p.dst_port} ${p.protocol}`.toLowerCase().includes(text)).slice(0, 60)
      .map((p) => [when(p.timestamp, true), end(p.src_ip, p.src_port), end(p.dst_ip, p.dst_port), p.protocol.toUpperCase(), bytes(p.size)]),
    empty(T("Nenhum pacote para mostrar.", "No packets to show.", "Ningún paquete para mostrar."),
      T("A captura precisa de permissão de administrador.", "Capture needs administrator permission.", "La captura necesita permiso de administrador."))));
  draw();
  on("packet", (batch) => {
    if (paused) return;
    list = [...batch.reverse(), ...list].slice(0, 600);
    draw();
  });

  const points = [];
  const chart = h("div", { class: "chart" });
  const side = h("div", { class: "split even" });
  const update = (s) => {
    points.push(s.bytes_per_second);
    if (points.length > 90) points.shift();
    const max = Math.max(1024, ...points);
    const xy = points.map((v, i) => `${(i + 90 - points.length) * (600 / 89)},${146 - (v / max) * 136}`);
    const x0 = (90 - points.length) * (600 / 89);
    chart.replaceChildren(
      h("svg", { viewBox: "0 0 600 150", preserveAspectRatio: "none", role: "img", "aria-label": T(`Tráfego dos últimos 3 minutos, agora em ${bytes(s.bytes_per_second)} por segundo`, `Traffic over the last 3 minutes, now at ${bytes(s.bytes_per_second)} per second`, `Tráfico de los últimos 3 minutos, ahora en ${bytes(s.bytes_per_second)} por segundo`) },
        h("line", { class: "base", x1: 0, x2: 600, y1: 146, y2: 146 }),
        h("path", { class: "area", d: `M${x0},146 L${xy.join(" L")} L600,146Z` }),
        h("polyline", { class: "line", points: xy.join(" ") })),
      facts([
        [T("Agora", "Now", "Ahora"), `${bytes(s.bytes_per_second)}/s`],
        [T("Pacotes por segundo", "Packets per second", "Paquetes por segundo"), num(Math.round(s.packets_per_second))],
        [T("Total desde o início", "Total since start", "Total desde el inicio"), bytes(s.total_bytes)],
        [T("Pacotes", "Packets", "Paquetes"), num(s.total_packets)],
      ]));
    side.replaceChildren(
      panel(T("Protocolos", "Protocols", "Protocolos"), s.top_protocols.length ? rank(s.top_protocols) : h("p", { class: "hint" }, T("Sem dados.", "No data.", "Sin datos."))),
      panel(T("Quem mais envia", "Top senders", "Quién más envía"), s.top_talkers.length ? rank(s.top_talkers, bytes) : h("p", { class: "hint" }, T("Sem dados.", "No data.", "Sin datos."))));
  };
  update(initial);
  every(2000, async () => update(await api("/traffic/stats")));

  const pause = h("button", {
    class: "btn quiet", type: "button", "aria-pressed": "false",
    onclick: () => {
      paused = !paused;
      pause.setAttribute("aria-pressed", String(paused));
      pause.textContent = paused ? T("Continuar", "Resume", "Continuar") : T("Pausar", "Pause", "Pausar");
    },
  }, T("Pausar", "Pause", "Pausar"));
  return [
    head(T("Tráfego", "Traffic", "Tráfico"), T("O que passa pela rede neste momento.", "What is crossing the network right now.", "Lo que pasa por la red en este momento.")),
    h("div", { class: "stack" },
      panel(T("Últimos 3 minutos", "Last 3 minutes", "Últimos 3 minutos"), chart), side,
      panelWith(T("Pacotes ao vivo", "Live packets", "Paquetes en vivo"), [search(T("IP, porta ou protocolo", "IP, port or protocol", "IP, puerto o protocolo"), (v) => { text = v; draw(); }), pause], body)),
  ];
}

const dnsOff = (status) => !status.dns_enabled && notice(
  T("O filtro de DNS está desligado.", "The DNS filter is off.", "El filtro de DNS está apagado."),
  T("Nada nesta tela vale até ligar com DNS_ENABLED=true e apontar os aparelhos para este servidor.", "Nothing on this screen applies until you set DNS_ENABLED=true and point your devices to this server.", "Nada de esta pantalla se aplica hasta activar DNS_ENABLED=true y apuntar los aparatos a este servidor."));

export async function dnsQueries({ refresh }) {
  const [status, result, stats] = await Promise.all([api("/status"), api("/dns/queries?limit=500"), api("/dns/stats")]);
  const body = h("div");
  const draw = (text = "") => body.replaceChildren(table(
    [[T("Hora", "Time", "Hora"), "keep"], [T("Aparelho", "Device", "Aparato"), "keep"], [T("Endereço pedido", "Requested name", "Dirección pedida")], [T("Resultado", "Result", "Resultado"), "keep"]],
    result.queries.filter((q) => `${q.domain} ${q.client_ip}`.toLowerCase().includes(text))
      .map((q) => [when(q.timestamp), q.client_ip, q.domain, q.blocked ? tag(T("Bloqueado", "Blocked", "Bloqueado"), "hot") : tag(T("Liberado", "Allowed", "Permitido"), "good")]),
    empty(T("Nenhuma consulta para mostrar.", "No queries to show.", "Ninguna consulta para mostrar."), "")));
  draw();
  return [
    head(T("Consultas DNS", "DNS queries", "Consultas DNS"), T(
      `${num(stats.blocked)} de ${num(stats.queries)} consultas bloqueadas desde o início.`,
      `${num(stats.blocked)} of ${num(stats.queries)} queries blocked since start.`,
      `${num(stats.blocked)} de ${num(stats.queries)} consultas bloqueadas desde el inicio.`)),
    h("div", { class: "stack" }, dnsOff(status),
      panelWith(T("Mais recentes", "Most recent", "Más recientes"), [search(T("Endereço ou aparelho", "Name or device", "Dirección o aparato"), draw), button(T("Atualizar", "Refresh", "Actualizar"), refresh, "quiet")], body)),
  ];
}

export async function dnsRewrite({ me, refresh }) {
  const [status, records] = await Promise.all([api("/status"), api("/dns/rewrite")]);
  return [
    head(T("Nomes locais", "Local names", "Nombres locales"), T("Dê um nome fácil a um aparelho da sua rede, como impressora.casa.", "Give a device on your network an easy name, such as printer.home.", "Dale un nombre fácil a un aparato de tu red, como impresora.casa.")),
    h("div", { class: "stack" }, dnsOff(status),
      panel(T("Nomes cadastrados", "Registered names", "Nombres registrados"),
        me.admin ? form([
          field(T("Nome", "Name", "Nombre"), h("input", { name: "domain", required: true, placeholder: T("impressora.casa", "printer.home", "impresora.casa") })),
          field("IP", h("input", { name: "ip", required: true, placeholder: "192.168.0.30" })),
          field(T("Validade", "Lifetime", "Vigencia"), h("input", { name: "ttl", type: "number", min: 1, max: 86400, value: 300, required: true }), T("segundos", "seconds", "segundos"), "short"),
        ], T("Adicionar", "Add", "Añadir"), async (d) => { await api("/dns/rewrite", "POST", { ...d, ttl: Number(d.ttl), enabled: true }); await refresh(); }) : h("p", { class: "hint" }, ADMIN_ONLY()),
        table([[T("Nome", "Name", "Nombre")], ["IP", "keep"], [T("Validade", "Lifetime", "Vigencia"), "keep"], ["", "act"]],
          records.map((r) => [r.domain, r.ip, `${num(r.ttl)} s`, me.admin && confirmButton(T("Remover", "Remove", "Quitar"), T("Confirmar", "Confirm", "Confirmar"),
            async () => { await api(`/dns/rewrite/${encodeURIComponent(r.domain)}`, "DELETE"); await refresh(); })]),
          empty(T("Nenhum nome cadastrado.", "No names registered.", "Ningún nombre registrado."), "")))),
  ];
}

export async function threatIntel({ me, refresh }) {
  const stats = await api("/threatintel/stats");
  const result = h("div", { role: "status" });
  return [
    head(T("Ameaças conhecidas", "Known threats", "Amenazas conocidas"), T(
      "Listas públicas de endereços ligados a vírus e redes de robôs. Servem para marcar quem toca nas armadilhas.",
      "Public lists of addresses tied to malware and botnets. They flag who touches the traps.",
      "Listas públicas de direcciones vinculadas a virus y botnets. Sirven para marcar a quien toca las trampas.")),
    h("div", { class: "split even" },
      panel(T("Consultar um endereço", "Look up an address", "Consultar una dirección"),
        form([field(T("IP ou domínio", "IP or domain", "IP o dominio"), h("input", { name: "indicator", required: true, maxlength: 253, autocomplete: "off" }))],
          T("Consultar", "Look up", "Consultar"), async (d) => {
            const r = await api("/threatintel/lookup", "POST", d);
            result.replaceChildren(h("p", {}, tag(r.malicious ? T("Perigoso", "Dangerous", "Peligroso") : T("Fora das listas", "Not listed", "Fuera de las listas"), r.malicious ? "hot" : ""), " ", r.indicator));
          }), result,
        h("p", { class: "hint" }, T("Estar fora das listas não garante que o endereço seja seguro.", "Not being listed does not mean the address is safe.", "No estar en las listas no garantiza que la dirección sea segura."))),
      panelWith(T("Listas", "Lists", "Listas"),
        me.admin && button(T("Atualizar agora", "Update now", "Actualizar ahora"), async () => {
          await api("/threatintel/update", "POST");
          toast(T("Listas atualizadas.", "Lists updated.", "Listas actualizadas."));
          await refresh();
        }, "quiet small") || [],
        facts([
          [T("IPs", "IPs", "IP"), num(stats.malicious_ips)], [T("Domínios", "Domains", "Dominios"), num(stats.malicious_domains)],
          [T("Última atualização", "Last update", "Última actualización"), when(stats.last_update * 1000)],
        ]),
        h("p", { class: "hint" }, T("Feodo Tracker, URLhaus e Prigent Malware, a cada 6 horas.", "Feodo Tracker, URLhaus and Prigent Malware, every 6 hours.", "Feodo Tracker, URLhaus y Prigent Malware, cada 6 horas.")))),
  ];
}
