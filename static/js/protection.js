import {
  T, h, api, num, plural, when, country, bytes, toast, head, panel, panelWith, tag, empty, notice, table,
  field, check, select, button, confirmButton, form, ADMIN_ONLY,
} from "./core.js";

const remove = () => [T("Remover", "Remove", "Quitar"), T("Confirmar", "Confirm", "Confirmar")];

const notApplied = (text) => notice(T("Ainda não tem efeito na rede.", "Not applied to the network yet.", "Aún no tiene efecto en la red."), text);

export async function blocking({ me, refresh }) {
  const [system, ips, domains, lists, config, geo] = await Promise.all([
    api("/system"), api("/blocklist/ips"), api("/blocklist/domains"), api("/blocklist/stats"), api("/blocklist/config"), api("/firewall/geo/status"),
  ]);
  const fw = system.firewall;
  const reason = { ips: T("Automático", "Automatic", "Automático"), manual: T("Manual", "Manual", "Manual"), backup: T("Backup", "Backup", "Copia") };
  const toggle = (key, label, count) => check(label, T(plural(count, "endereço", "endereços"), plural(count, "address", "addresses"), plural(count, "dirección", "direcciones")), {
    checked: config[key], disabled: !me.admin,
    onchange: async (e) => {
      const input = e.target;
      try {
        await api("/blocklist/config", "PUT", { ...config, [key]: input.checked });
        config[key] = input.checked;
        toast(T("Salvo.", "Saved.", "Guardado."));
      } catch (err) { input.checked = !input.checked; toast(err.message, true); }
    },
  });
  return [
    head(T("Bloqueios", "Blocking", "Bloqueos"), fw.enabled
      ? T(`${plural(ips.length, "endereço IP barrado", "endereços IP barrados")} no firewall.`, `${plural(ips.length, "IP address", "IP addresses")} stopped at the firewall.`, `${plural(ips.length, "dirección IP bloqueada", "direcciones IP bloqueadas")} en el firewall.`)
      : T("O firewall está inativo.", "The firewall is inactive.", "El firewall está inactivo.")),
    h("div", { class: "stack" },
      !fw.enabled && notice(T("Nada é bloqueado agora.", "Nothing is blocked right now.", "Nada se bloquea ahora."), T("Inicie o Sentinel como administrador e com FIREWALL_ENABLED=true. A lista abaixo volta a valer sozinha.", "Start Sentinel as administrator with FIREWALL_ENABLED=true. The list below applies again by itself.", "Inicia Sentinel como administrador y con FIREWALL_ENABLED=true. La lista de abajo vuelve a aplicarse sola.")),
      fw.enabled && fw.backend === "simulated" && notice(T("Firewall em modo de simulação.", "Firewall in simulation mode.", "Firewall en modo de simulación."), T("Nada é barrado de verdade.", "Nothing is really stopped.", "Nada se detiene de verdad.")),
      panel(T("IPs bloqueados", "Blocked IPs", "IP bloqueadas"),
        me.admin ? form([field(T("Endereço IP", "IP address", "Dirección IP"), h("input", { name: "ip", required: true, placeholder: "203.0.113.10", autocomplete: "off" }))],
          T("Bloquear", "Block", "Bloquear"), async (d) => { await api("/blocklist/ips", "POST", d); await refresh(); }) : h("p", { class: "hint" }, ADMIN_ONLY()),
        table([["IP", "keep"], [T("Motivo", "Reason", "Motivo")], [T("Desde", "Since", "Desde"), "keep"], ["", "act"]],
          ips.map((b) => [h("a", { href: `/honeypot?ip=${encodeURIComponent(b.ip)}` }, b.ip), reason[b.reason] || b.reason, when(b.blocked_at),
            me.admin && confirmButton(T("Desbloquear", "Unblock", "Desbloquear"), T("Confirmar", "Confirm", "Confirmar"), async () => { await api(`/blocklist/ips/${encodeURIComponent(b.ip)}`, "DELETE"); await refresh(); })]),
          empty(T("Nenhum IP bloqueado.", "No blocked IP.", "Ninguna IP bloqueada."), ""))),
      h("div", { class: "split even" },
        panelWith(T("Listas de domínios", "Domain lists", "Listas de dominios"),
          me.admin && button(T("Atualizar listas", "Update lists", "Actualizar listas"), async () => {
            await api("/blocklist/update", "POST");
            toast(T("Atualização iniciada. O resultado aparece no registro.", "Update started. The result shows up in the log.", "Actualización iniciada. El resultado aparece en el registro."));
          }, "quiet small") || [],
          h("p", { class: "hint" }, system && T("Valem para os aparelhos que usam o filtro de DNS deste servidor.", "Applied to devices that use this server's DNS filter.", "Se aplican a los aparatos que usan el filtro de DNS de este servidor.")),
          h("div", {},
            toggle("block_trackers", T("Rastreadores e anúncios", "Trackers and ads", "Rastreadores y anuncios"), lists.trackers),
            toggle("block_malware", T("Vírus e golpes", "Malware and scams", "Virus y estafas"), lists.malware),
            toggle("block_attackers", T("Atacantes", "Attackers", "Atacantes"), lists.attackers))),
        panel(T("Domínios seus", "Your domains", "Tus dominios"),
          me.admin && form([field(T("Domínio", "Domain", "Dominio"), h("input", { name: "domain", required: true, placeholder: "exemplo.com", autocomplete: "off" }))],
            T("Bloquear", "Block", "Bloquear"), async (d) => { await api("/blocklist/domains", "POST", d); await refresh(); }),
          table([[T("Domínio", "Domain", "Dominio")], ["", "act"]], domains.map((d) => [d, me.admin && confirmButton(...remove(), async () => { await api("/blocklist/domains", "DELETE", { domain: d }); await refresh(); })]),
            h("p", { class: "hint" }, T("Nenhum domínio adicionado.", "No domain added.", "Ningún dominio añadido."))))),
      panel(T("Países vigiados", "Watched countries", "Países vigilados"),
        h("p", { class: "hint" }, geo.is_loaded
          ? T("Tráfego destes países gera um alerta crítico. Ele não é barrado.", "Traffic from these countries raises a critical alert. It is not stopped.", "El tráfico de estos países genera una alerta crítica. No se detiene.")
          : T("Falta a base GeoLite2: aponte GEOIP_DB_PATH para ela, senão nenhum país é reconhecido.", "The GeoLite2 database is missing: point GEOIP_DB_PATH to it, otherwise no country is recognised.", "Falta la base GeoLite2: apunta GEOIP_DB_PATH a ella; si no, no se reconoce ningún país.")),
        me.admin && form([field(T("Código do país", "Country code", "Código del país"), h("input", { name: "country_code", required: true, pattern: "[A-Za-z]{2}", maxlength: 2, placeholder: "BR" }), T("Duas letras", "Two letters", "Dos letras"), "short")],
          T("Vigiar", "Watch", "Vigilar"), async (d) => { await api("/firewall/geo/block", "POST", d); await refresh(); }),
        table([[T("País", "Country", "País")], ["", "act"]], geo.blocked_countries.map((c) => [`${country(c)} (${c})`, me.admin && confirmButton(...remove(), async () => { await api(`/firewall/geo/unblock/${c}`, "DELETE"); await refresh(); })]),
          h("p", { class: "hint" }, T("Nenhum país vigiado.", "No country watched.", "Ningún país vigilado."))))),
  ];
}

export async function parental({ me }) {
  const config = await api("/parental/config");
  const categories = [
    ["gambling", T("Apostas", "Gambling", "Apuestas")], ["social", T("Redes sociais", "Social networks", "Redes sociales")],
    ["gaming", T("Jogos", "Games", "Juegos")], ["streaming", T("Vídeo", "Streaming", "Vídeo")],
  ];
  const box = (name, label, checked, help) => check(label, help, { name, checked, disabled: !me.admin });
  return [
    head(T("Controle parental", "Parental control", "Control parental"), T("O que as crianças da casa não devem abrir.", "What the children at home should not open.", "Lo que los niños de la casa no deben abrir.")),
    h("div", { class: "stack" },
      notApplied(T("As escolhas ficam salvas, mas o filtro de DNS ainda não as consulta.", "Your choices are saved, but the DNS filter does not read them yet.", "Tus elecciones se guardan, pero el filtro de DNS aún no las consulta.")),
      panel(T("Preferências", "Preferences", "Preferencias"), !me.admin && h("p", { class: "hint" }, ADMIN_ONLY()), form([
        h("fieldset", {}, box("enabled", T("Usar o controle parental", "Use parental control", "Usar el control parental"), config.enabled),
          box("block_adult_domains", T("Conteúdo adulto", "Adult content", "Contenido adulto"), config.block_adult_domains),
          box("safe_search_engines", T("Busca segura", "Safe search", "Búsqueda segura"), config.safe_search_engines, T("No Google, Bing e YouTube", "On Google, Bing and YouTube", "En Google, Bing y YouTube"))),
        h("fieldset", {}, h("legend", {}, T("Também bloquear", "Also block", "Bloquear también")),
          h("div", {}, categories.map(([id, label]) => box(id, label, config.blocked_categories.includes(id))))),
      ], me.admin && T("Salvar", "Save", "Guardar"), async (d) => {
        await api("/parental/config", "PUT", {
          enabled: "enabled" in d, block_adult_domains: "block_adult_domains" in d, safe_search_engines: "safe_search_engines" in d,
          blocked_categories: categories.map(([id]) => id).filter((id) => id in d),
        });
        toast(T("Salvo.", "Saved.", "Guardado."));
      }, ""))),
  ];
}

const GROUPS = {
  trusted: T("Confiáveis", "Trusted", "De confianza"), kids: T("Crianças", "Kids", "Niños"), guests: T("Visitas", "Guests", "Visitas"),
  iot: T("Casa inteligente", "Smart home", "Hogar inteligente"), default: T("Padrão", "Default", "Predeterminado"),
};
const POLICIES = {
  allow_internet: T("Internet", "Internet", "Internet"), block_trackers: T("Sem rastreadores", "No trackers", "Sin rastreadores"),
  block_malware: T("Sem vírus", "No malware", "Sin virus"), block_adult: T("Sem adulto", "No adult", "Sin adultos"),
};

export async function deviceGroups({ me, refresh }) {
  const [groups, devices] = await Promise.all([api("/device-groups"), api("/devices?limit=500")]);
  const order = Object.keys(GROUPS);
  groups.sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
  const groupOf = new Map(groups.flatMap((g) => g.devices.map((d) => [d.mac_address, g.id])));
  return [
    head(T("Grupos", "Groups", "Grupos"), T("Separe os aparelhos por quem usa e defina o que cada grupo pode.", "Sort devices by who uses them and set what each group may do.", "Separa los aparatos según quién los usa y define qué puede cada grupo.")),
    h("div", { class: "stack" },
      notApplied(T("Grupos e permissões ainda não são aplicados, e voltam ao padrão quando o serviço reinicia.", "Groups and permissions are not enforced yet, and go back to default when the service restarts.", "Los grupos y permisos aún no se aplican, y vuelven al valor inicial al reiniciar el servicio.")),
      panel(T("O que cada grupo pode", "What each group may do", "Qué puede cada grupo"),
        table([[T("Grupo", "Group", "Grupo")], ...Object.values(POLICIES).map((p) => [p])], groups.map((g) => [GROUPS[g.id] || g.name,
          ...Object.entries(POLICIES).map(([key, label]) => h("input", {
            type: "checkbox", checked: g.policies[key], disabled: !me.admin, "aria-label": `${GROUPS[g.id]}: ${label}`,
            onchange: async (e) => {
              g.policies[key] = e.target.checked;
              try { await api("/device-groups/policies", "PUT", [{ id: g.id, policies: g.policies }]); } catch (err) { toast(err.message, true); await refresh(); }
            },
          }))]))),
      panel(T("Aparelhos", "Devices", "Aparatos"),
        table([[T("Aparelho", "Device", "Aparato")], ["IP", "keep"], [T("Grupo", "Group", "Grupo")]],
          devices.map((d) => [[d.hostname || d.manufacturer || T("Sem nome", "Unnamed", "Sin nombre"), h("small", {}, d.mac_address)], d.ip_address || "–",
            select(Object.entries(GROUPS), groupOf.get(d.mac_address) || "default", {
              disabled: !me.admin, "aria-label": T(`Grupo de ${d.mac_address}`, `Group of ${d.mac_address}`, `Grupo de ${d.mac_address}`),
              onchange: async (e) => {
                try { await api("/device-groups", "PUT", [{ id: e.target.value, devices: [d.mac_address] }]); toast(T("Salvo.", "Saved.", "Guardado.")); } catch (err) { toast(err.message, true); await refresh(); }
              },
            })]),
          empty(T("Nenhum dispositivo visto ainda.", "No device seen yet.", "Ningún dispositivo visto todavía."), "")))),
  ];
}

export async function alertRules({ me, refresh }) {
  const rules = await api("/alerts/rules");
  const severities = [["Info", T("Informação", "Info", "Información")], ["Low", T("Baixa", "Low", "Baja")], ["Medium", T("Média", "Medium", "Media")], ["High", T("Alta", "High", "Alta")], ["Critical", T("Crítica", "Critical", "Crítica")]];
  const kinds = [["Threshold", T("Volume de pacotes", "Packet volume", "Volumen de paquetes")], ["Anomaly", T("Comportamento estranho", "Odd behaviour", "Comportamiento extraño")]];
  const kindOf = (r) => kinds.find(([k]) => r.rule_type.startsWith(k))?.[1] || r.rule_type;
  return [
    head(T("Regras de alerta", "Alert rules", "Reglas de alerta"), T("Condições suas para gerar um alerta.", "Your own conditions for raising an alert.", "Condiciones propias para generar una alerta.")),
    h("div", { class: "stack" },
      notApplied(T("As regras são registradas, mas ainda não são avaliadas, e somem quando o serviço reinicia. Os alertas de hoje vêm das armadilhas e dos detectores internos.", "Rules are recorded but not evaluated yet, and disappear when the service restarts. Today's alerts come from the traps and the built-in detectors.", "Las reglas se registran, pero aún no se evalúan, y desaparecen al reiniciar el servicio. Las alertas actuales vienen de las trampas y los detectores internos.")),
      panel(T("Regras", "Rules", "Reglas"),
        me.admin ? form([
          field(T("Nome", "Name", "Nombre"), h("input", { name: "name", required: true, maxlength: 80 })),
          field(T("Quando", "When", "Cuándo"), select(kinds, "Threshold", { name: "rule_type" })),
          field(T("Gravidade", "Severity", "Gravedad"), select(severities, "Medium", { name: "severity" })),
          field(T("Intervalo", "Interval", "Intervalo"), h("input", { name: "cooldown_minutes", type: "number", min: 1, max: 1440, value: 5, required: true }), T("minutos", "minutes", "minutos"), "short"),
        ], T("Criar regra", "Create rule", "Crear regla"), async (d) => {
          await api("/alerts/rules", "POST", { id: "", description: null, enabled: true, condition: "", actions: [], trigger_count: 0, ...d, cooldown_minutes: Number(d.cooldown_minutes) });
          await refresh();
        }) : h("p", { class: "hint" }, ADMIN_ONLY()),
        table([[T("Nome", "Name", "Nombre")], [T("Quando", "When", "Cuándo")], [T("Gravidade", "Severity", "Gravedad"), "keep"], [T("Ligada", "On", "Activa"), "keep"], ["", "act"]],
          rules.map((r) => [r.name, kindOf(r), tag(severities.find(([s]) => s === r.severity)?.[1] || r.severity),
            h("input", { type: "checkbox", checked: r.enabled, disabled: !me.admin, "aria-label": r.name, onchange: async (e) => {
              try { await api(`/alerts/rules/${encodeURIComponent(r.id)}`, "PUT", { ...r, enabled: e.target.checked }); } catch (err) { toast(err.message, true); await refresh(); }
            } }),
            me.admin && confirmButton(...remove(), async () => { await api(`/alerts/rules/${encodeURIComponent(r.id)}`, "DELETE"); await refresh(); })]),
          empty(T("Nenhuma regra criada.", "No rules created.", "Ninguna regla creada."), "")))),
  ];
}

export async function mlBaselines({ me, refresh }) {
  const [baselines, anomalies] = await Promise.all([api("/ml/baselines"), api("/ml/anomalies")]);
  return [
    head(T("Padrões de uso", "Usage patterns", "Patrones de uso"), T("O normal de cada aparelho, para notar quando ele muda.", "What is normal for each device, to notice when it changes.", "Lo normal de cada aparato, para notar cuándo cambia.")),
    h("div", { class: "stack" },
      notApplied(T("O aprendizado ainda não recebe o tráfego, por isso as listas ficam vazias.", "The learning step does not receive traffic yet, so the lists stay empty.", "El aprendizaje aún no recibe el tráfico, por eso las listas quedan vacías.")),
      panel(T("Aparelhos aprendidos", "Learned devices", "Aparatos aprendidos"),
        table([[T("Aparelho", "Device", "Aparato")], [T("Média", "Average", "Promedio"), "num"], [T("Desde", "Since", "Desde"), "num"], ["", "act"]],
          baselines.map((b) => [b.device_id, `${bytes(b.avg_traffic)}/s`, when(b.learned_at), me.admin && confirmButton(T("Esquecer", "Forget", "Olvidar"), T("Confirmar", "Confirm", "Confirmar"), async () => { await api(`/ml/baselines/${encodeURIComponent(b.device_id)}`, "DELETE"); await refresh(); })]),
          empty(T("Nada aprendido ainda.", "Nothing learned yet.", "Nada aprendido todavía."), ""))),
      panel(T("Comportamentos estranhos", "Odd behaviour", "Comportamientos extraños"),
        table([[T("Hora", "Time", "Hora"), "keep"], [T("O que houve", "What happened", "Qué pasó")], [T("Gravidade", "Severity", "Gravedad"), "keep"]],
          anomalies.map((a) => [when(a.detected_at), a.description, tag(a.severity)]), empty(T("Nenhum.", "None.", "Ninguno."), "")))),
  ];
}
