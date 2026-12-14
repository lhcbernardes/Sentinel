import {
  T, LANGS, lang, setLang, h, api, num, when, bytes, duration, toast, head, panel, panelWith, tag, empty, table, facts,
  field, check, select, button, confirmButton, form, busy, ADMIN_ONLY,
} from "./core.js";

const saved = () => toast(T("Salvo.", "Saved.", "Guardado."));
const PASSWORD_RULE = () => T("Mínimo de 8 caracteres, com maiúscula, número e símbolo.", "At least 8 characters, with an uppercase letter, a number and a symbol.", "Mínimo de 8 caracteres, con mayúscula, número y símbolo.");
const ROLES = [["viewer", T("Só consulta", "View only", "Solo consulta")], ["admin", T("Administrador", "Administrator", "Administrador")]];

export async function notifications({ me, refresh }) {
  const c = await api("/notifications/config");
  const off = !me.admin;
  const text = (name, value, props = {}) => h("input", { name, value, disabled: off, autocomplete: "off", ...props });
  const secret = (name, value) => text(name, value, { type: "password", autocomplete: "new-password", onfocus: (e) => e.target.select() });
  const channel = (id, title, on, ...fields) => h("fieldset", {},
    check(h("b", {}, title), null, { name: id, checked: on, disabled: off }), h("div", { class: "form" }, fields));
  const severities = [["Info", T("Tudo", "Everything", "Todo")], ["Warning", T("Atenção ou pior", "Warning or worse", "Atención o peor")], ["Critical", T("Só críticos", "Critical only", "Solo críticas")]];
  return [
    head(T("Notificações", "Notifications", "Notificaciones"), T("Para onde o Sentinel avisa quando algo acontece.", "Where Sentinel warns you when something happens.", "Dónde avisa Sentinel cuando algo ocurre.")),
    h("div", { class: "stack" },
      panelWith(T("Canais e avisos", "Channels and warnings", "Canales y avisos"),
        me.admin && button(T("Enviar teste", "Send test", "Enviar prueba"), async () => {
          await api("/notifications/test/all", "POST");
          toast(T("Teste enviado aos canais ligados.", "Test sent to the channels that are on.", "Prueba enviada a los canales activos."));
        }, "quiet small") || [],
        off && h("p", { class: "hint" }, ADMIN_ONLY()),
        form([
          channel("telegram", "Telegram", c.telegram.enabled,
            field(T("Token do robô", "Bot token", "Token del bot"), secret("bot_token", c.telegram.bot_token)),
            field(T("Chat", "Chat", "Chat"), text("chat_id", c.telegram.chat_id))),
          channel("slack", "Slack", c.slack.enabled, field(T("Endereço do webhook", "Webhook address", "Dirección del webhook"), secret("slack_url", c.slack.webhook_url))),
          channel("webhook", T("Discord ou outro webhook", "Discord or another webhook", "Discord u otro webhook"), c.webhook.enabled,
            field(T("Endereço do webhook", "Webhook address", "Dirección del webhook"), secret("webhook_url", c.webhook.url))),
          h("fieldset", {}, h("legend", {}, T("Avisar sobre", "Warn about", "Avisar sobre")),
            h("div", {},
              check(T("Dispositivo novo na rede", "New device on the network", "Dispositivo nuevo en la red"), null, { name: "notify_new_device", checked: c.notify_new_device, disabled: off }),
              check(T("Varredura de portas", "Port scan", "Escaneo de puertos"), null, { name: "notify_portscan", checked: c.notify_portscan, disabled: off }),
              check(T("Sempre avisar o que for crítico", "Always warn about critical events", "Avisar siempre de lo crítico"), null, { name: "notify_critical", checked: c.notify_critical, disabled: off }),
              field(T("Gravidade mínima", "Minimum severity", "Gravedad mínima"), select(severities, c.min_severity, { name: "min_severity", disabled: off })))),
        ], me.admin && T("Salvar", "Save", "Guardar"), async (d) => {
          await api("/notifications/config", "PUT", {
            ...c,
            telegram: { enabled: "telegram" in d, bot_token: d.bot_token, chat_id: d.chat_id },
            slack: { enabled: "slack" in d, webhook_url: d.slack_url },
            webhook: { enabled: "webhook" in d, url: d.webhook_url },
            min_severity: d.min_severity,
            notify_new_device: "notify_new_device" in d, notify_portscan: "notify_portscan" in d, notify_critical: "notify_critical" in d,
          });
          saved();
          await refresh();
        }, "")),
      h("p", { class: "hint" }, T("Envio por e-mail ainda não está disponível. Avisos repetidos do mesmo endereço saem uma vez a cada 5 minutos.", "Sending by e-mail is not available yet. Repeated warnings about the same address go out once every 5 minutes.", "El envío por correo aún no está disponible. Los avisos repetidos de la misma dirección salen una vez cada 5 minutos."))),
  ];
}

export async function users({ me, refresh }) {
  const list = (await api("/users")).sort((a, b) => a.username.localeCompare(b.username));
  const path = (u) => `/users/${encodeURIComponent(u.username)}`;
  const others = list.filter((u) => u.username !== me.username);
  return [
    head(T("Usuários", "Users", "Usuarios"), T("Administradores mudam tudo. Quem só consulta não altera nada.", "Administrators change everything. Viewers change nothing.", "Los administradores cambian todo. Quien solo consulta no cambia nada.")),
    h("div", { class: "stack" },
      panel(T("Quem tem acesso", "Who has access", "Quién tiene acceso"),
        table([[T("Usuário", "User", "Usuario")], [T("Papel", "Role", "Rol")], [T("Criado", "Created", "Creado"), "keep"], ["", "act"]],
          list.map((u) => {
            const self = u.username === me.username;
            return [[u.username, self && h("small", {}, T("você", "you", "tú"))].filter(Boolean),
              self || !me.admin ? ROLES.find(([r]) => r === u.role)[1] : select(ROLES, u.role, {
                "aria-label": T(`Papel de ${u.username}`, `Role of ${u.username}`, `Rol de ${u.username}`),
                onchange: async (e) => { try { await api(path(u), "PUT", { role: e.target.value }); saved(); } catch (err) { toast(err.message, true); await refresh(); } },
              }),
              when(u.created_at * 1000),
              me.admin && !self && confirmButton(T("Remover", "Remove", "Quitar"), T("Confirmar", "Confirm", "Confirmar"), async () => { await api(path(u), "DELETE"); await refresh(); })];
          }))),
      me.admin && h("div", { class: "split even" },
        panel(T("Adicionar pessoa", "Add a person", "Añadir persona"), form([
          field(T("Usuário", "User", "Usuario"), h("input", { name: "username", required: true, minlength: 3, maxlength: 32, autocomplete: "off" })),
          field(T("Papel", "Role", "Rol"), select(ROLES, "viewer", { name: "role" })),
          field(T("Senha", "Password", "Contraseña"), h("input", { name: "password", type: "password", required: true, minlength: 8, autocomplete: "new-password" }), PASSWORD_RULE()),
        ], T("Adicionar", "Add", "Añadir"), async (d) => { await api("/users", "POST", d); await refresh(); })),
        others.length > 0 && panel(T("Trocar a senha de alguém", "Change someone's password", "Cambiar la contraseña de alguien"), form([
          field(T("Usuário", "User", "Usuario"), select(others.map((u) => [u.username, u.username]), others[0].username, { name: "username" })),
          field(T("Senha nova", "New password", "Contraseña nueva"), h("input", { name: "new_password", type: "password", required: true, minlength: 8, autocomplete: "new-password" }), PASSWORD_RULE()),
        ], T("Trocar senha", "Change password", "Cambiar contraseña"), async (d, el) => { await api(`${path(d)}/password`, "PUT", { new_password: d.new_password }); saved(); el.reset(); })))),
  ];
}

export async function backups({ me, refresh }) {
  const [list, config] = await Promise.all([api("/backups"), api("/backups/config")]);
  const restored = ({ refused }) => toast(refused
    ? T(`Restaurado. ${refused} itens foram recusados.`, `Restored. ${refused} items were refused.`, `Restaurado. ${refused} elementos fueron rechazados.`)
    : T("Restaurado.", "Restored.", "Restaurado."));
  const upload = h("input", {
    type: "file", accept: "application/json,.json", "aria-label": T("Restaurar de um arquivo", "Restore from a file", "Restaurar desde un archivo"),
    onchange: (e) => busy(e.target, async () => {
      const file = e.target.files[0];
      if (!file) return;
      let data;
      try { data = JSON.parse(await file.text()); } catch { throw new Error(T("Este arquivo não é um backup do Sentinel.", "This file is not a Sentinel backup.", "Este archivo no es una copia de Sentinel.")); } finally { e.target.value = ""; }
      restored(await api("/backups/restore", "POST", data));
    }),
  });
  return [
    head(T("Backups", "Backups", "Copias de seguridad"), T("Guarda IPs bloqueados, IPs confiáveis, domínios seus e estas preferências. Usuários e senhas ficam de fora.", "Stores blocked IPs, trusted addresses, your domains and these preferences. Users and passwords are left out.", "Guarda IP bloqueadas, IP de confianza, tus dominios y estas preferencias. Usuarios y contraseñas quedan fuera.")),
    h("div", { class: "stack" },
      panelWith(T("Cópias", "Copies", "Copias"), me.admin ? [
        button(T("Criar agora", "Create now", "Crear ahora"), async () => { await api("/backups", "POST"); await refresh(); }),
        h("span", { class: "btn quiet file" }, T("Restaurar de um arquivo", "Restore from a file", "Restaurar desde un archivo"), upload),
      ] : [],
        table([[T("Criado", "Created", "Creado"), "keep"], [T("Arquivo", "File", "Archivo")], [T("Tamanho", "Size", "Tamaño"), "num"], ["", "act"]],
          list.map((b) => [when(b.created_at), b.name, bytes(b.size), me.admin && h("div", { class: "row" },
            h("a", { class: "btn quiet small", href: `/api/v1/backups/${encodeURIComponent(b.id)}`, download: b.name }, T("Baixar", "Download", "Descargar")),
            confirmButton(T("Restaurar", "Restore", "Restaurar"), T("Confirmar", "Confirm", "Confirmar"), async () => restored(await api(`/backups/${encodeURIComponent(b.id)}/restore`, "POST"))),
            confirmButton(T("Apagar", "Delete", "Borrar"), T("Confirmar", "Confirm", "Confirmar"), async () => { await api(`/backups/${encodeURIComponent(b.id)}`, "DELETE"); await refresh(); }))]),
          empty(T("Nenhuma cópia ainda.", "No copies yet.", "Aún no hay copias."), ""))),
      me.admin && panel(T("Cópia automática", "Automatic copy", "Copia automática"), form([
        check(T("Fazer sozinho", "Run by itself", "Hacerla sola"), null, { name: "auto_backup", checked: config.auto_backup }),
        field(T("A cada", "Every", "Cada"), h("input", { name: "backup_interval_hours", type: "number", min: 1, max: 8760, required: true, value: config.backup_interval_hours }), T("horas", "hours", "horas"), "short"),
        field(T("Manter", "Keep", "Conservar"), h("input", { name: "max_backups", type: "number", min: 1, max: 365, required: true, value: config.max_backups }), T("cópias", "copies", "copias"), "short"),
      ], T("Salvar", "Save", "Guardar"), async (d) => {
        await api("/backups/config", "PUT", { ...config, auto_backup: "auto_backup" in d, backup_interval_hours: Number(d.backup_interval_hours), max_backups: Number(d.max_backups) });
        saved();
      }))),
  ];
}

export async function logs({ refresh }) {
  const list = await api("/logs");
  const levels = { debug: ["Debug", ""], info: [T("Informação", "Info", "Información"), ""], warn: [T("Atenção", "Warning", "Atención"), ""], error: [T("Erro", "Error", "Error"), "hot"] };
  const body = h("div");
  let text = "", level = "";
  const draw = () => body.replaceChildren(table(
    [[T("Hora", "Time", "Hora"), "keep"], [T("Nível", "Level", "Nivel"), "keep"], [T("Área", "Area", "Área"), "keep"], [T("O que houve", "What happened", "Qué pasó")]],
    list.filter((l) => (!level || l.level === level) && `${l.message} ${l.source}`.toLowerCase().includes(text)).slice(0, 300).map((l) => [when(l.timestamp, true), tag(...levels[l.level]), l.source, l.message]),
    empty(T("Nada registrado.", "Nothing recorded.", "Nada registrado."), T("O registro recomeça quando o serviço reinicia.", "The log starts over when the service restarts.", "El registro empieza de nuevo al reiniciar el servicio."))));
  draw();
  const label = T("Buscar no registro", "Search the log", "Buscar en el registro");
  return [
    head(T("Registro", "Log", "Registro"), T("Entradas no painel, bloqueios e mudanças feitas por cada pessoa.", "Sign-ins, blocks and changes made by each person.", "Accesos, bloqueos y cambios hechos por cada persona.")),
    panelWith(T("Mais recentes", "Most recent", "Más recientes"), [
      h("input", { type: "search", placeholder: label, "aria-label": label, oninput: (e) => { text = e.target.value.toLowerCase(); draw(); } }),
      select([["", T("Todos os níveis", "All levels", "Todos los niveles")], ...Object.entries(levels).map(([k, [v]]) => [k, v])], "", { "aria-label": T("Nível", "Level", "Nivel"), onchange: (e) => { level = e.target.value; draw(); } }),
      button(T("Atualizar", "Refresh", "Actualizar"), refresh, "quiet"),
    ], body),
  ];
}

export async function settings({ me }) {
  const [status, system] = await Promise.all([api("/status"), api("/system")]);
  const yes = (on) => on ? T("Ligado", "On", "Activo") : T("Desligado", "Off", "Apagado");
  return [
    head(T("Configurações", "Settings", "Configuración"), T(`Sentinel-RS ${status.version}, no ar há ${duration(system.uptime_seconds)}.`, `Sentinel-RS ${status.version}, running for ${duration(system.uptime_seconds)}.`, `Sentinel-RS ${status.version}, activo desde hace ${duration(system.uptime_seconds)}.`)),
    h("div", { class: "split even" },
      panel(T("Sua senha", "Your password", "Tu contraseña"), form([
        field(T("Senha atual", "Current password", "Contraseña actual"), h("input", { name: "old_password", type: "password", required: true, autocomplete: "current-password" })),
        field(T("Senha nova", "New password", "Contraseña nueva"), h("input", { name: "new_password", type: "password", required: true, minlength: 8, autocomplete: "new-password" }), PASSWORD_RULE()),
      ], T("Trocar senha", "Change password", "Cambiar contraseña"), async (d) => {
        await api(`/users/${encodeURIComponent(me.username)}/password`, "PUT", d);
        location.href = "/login";
      }), h("p", { class: "hint" }, T("Ao trocar, você sai de todos os aparelhos e entra de novo.", "Changing it signs you out everywhere, then you sign in again.", "Al cambiarla, sales de todos los aparatos y entras de nuevo."))),
      panel(T("Idioma", "Language", "Idioma"), select(Object.entries(LANGS), lang, { "aria-label": T("Idioma", "Language", "Idioma"), onchange: (e) => setLang(e.target.value) }))),
    h("div", { class: "stack" },
      h("section", { class: "panel section-gap" }, h("h2", {}, T("Este servidor", "This server", "Este servidor")), facts([
        [T("Filtro de DNS", "DNS filter", "Filtro de DNS"), yes(status.dns_enabled)],
        ["Firewall", system.firewall.backend === "simulated" ? T("Simulado", "Simulated", "Simulado") : yes(system.firewall.enabled)],
        [T("Base de países", "Country database", "Base de países"), yes(system.geoip_loaded)],
        [T("Banco de dados", "Database", "Base de datos"), bytes(system.database.db_size_bytes)],
        [T("Pacotes guardados", "Stored packets", "Paquetes guardados"), num(system.database.packet_count)],
      ]), h("p", { class: "hint" }, T("Estes itens são definidos no arquivo .env e valem depois de reiniciar o serviço.", "These are set in the .env file and take effect after restarting the service.", "Estos elementos se definen en el archivo .env y se aplican al reiniciar el servicio.")))),
  ];
}
