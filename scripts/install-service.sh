#!/usr/bin/env bash
# Instala o Sentinel-RS como serviço do sistema (Linux com systemd).
#   cargo build --release && sudo ./scripts/install-service.sh
# Rodar de novo atualiza o programa e mantém dados e configurações.
# Remover: sudo ./scripts/install-service.sh --remove  (dados e configurações ficam)
set -euo pipefail
cd "$(dirname "$0")/.."

CONF=/etc/sentinel/sentinel.env
UNIT=/etc/systemd/system/sentinel.service
BIN=/usr/local/bin/sentinel-rs
DATA=/var/lib/sentinel

[ "$(id -u)" -eq 0 ] || { echo "Rode com sudo." >&2; exit 1; }

# Apaga só as regras do ufw que este instalador criou (marcadas "sentinel").
clean_ufw() {
    command -v ufw >/dev/null || return 0
    LC_ALL=C ufw show added | sed -n "s/^ufw \(allow .*\) comment 'sentinel'\$/\1/p" |
        while read -r -a rule; do
            ufw delete "${rule[@]}" </dev/null >/dev/null
        done
}

if [ "${1:-}" = "--remove" ]; then
    systemctl disable --now sentinel 2>/dev/null || true
    rm -f "$UNIT" "$BIN"
    clean_ufw
    systemctl daemon-reload
    echo "Serviço removido. Continuam em $DATA e $CONF os seus dados e configurações."
    exit 0
fi

[ -x target/release/sentinel-rs ] || { echo "Compile antes: cargo build --release" >&2; exit 1; }
command -v iptables >/dev/null || { echo "Falta o iptables: apt install iptables" >&2; exit 1; }

read -r IFACE NET < <(ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}' |
    { read -r d; echo "$d $(ip -4 route show dev "$d" scope link | awk '$1 ~ /\// && $1 !~ /^169\.254/ {print $1; exit}')"; })
[ -n "$IFACE" ] || { echo "Não encontrei a rede em uso. Conecte a máquina e rode de novo." >&2; exit 1; }

if [ ! -f "$CONF" ]; then
    install -d -m 700 /etc/sentinel
    (
        umask 077
        sed -e "s|^SENTINEL_JWT_SECRET=.*|SENTINEL_JWT_SECRET=$(openssl rand -hex 32)|" \
            -e "s|^INTERFACE=.*|INTERFACE=$IFACE|" \
            -e "s|^DB_PATH=.*|DB_PATH=$DATA/sentinel.db|" \
            -e "s|^OUI_PATH=.*|OUI_PATH=$DATA/oui.txt|" \
            -e "s|^GEOIP_DB_PATH=.*|GEOIP_DB_PATH=$DATA/GeoLite2-Country.mmdb|" \
            .env.example > "$CONF"
    )
    # A porta 22 fica com o SSH de verdade.
    if ss -Hltn 'sport = :22' | grep -q .; then
        sed -i 's|^HONEYPOT_PORTS=22,|HONEYPOT_PORTS=|' "$CONF"
    fi
fi

install -m 755 target/release/sentinel-rs "$BIN.new"
mv -f "$BIN.new" "$BIN"

cat > "$UNIT" <<UNIT_FILE
[Unit]
Description=Sentinel-RS network monitor
Wants=network-online.target
After=network-online.target ufw.service

[Service]
ExecStart=$BIN
EnvironmentFile=$CONF
WorkingDirectory=$DATA
StateDirectory=sentinel
StateDirectoryMode=0700
Restart=on-failure
RestartSec=5
TimeoutStopSec=15

# Root sem quase nada do root: só captura, firewall e portas baixas.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/run
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
ProtectClock=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_PACKET AF_UNIX
RestrictNamespaces=true
LockPersonality=true
MemoryMax=768M
LimitNOFILE=8192

[Install]
WantedBy=multi-user.target
UNIT_FILE
systemctl daemon-reload
systemctl enable sentinel
systemctl restart sentinel

# O painel pode estar em outra porta ou preso a um endereço só.
LISTEN=$(sed -n 's/^LISTEN_ADDR=//p' "$CONF" | tail -n 1 | tr -d "\"' \r")
LISTEN=${LISTEN:-0.0.0.0:8080}
PORT=${LISTEN##*:}
HOST=${LISTEN%:*}
PANEL=$HOST
case "$HOST" in
    0.0.0.0 | "[::]")
        [ "$HOST" = 0.0.0.0 ] && HOST=127.0.0.1 || HOST="[::1]"
        PANEL=$(ip -4 -o addr show "$IFACE" | awk '{sub("/.*","",$4); print $4; exit}')
        ;;
esac
for _ in $(seq 10); do
    curl -fsS -o /dev/null "http://$HOST:$PORT/api/v1/health" 2>/dev/null && ok=1 && break
    sleep 1
done
if [ -z "${ok:-}" ]; then
    echo "O serviço não respondeu. Veja o motivo com: journalctl -u sentinel -n 40" >&2
    exit 1
fi
# Com o ufw ligado, o painel e as armadilhas precisam de passagem na rede local.
# Só entram as portas que o próprio Sentinel abriu: se um serviço de verdade usa
# a 445 ou a 80, a armadilha não subiu, e liberar a porta exporia o serviço.
clean_ufw
if command -v ufw >/dev/null && LC_ALL=C ufw status | grep -q '^Status: active' && [ -n "$NET" ]; then
    PID=$(systemctl show sentinel -p MainPID --value)
    PORTS=$(ss -Hltnp | awk -v me="pid=$PID," 'index($0, me) && $4 !~ /^(127\.|\[::1\])/ {sub(/.*:/, "", $4); print $4}' | sort -un)
    for port in $PORTS; do
        ufw allow from "$NET" to any port "$port" proto tcp comment sentinel >/dev/null
    done
    echo "ufw: liberei só para $NET as portas do Sentinel:" $PORTS
fi
echo "Pronto. Painel: http://$PANEL:$PORT"
[ -f "$DATA/senha-inicial-admin.txt" ] && echo "Usuário admin, senha em: sudo cat $DATA/senha-inicial-admin.txt"
exit 0
