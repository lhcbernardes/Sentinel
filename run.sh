#!/usr/bin/env bash
# Compila e inicia o Sentinel-RS com as opções do arquivo .env.
# Uso: ./run.sh
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -f .env ]; then
    (umask 077 && cp .env.example .env)
    echo "Criei o arquivo .env com os valores padrão."
fi

# Compila como usuário comum; só o programa pronto recebe permissão de administrador.
if [ "$(id -u)" -eq 0 ]; then
    echo "Rode sem sudo: o script pede a senha só na hora de iniciar." >&2
    exit 1
fi
cargo build --release

set -a
# shellcheck disable=SC1091
. ./.env
set +a

echo "Painel: http://localhost:${LISTEN_ADDR##*:}"
echo "A captura, o firewall e as armadilhas precisam de administrador."
exec sudo -E ./target/release/sentinel-rs
