#!/usr/bin/env bash
# Atualiza só os monitores (proxy) a partir desta pasta do pack.
# O AdGuard Home, o container e as configurações não são tocados.
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -x "$SCRIPT_DIR/install.sh" ]; then
  exec "$SCRIPT_DIR/install.sh" --yes "$@"
fi
# Rodando de dentro de /opt/adguard-monitores: baixa a versão nova.
echo "baixe o pack novo e rode: sudo ./install.sh --yes" >&2
echo "(a instalação existente é detectada e só os monitores são trocados)" >&2
exit 1
