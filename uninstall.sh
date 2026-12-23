#!/usr/bin/env bash
# Remove o pack "Só os monitores" e restaura o AdGuard Home original.
# Login, listas, DNS e dados nunca são apagados.
set -Eeuo pipefail

ENV_DIR="/etc/adguard-monitores"
STATE_FILE="$ENV_DIR/state.env"
SERVICE="adguard-monitores-proxy"
UNIT_FILE="/etc/systemd/system/${SERVICE}.service"
PURGE=0
ASSUME_YES=0

usage() {
  cat <<'EOF'
Uso: sudo ./uninstall.sh [--yes] [--purge]

Remove o proxy dos monitores e volta o painel ao estado original:
no Docker, o container guardado na instalação volta a ser o ativo;
no nativo, o endereço do painel na configuração é restaurado.
--purge apaga também arquivos do pack, estado e backups.
Dados, login e listas do AdGuard Home nunca são apagados.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --yes) ASSUME_YES=1 ;;
    --purge) PURGE=1 ;;
    *) echo "opção desconhecida: $1" >&2; exit 1 ;;
  esac
  shift
done

[ "$(id -u)" = 0 ] || { echo "rode com sudo" >&2; exit 1; }
[ -f "$STATE_FILE" ] || { echo "nenhuma instalação dos monitores encontrada" >&2; exit 1; }
# shellcheck disable=SC1090
. "$STATE_FILE"

if [ "$ASSUME_YES" != 1 ]; then
  printf 'Remover os monitores e restaurar o painel original? [s/N] '
  read -r answer || exit 1
  case "$answer" in s|S|sim|SIM|y|Y|yes) ;; *) echo cancelado; exit 1 ;; esac
fi

systemctl stop "$SERVICE" >/dev/null 2>&1 || true
systemctl disable "$SERVICE" >/dev/null 2>&1 || true
rm -f "$UNIT_FILE"
systemctl daemon-reload

case "${MODE:-}" in
  docker)
    if [ -n "${OLD_CONTAINER_BACKUP:-}" ] \
       && docker inspect "$OLD_CONTAINER_BACKUP" >/dev/null 2>&1; then
      docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
      docker rename "$OLD_CONTAINER_BACKUP" "$CONTAINER"
      docker start "$CONTAINER" >/dev/null
      echo "container original '$CONTAINER' restaurado e iniciado"
    else
      echo "AVISO: container guardado não encontrado; painel segue em 127.0.0.1:${UPSTREAM_PORT:-18088}" >&2
    fi
    ;;
  nativo)
    if [ -n "${BACKUP_DIR:-}" ] && [ -f "$BACKUP_DIR/AdGuardHome.yaml" ] \
       && [ -n "${NATIVE_YAML:-}" ]; then
      cp -a "$BACKUP_DIR/AdGuardHome.yaml" "$NATIVE_YAML"
      [ -n "${NATIVE_UNIT:-}" ] && systemctl restart "$NATIVE_UNIT"
      echo "configuração original restaurada"
    fi
    ;;
  *)
    echo "modo só-proxy: AdGuard não tinha sido alterado, nada a restaurar"
    ;;
esac

if [ "$PURGE" = 1 ]; then
  rm -rf "${INSTALL_DIR:-/opt/adguard-monitores}" "$ENV_DIR" \
         "${BACKUP_DIR:-/nonexistent}"
  echo "arquivos do pack e backups apagados"
else
  rm -rf "$ENV_DIR"
  echo "monitores removidos (arquivos em ${INSTALL_DIR:-/opt/adguard-monitores} e backup em ${BACKUP_DIR:-?} guardados; use --purge para apagar)"
fi
echo "pronto: painel original de volta, dados e login intactos"
