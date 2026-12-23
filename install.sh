#!/usr/bin/env bash
# AdGuard Home — pack complementar "Só os monitores" (não oficial)
# Adiciona os gráficos de Processador (+temperatura), Memória RAM e
# banda entrada/saída de cada DNS a um AdGuard Home OFICIAL já
# instalado, sem reinstalar e sem apagar login, listas ou DNS.
# Crédito: ideia, requisitos e teste real de CavaloBranco3, junto com
# Muse (assistente de IA), que ajudou a escrever o código.
# Não afiliado à AdGuard. Nenhum binário do AdGuard é redistribuído.
set -Eeuo pipefail

VERSION="1.0.0"
PACK_REPO_URL="https://github.com/CavaloBranco3/adguard-home-monitores-pack"
DEFAULT_PACK_URL="${AGHM_PACK_URL:-$PACK_REPO_URL/archive/refs/heads/main.zip}"

INSTALL_DIR="/opt/adguard-monitores"
ENV_DIR="/etc/adguard-monitores"
STATE_FILE="$ENV_DIR/state.env"
SERVICE="adguard-monitores-proxy"
UNIT_FILE="/etc/systemd/system/${SERVICE}.service"
BACKUP_ROOT="/var/backups/adguard-monitores"

CONTAINER=""            # vazio = detectar
PANEL_URL=""            # modo só-proxy: painel existente host:porta
LISTEN_IP=""            # vazio = primeiro IP de DNS detectado / 0.0.0.0
LISTEN_PORT=8088
UPSTREAM_PORT=18088
WEB_CONTAINER_PORT=""   # porta web dentro do container (se ambígua)
ASSUME_YES=0
DRY_RUN=0
PROXY_ONLY=0            # não mexe no AdGuard; painel original continua
PACK_URL="$DEFAULT_PACK_URL"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE=""                 # docker | nativo | proxy-only
BACKUP_DIR=""
CHANGES_STARTED=0
OLD_CONTAINER_BACKUP=""
NATIVE_YAML=""
NATIVE_UNIT=""
NATIVE_OLD_ADDRESS=""

log()  { printf '[monitores] %s\n' "$*"; }
warn() { printf '[monitores] AVISO: %s\n' "$*" >&2; }
die()  { printf '[monitores] ERRO: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
AdGuard Home — pack complementar "Só os monitores" (não oficial)

Adiciona gráficos de Processador (+temperatura), Memória RAM e banda
entrada/saída de cada DNS (atualizando de 1 em 1 segundo) a um
AdGuard Home oficial JÁ instalado. Não reinstala o AdGuard e não
apaga login, listas nem configurações de DNS.

Uso: sudo ./install.sh [opções]

Opções:
  --help                   Mostra esta ajuda
  --dry-run                Só detecta e mostra o plano; não altera nada
  --yes                    Não pergunta nada (modo não-interativo)
  --container NOME         Container do AdGuard Home (padrão: detectar)
  --panel-url URL          Painel existente (ex.: http://192.168.1.2:80);
                           modo só-proxy, sem mexer no AdGuard
  --proxy-only             Não move o painel real para localhost
                           (o painel original continua acessível)
  --listen-ip IP           IP do painel com monitores (padrão: detectar)
  --listen-port N          Porta do painel com monitores (padrão: 8088)
  --upstream-port N        Porta local do painel real (padrão: 18088)
  --web-container-port N   Porta web dentro do container, se ambígua
  --install-dir DIR        Pasta de instalação (padrão: /opt/adguard-monitores)
  --pack-url URL           URL do zip do pack (script avulso sem a pasta)

Exemplos:
  sudo ./install.sh
  sudo ./install.sh --yes
  sudo ./install.sh --container adguardhome --listen-port 8088
  ./install.sh --dry-run

Como funciona: backup antes de qualquer troca; no Docker o container
é recriado igual (mesma imagem, volumes, rede e portas de DNS), só o
painel web passa a escutar em 127.0.0.1 e o proxy dos monitores fica
na frente. O container original fica guardado (parado) para voltar
atrás com ./uninstall.sh. Reinstalar/atualizar preserva tudo.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --dry-run) DRY_RUN=1 ;;
    --yes) ASSUME_YES=1 ;;
    --proxy-only) PROXY_ONLY=1 ;;
    --container) CONTAINER="${2:?}"; shift ;;
    --panel-url) PANEL_URL="${2:?}"; shift ;;
    --listen-ip) LISTEN_IP="${2:?}"; shift ;;
    --listen-port) LISTEN_PORT="${2:?}"; shift ;;
    --upstream-port) UPSTREAM_PORT="${2:?}"; shift ;;
    --web-container-port) WEB_CONTAINER_PORT="${2:?}"; shift ;;
    --install-dir) INSTALL_DIR="${2:?}"; shift ;;
    --pack-url) PACK_URL="${2:?}"; shift ;;
    *) die "opção desconhecida: $1 (use --help)" ;;
  esac
  shift
done

confirm() {
  [ "$ASSUME_YES" = 1 ] && return 0
  local answer
  printf '%s [s/N] ' "$1"
  read -r answer || return 1
  case "$answer" in s|S|sim|SIM|y|Y|yes) return 0 ;; *) return 1 ;; esac
}

http_ok() {  # url -> 0 se responde HTTP (qualquer código < 500)
  python3 - "$1" <<'PYEOF'
import sys, urllib.request, urllib.error
try:
    with urllib.request.urlopen(sys.argv[1], timeout=5) as r:
        sys.exit(0 if r.status < 500 else 1)
except urllib.error.HTTPError as e:
    sys.exit(0 if e.code < 500 else 1)
except Exception:
    sys.exit(1)
PYEOF
}

wait_http() {  # url tentativas
  local i
  for i in $(seq 1 "${2:-30}"); do
    http_ok "$1" && return 0
    sleep 1
  done
  return 1
}

port_free() {  # ip porta
  python3 - "$1" "$2" <<'PYEOF'
import socket, sys
s = socket.socket()
try:
    s.bind((sys.argv[1], int(sys.argv[2])))
except OSError:
    sys.exit(1)
finally:
    s.close()
PYEOF
}

# ---------- arquivos do pack (local ou baixado) ----------
ensure_pack_files() {
  if [ -f "$SCRIPT_DIR/proxy/monitores_proxy.py" ]; then
    PACK_DIR="$SCRIPT_DIR"
    return
  fi
  log "arquivos do pack não estão ao lado do script; baixando de $PACK_URL"
  local tmp
  tmp="$(mktemp -d)"
  if command -v curl >/dev/null; then
    curl -fsSL "$PACK_URL" -o "$tmp/pack.zip" \
      || die "não consegui baixar o pack (o repositório já foi publicado? use --pack-url)"
  elif command -v wget >/dev/null; then
    wget -q "$PACK_URL" -O "$tmp/pack.zip" \
      || die "não consegui baixar o pack (use --pack-url)"
  else
    die "instale curl ou wget, ou baixe o zip do pack e rode o install.sh de dentro dele"
  fi
  python3 - "$tmp/pack.zip" "$tmp" <<'PYEOF'
import sys, zipfile
zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])
PYEOF
  PACK_DIR="$(find "$tmp" -maxdepth 2 -name install.sh -printf '%h\n' | head -1)"
  [ -n "$PACK_DIR" ] && [ -f "$PACK_DIR/proxy/monitores_proxy.py" ] \
    || die "zip baixado não parece ser o pack dos monitores"
}

# ---------- detecção ----------
detect_docker_container() {
  command -v docker >/dev/null || return 1
  docker info >/dev/null 2>&1 || return 1
  if [ -n "$CONTAINER" ]; then
    docker inspect "$CONTAINER" >/dev/null 2>&1 \
      || die "container '$CONTAINER' não encontrado"
    echo "$CONTAINER"
    return 0
  fi
  local found
  found="$(docker ps -a --format '{{.Names}}\t{{.Image}}' \
    | awk -F'\t' '$2 ~ /adguard\/adguardhome/ {print $1}')"
  local count
  count="$(printf '%s\n' "$found" | grep -c . || true)"
  if [ "$count" = 1 ]; then
    echo "$found"
    return 0
  fi
  if [ "$count" -gt 1 ]; then
    warn "mais de um container do AdGuard Home encontrado:"
    printf '%s\n' "$found" >&2
    die "escolha com --container NOME"
  fi
  return 1
}

detect_native() {
  # Processo AdGuardHome rodando fora do Docker?
  local pid
  pid="$(pgrep -x AdGuardHome | head -1 || true)"
  [ -n "$pid" ] || return 1
  NATIVE_PID="$pid"
  # Unidade systemd dona do processo, se houver.
  NATIVE_UNIT="$(ps -o unit= -p "$pid" 2>/dev/null | tr -d ' ' || true)"
  [ "$NATIVE_UNIT" = "-" ] && NATIVE_UNIT=""
  # Configuração em locais comuns.
  local candidate
  for candidate in /opt/AdGuardHome/AdGuardHome.yaml \
                   /opt/adguardhome/conf/AdGuardHome.yaml \
                   /etc/adguardhome/AdGuardHome.yaml \
                   "$HOME/AdGuardHome/AdGuardHome.yaml"; do
    if [ -f "$candidate" ]; then NATIVE_YAML="$candidate"; break; fi
  done
  return 0
}

plan_docker() {
  local inspect_file="$1"
  docker inspect "$CONTAINER" > "$inspect_file"
  python3 "$PACK_DIR/scripts/docker_plan.py" \
    "$CONTAINER" "$UPSTREAM_PORT" "$WEB_CONTAINER_PORT" \
    < "$inspect_file" > "$BACKUP_DIR/plan.json"
  python3 - "$BACKUP_DIR/plan.json" <<'PYEOF' > "$BACKUP_DIR/plan.env"
import json, shlex, sys
plan = json.load(open(sys.argv[1]))
print(f"WEB_PORT={plan['web_container_port']}")
print("WEB_CANDIDATES=" + shlex.quote(
    ",".join(str(p) for p in plan["web_candidates"])))
print("NETWORK_MODE=" + shlex.quote(plan["network_mode"]))
print("UNSUPPORTED=" + shlex.quote(",".join(plan["unsupported"])))
for w in plan["warnings"]:
    print("AVISO=" + shlex.quote(w))
PYEOF
  # shellcheck disable=SC1091
  . "$BACKUP_DIR/plan.env"
}

rollback() {
  warn "algo falhou; voltando atrás..."
  systemctl stop "$SERVICE" >/dev/null 2>&1 || true
  if [ "$MODE" = docker ] && [ -n "$OLD_CONTAINER_BACKUP" ]; then
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    docker rename "$OLD_CONTAINER_BACKUP" "$CONTAINER" >/dev/null 2>&1 || true
    docker start "$CONTAINER" >/dev/null 2>&1 || true
    log "container original restaurado e iniciado"
  fi
  if [ "$MODE" = nativo ] && [ -n "$NATIVE_YAML" ] \
     && [ -f "$BACKUP_DIR/AdGuardHome.yaml" ]; then
    cp -a "$BACKUP_DIR/AdGuardHome.yaml" "$NATIVE_YAML"
    [ -n "$NATIVE_UNIT" ] && systemctl restart "$NATIVE_UNIT" || true
    log "configuração original restaurada"
  fi
  warn "backup guardado em $BACKUP_DIR"
}

on_error() {
  local code=$?
  if [ "$CHANGES_STARTED" = 1 ]; then rollback; fi
  exit "$code"
}
trap on_error ERR

install_proxy_files() {
  mkdir -p "$INSTALL_DIR/proxy" "$INSTALL_DIR/scripts" "$ENV_DIR" \
           "$INSTALL_DIR/state"
  cp "$PACK_DIR/proxy/monitores_proxy.py" "$PACK_DIR/proxy/dns_discovery.py" \
     "$PACK_DIR/proxy/detect_dns_addresses.py" "$INSTALL_DIR/proxy/"
  cp "$PACK_DIR/scripts/docker_plan.py" \
     "$PACK_DIR/scripts/set_http_address.py" "$INSTALL_DIR/scripts/"
  cp "$PACK_DIR/uninstall.sh" "$PACK_DIR/update.sh" "$INSTALL_DIR/" 2>/dev/null || true
  chmod +x "$INSTALL_DIR/uninstall.sh" "$INSTALL_DIR/update.sh" 2>/dev/null || true
}

write_env_and_unit() {
  local upstream_ip="$1"
  {
    echo "# Gerado pelo pack Só os monitores em $(date -Is)"
    echo "AGH_PROXY_LISTEN_IP=$LISTEN_IP"
    echo "AGH_PROXY_LISTEN_PORT=$LISTEN_PORT"
    echo "AGH_UPSTREAM_IP=$upstream_ip"
    echo "AGH_UPSTREAM_PORT=$UPSTREAM_PORT"
    [ -n "$CONTAINER" ] && echo "AGH_CONTAINER=$CONTAINER"
    [ -n "$NATIVE_YAML" ] && echo "ADGUARD_CONFIG=$NATIVE_YAML"
    echo "AGH_CARD_SIZES_FILE=$INSTALL_DIR/state/card-sizes.json"
    echo "AGH_HISTORY_FILE=$INSTALL_DIR/state/history-metrics.json"
  } > "$ENV_DIR/proxy.env"
  sed -e "s|@INSTALL_DIR@|$INSTALL_DIR|g" -e "s|@ENV_DIR@|$ENV_DIR|g" \
    "$PACK_DIR/systemd/adguard-monitores-proxy.service.in" > "$UNIT_FILE"
  systemctl daemon-reload
  systemctl enable "$SERVICE" >/dev/null
}

save_state() {
  {
    echo "MODE=$MODE"
    echo "CONTAINER=$CONTAINER"
    echo "OLD_CONTAINER_BACKUP=$OLD_CONTAINER_BACKUP"
    echo "NATIVE_YAML=$NATIVE_YAML"
    echo "NATIVE_UNIT=$NATIVE_UNIT"
    echo "NATIVE_OLD_ADDRESS=$NATIVE_OLD_ADDRESS"
    echo "LISTEN_IP=$LISTEN_IP"
    echo "LISTEN_PORT=$LISTEN_PORT"
    echo "UPSTREAM_PORT=$UPSTREAM_PORT"
    echo "INSTALL_DIR=$INSTALL_DIR"
    echo "BACKUP_DIR=$BACKUP_DIR"
    echo "VERSION=$VERSION"
  } > "$STATE_FILE"
  chmod 600 "$STATE_FILE"
}

main() {
  [ "$(uname -s)" = Linux ] || die "este pack é para Linux"
  command -v python3 >/dev/null || die "python3 não encontrado"
  ensure_pack_files

  # Atualização de instalação existente: só troca os arquivos do proxy.
  if [ -f "$STATE_FILE" ] && [ "$DRY_RUN" = 0 ]; then
    log "instalação existente detectada; atualizando só os monitores"
    [ "$(id -u)" = 0 ] || die "rode com sudo"
    install_proxy_files
    systemctl restart "$SERVICE"
    log "monitores atualizados (AdGuard não foi tocado)"
    return
  fi

  if [ "$DRY_RUN" = 1 ]; then
    BACKUP_DIR="$(mktemp -d)"
  else
    BACKUP_DIR="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)"
  fi
  local upstream_ip="127.0.0.1"

  if [ -n "$PANEL_URL" ]; then
    MODE="proxy-only"
    upstream_ip="$(python3 - "$PANEL_URL" <<'PYEOF'
import sys
from urllib.parse import urlparse
u = urlparse(sys.argv[1] if "://" in sys.argv[1] else "http://" + sys.argv[1])
print(u.hostname or "127.0.0.1")
print(u.port or 80)
PYEOF
)"
    UPSTREAM_PORT="$(printf '%s\n' "$upstream_ip" | tail -1)"
    upstream_ip="$(printf '%s\n' "$upstream_ip" | head -1)"
    log "modo só-proxy: painel existente em $upstream_ip:$UPSTREAM_PORT"
  elif CONTAINER="$(detect_docker_container)"; then
    MODE="docker"
    log "AdGuard Home em Docker detectado: container '$CONTAINER'"
  elif detect_native; then
    MODE="nativo"
    log "AdGuard Home nativo detectado (PID $NATIVE_PID${NATIVE_UNIT:+, unidade $NATIVE_UNIT})"
  else
    die "não achei um AdGuard Home instalado (Docker ou nativo). Instale o oficial primeiro, ou use --panel-url http://IP:PORTA"
  fi

  if [ "$MODE" = docker ] && [ "$PROXY_ONLY" = 0 ]; then
    mkdir -p "$BACKUP_DIR"
    plan_docker "$BACKUP_DIR/docker-inspect.json"
    if [ "$NETWORK_MODE" = host ]; then
      warn "container em rede host: não dá para mover o painel para localhost sem editar a configuração; usando modo só-proxy"
      MODE="proxy-only"
      PROXY_ONLY=1
    elif [ "$WEB_PORT" = 0 ]; then
      die "container não publica porta web; informe --web-container-port ou --panel-url"
    elif [ "$WEB_PORT" = -1 ]; then
      die "mais de uma porta web candidata ($WEB_CANDIDATES); escolha com --web-container-port N"
    elif [ -n "$UNSUPPORTED" ]; then
      die "container usa recurso que não copio com segurança ($UNSUPPORTED); use --proxy-only ou --panel-url"
    fi
  fi
  if [ "$MODE" = docker ] && [ "$PROXY_ONLY" = 1 ]; then
    # Painel original continua onde está; proxy aponta para ele.
    mkdir -p "$BACKUP_DIR"
    [ -f "$BACKUP_DIR/plan.json" ] || plan_docker "$BACKUP_DIR/docker-inspect.json"
    [ "$WEB_PORT" -gt 0 ] 2>/dev/null \
      || die "não identifiquei a porta web do container; use --panel-url"
    UPSTREAM_PORT="$(docker port "$CONTAINER" "$WEB_PORT/tcp" | head -1 | sed 's/.*://')"
    [ -n "$UPSTREAM_PORT" ] || die "porta web do container não publicada; use --panel-url"
    MODE="proxy-only"
    log "modo só-proxy: painel original em 127.0.0.1:$UPSTREAM_PORT (continua acessível)"
  fi
  if [ "$MODE" = nativo ]; then
    if [ -z "$NATIVE_YAML" ] || [ -z "$NATIVE_UNIT" ] || [ "$PROXY_ONLY" = 1 ]; then
      warn "modo só-proxy (painel original continua acessível)"
      MODE="proxy-only"
      if [ -n "$NATIVE_YAML" ]; then
        local addr
        addr="$(python3 "$PACK_DIR/scripts/set_http_address.py" "$NATIVE_YAML")"
        UPSTREAM_PORT="${addr##*:}"
        case "$UPSTREAM_PORT" in ''|*[!0-9]*) UPSTREAM_PORT=80 ;; esac
      else
        die "não achei a configuração; informe --panel-url http://127.0.0.1:PORTA do painel atual"
      fi
    fi
  fi

  # IP de escuta do painel com monitores.
  if [ -z "$LISTEN_IP" ]; then
    LISTEN_IP="$(python3 "$PACK_DIR/proxy/detect_dns_addresses.py" 2>/dev/null \
      | head -1 || true)"
    [ -n "$LISTEN_IP" ] || LISTEN_IP="0.0.0.0"
  fi

  log "plano:"
  log "  modo: $MODE${CONTAINER:+ (container $CONTAINER)}"
  log "  painel com monitores: http://$LISTEN_IP:$LISTEN_PORT"
  log "  painel real atrás do proxy: $upstream_ip:$UPSTREAM_PORT"
  log "  backup antes da troca em: $BACKUP_DIR"
  if [ "$DRY_RUN" = 1 ]; then
    log "dry-run: nada foi alterado"
    return
  fi
  [ "$(id -u)" = 0 ] || die "rode com sudo"
  command -v systemctl >/dev/null || die "systemd não encontrado"
  port_free "$LISTEN_IP" "$LISTEN_PORT" \
    || die "porta $LISTEN_PORT já ocupada em $LISTEN_IP; use --listen-port outra"
  if [ "$MODE" != "proxy-only" ]; then
    port_free 127.0.0.1 "$UPSTREAM_PORT" \
      || die "porta local $UPSTREAM_PORT ocupada; use --upstream-port outra"
  fi
  confirm "Instalar os monitores assim?" || die "cancelado"

  mkdir -p "$BACKUP_DIR"
  CHANGES_STARTED=1
  install_proxy_files

  if [ "$MODE" = docker ]; then
    OLD_CONTAINER_BACKUP="${CONTAINER}-antes-monitores-$(date +%Y%m%d%H%M%S)"
    log "guardando container original como '$OLD_CONTAINER_BACKUP' (parado)"
    docker stop "$CONTAINER" >/dev/null
    docker rename "$CONTAINER" "$OLD_CONTAINER_BACKUP"
    log "recriando container igual, painel web só em 127.0.0.1:$UPSTREAM_PORT"
    python3 - "$BACKUP_DIR/plan.json" <<'PYEOF' > "$BACKUP_DIR/create-args.txt"
import json, shlex, sys
plan = json.load(open(sys.argv[1]))
print(" ".join(shlex.quote(a) for a in plan["create_args"]))
PYEOF
    # shellcheck disable=SC2046
    eval "docker create $(cat "$BACKUP_DIR/create-args.txt")" >/dev/null
    docker start "$CONTAINER" >/dev/null
    wait_http "http://127.0.0.1:$UPSTREAM_PORT/" 30 \
      || die "painel real não respondeu após recriar o container"
    log "container recriado; DNS, volumes e login preservados"
  elif [ "$MODE" = nativo ]; then
    cp -a "$NATIVE_YAML" "$BACKUP_DIR/AdGuardHome.yaml"
    NATIVE_OLD_ADDRESS="$(python3 "$PACK_DIR/scripts/set_http_address.py" \
      "$NATIVE_YAML" "127.0.0.1:$UPSTREAM_PORT")"
    log "painel real movido para 127.0.0.1:$UPSTREAM_PORT (antes: ${NATIVE_OLD_ADDRESS:-padrão})"
    systemctl restart "$NATIVE_UNIT"
    wait_http "http://127.0.0.1:$UPSTREAM_PORT/" 30 \
      || die "painel real não respondeu após reiniciar $NATIVE_UNIT"
  fi

  write_env_and_unit "$upstream_ip"
  save_state
  systemctl restart "$SERVICE"
  wait_http "http://$LISTEN_IP:$LISTEN_PORT/" 30 \
    || die "proxy dos monitores não respondeu"
  CHANGES_STARTED=0

  log "pronto! Painel com monitores: http://$LISTEN_IP:$LISTEN_PORT"
  log "entre com o mesmo login do AdGuard Home; os gráficos aparecem na página inicial"
  if [ "$MODE" = "proxy-only" ]; then
    warn "o painel original continua acessível sem os monitores; feche a porta dele no firewall se quiser só o novo"
  fi
  log "para remover e voltar ao original: sudo $INSTALL_DIR/uninstall.sh"
}

main "$@"
