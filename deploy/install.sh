#!/usr/bin/env bash
# Aegis Щит on a fresh Ubuntu 22.04/24.04 server, in one command. Run it again to update.
#
#   export AEGIS_TELEGRAM_TOKEN='123456:ABC...'        # from @BotFather; kept out of the shell history
#   curl -fsSL https://raw.githubusercontent.com/facei7505-droid/Aegis/main/deploy/install.sh \
#     | sudo -E bash -s -- --email you@mail.kz --contact @you --landing shield.kz --panel panel.shield.kz
#
# What it does: Docker, firewall (22, 80, 443 only), automatic security updates, swap on small servers,
# the edge and Caddy (HTTPS for every protected domain), daily backups of the data folder (14 days kept),
# and the `aegis` command on the server. Nothing else is installed or opened.
set -euo pipefail

REPO="https://github.com/facei7505-droid/Aegis.git"
DIR="/opt/aegis"
BRANCH="main"
EMAIL="" CONTACT="" LANDING="" PANEL="" SIGNUP="approve"

usage() {
  sed -n '2,10p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'
  cat <<'EOF'
Options:
  --email ADDR       for Let's Encrypt certificates (required on the first run)
  --contact @NAME    your Telegram or phone, shown to clients in reports
  --landing HOST     your website, served by this server (A records HOST and www.HOST -> this server)
  --panel HOST       clients' cabinet and the connection page (A record -> this server)
  --signup MODE      approve (default: you confirm each request in Telegram) | auto | off
  --dir PATH         where the code lives (default /opt/aegis)
  --branch NAME      git branch (default main)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --email) EMAIL="$2"; shift 2 ;;
    --contact) CONTACT="$2"; shift 2 ;;
    --landing) LANDING="$2"; shift 2 ;;
    --panel) PANEL="$2"; shift 2 ;;
    --signup) SIGNUP="$2"; shift 2 ;;
    --dir) DIR="$2"; shift 2 ;;
    --branch) BRANCH="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Неизвестный параметр: $1" >&2; usage; exit 2 ;;
  esac
done

say() { printf '\n\033[1;31m▌\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mОшибка:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "запустите через sudo"
. /etc/os-release 2>/dev/null || true
case "${ID:-}" in ubuntu|debian) ;; *) die "нужен Ubuntu 22.04/24.04 или Debian 12 (сейчас: ${PRETTY_NAME:-неизвестно})" ;; esac
case "$SIGNUP" in approve|auto|off) ;; *) die "--signup: approve, auto или off" ;; esac
COMPOSE=(docker compose -f "$DIR/deploy/docker-compose.yml")
FIRST=0; [ -d "$DIR/.git" ] || FIRST=1
if [ "$FIRST" -eq 1 ] && [ -z "$EMAIL" ]; then die "в первый раз нужен --email (для сертификатов Let's Encrypt)"; fi

say "Пакеты: Docker, git, firewall, автообновления безопасности"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl git ufw unattended-upgrades docker.io >/dev/null
docker compose version >/dev/null 2>&1 \
  || apt-get install -y -qq docker-compose-v2 >/dev/null 2>&1 \
  || apt-get install -y -qq docker-compose-plugin >/dev/null 2>&1 \
  || die "не удалось поставить docker compose: поставьте его по https://docs.docker.com/engine/install/ и запустите снова"
systemctl enable --now docker >/dev/null
echo 'APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";' > /etc/apt/apt.conf.d/20auto-upgrades

MEM_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
if [ "$MEM_MB" -lt 2500 ] && [ "$(swapon --noheadings | wc -l)" -eq 0 ]; then
  say "Памяти ${MEM_MB} МБ: добавляю 2 ГБ подкачки, чтобы сборка и пики не падали"
  fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

say "Firewall: открыты только SSH, 80 и 443"
ufw allow 22/tcp >/dev/null
for port in $(ss -Htlnp 2>/dev/null | awk '/sshd/ {n = split($4, a, ":"); print a[n]}' | sort -u); do
  ufw allow "$port/tcp" >/dev/null   # SSH on another port stays reachable
done
ufw allow 80/tcp >/dev/null && ufw allow 443/tcp >/dev/null && ufw allow 443/udp >/dev/null
ufw --force enable >/dev/null

say "Код: $REPO ($BRANCH) → $DIR"
if [ "$FIRST" -eq 1 ]; then
  git clone --quiet --branch "$BRANCH" "$REPO" "$DIR"
else
  git -C "$DIR" fetch --quiet origin "$BRANCH" && git -C "$DIR" checkout --quiet "$BRANCH" \
    && git -C "$DIR" reset --quiet --hard "origin/$BRANCH"
fi
if [ -n "$EMAIL" ]; then
  umask 077; printf 'ACME_EMAIL=%s\n' "$EMAIL" > "$DIR/deploy/.env"; umask 022
fi
[ -f "$DIR/deploy/.env" ] || die "нет $DIR/deploy/.env: запустите с --email"

say "Сборка и запуск (первый раз 2–4 минуты)"
"${COMPOSE[@]}" up -d --build --remove-orphans
for _ in $(seq 1 60); do
  if "${COMPOSE[@]}" exec -T aegis python -c \
      "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/_aegis/health', timeout=3)" 2>/dev/null; then
    break
  fi
  sleep 2
done

IP=$(curl -fsS4 --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
INIT=(edge init --server-ip "$IP")
[ -n "$CONTACT" ] && INIT+=(--contact "$CONTACT")
[ -n "$LANDING" ] && INIT+=(--landing-host "$LANDING")
[ -n "$PANEL" ] && INIT+=(--panel-host "$PANEL" --signup "$SIGNUP")
if [ -z "${AEGIS_TELEGRAM_TOKEN:-}" ] && [ "$FIRST" -eq 1 ] && [ -r /dev/tty ]; then
  read -rsp "Токен Telegram-бота от @BotFather (Enter — пропустить): " AEGIS_TELEGRAM_TOKEN </dev/tty || true
  echo
fi
say "Настройки"
export AEGIS_TELEGRAM_TOKEN="${AEGIS_TELEGRAM_TOKEN:-}"
"${COMPOSE[@]}" exec -T -e AEGIS_TELEGRAM_TOKEN aegis aegis "${INIT[@]}"   # the value never appears in ps
"${COMPOSE[@]}" restart aegis >/dev/null

cat > /usr/local/bin/aegis <<EOF
#!/bin/sh
# Aegis on this server: runs inside the container. Example: aegis edge list
if [ -t 0 ]; then tty=""; else tty="-T"; fi
exec docker compose -f "$DIR/deploy/docker-compose.yml" exec \$tty aegis aegis "\$@"
EOF
chmod 755 /usr/local/bin/aegis

mkdir -p /var/backups/aegis && chmod 700 /var/backups/aegis
cat > /etc/cron.daily/aegis-backup <<EOF
#!/bin/sh
# Daily copy of the data folder (sites, clients, settings, statistics, requests). 14 days are kept.
set -e
docker compose -f "$DIR/deploy/docker-compose.yml" exec -T aegis tar czf - -C /data . \\
  > "/var/backups/aegis/aegis-\$(date +%F).tgz"
find /var/backups/aegis -name 'aegis-*.tgz' -mtime +14 -delete
EOF
chmod 755 /etc/cron.daily/aegis-backup

say "Готово. Сервер: $IP"
if [ -n "$LANDING$PANEL" ]; then
  echo; echo "DNS (у регистратора домена):"
  [ -z "$LANDING" ] || printf '  A  %s  → %s\n  A  www.%s  → %s\n' "$LANDING" "$IP" "$LANDING" "$IP"
  [ -z "$PANEL" ] || printf '  A  %s  → %s\n' "$PANEL" "$IP"
fi
cat <<EOF

Telegram: напишите боту /id и добавьте себя владельцем:
  aegis edge init --owner-chat <номер> && docker compose -f $DIR/deploy/docker-compose.yml restart aegis
Первый клиент:
  aegis edge add shop.kz --origin <IP сервера сайта> --cms wordpress --client "ИП Ромашка"
Обновить: запустите этот скрипт ещё раз. Копии данных: /var/backups/aegis (каждый день).
EOF
