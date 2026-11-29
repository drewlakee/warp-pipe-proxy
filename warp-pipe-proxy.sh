#!/usr/bin/env bash
# Ошибки команд и конвейеров прерывают установку; ERR наследуется функциями.
set -Eeuo pipefail
# Новые файлы, включая ключи и резервные копии, доступны только владельцу.
umask 077
# Комментарии русские, но сообщения скрипта и системных утилит — английские.
export LC_ALL=C
export PYTHONDONTWRITEBYTECODE=1
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
MODE=''
CONTAINER_MODE=0
MODE_SELECTED=0
# Сервисные команды не запускают установку и не создают журналы с секретами профиля.
CLI_ARGS=("$@")
CHECK_URL=''
DEVICE=''
APT_SOURCE_CREATED=0
while (( $# )); do
    case "$1" in
        --container) CONTAINER_MODE=1 ;;
        --help|-h) python3 "$BASE/admin.py" --help; exit 0 ;;
        --version|-V) exec python3 "$BASE/admin.py" --version ;;
        install|check|status|doctor|activity|logs|client-config|client-profile|client-qr|rotate-keys|device-list|device-add|device-revoke|uninstall)
            if (( MODE_SELECTED )); then echo 'Specify only one command'; exit 2; fi
            MODE=$1
            MODE_SELECTED=1
            ;;
        --url|--endpoint|--port|--since|--filter|--device)
            [[ $# -ge 2 ]] || { echo "Missing value for $1"; exit 2; }
            if [[ $1 == --url ]]; then CHECK_URL=$2; fi
            if [[ $1 == --device ]]; then DEVICE=$2; fi
            shift
            ;;
        --follow) ;;
        *) echo "Unknown argument: $1"; exit 2 ;;
    esac
    shift
done
[[ -n $MODE ]] || { python3 "$BASE/admin.py" --help; exit 2; }
# argparse проверяет принадлежность параметров командам до любых изменений системы.
if [[ $MODE == install ]]; then
    for argument in "${CLI_ARGS[@]}"; do
        case "$argument" in install|--container) ;; *) echo 'install only accepts --container'; exit 2 ;; esac
    done
else
    python3 "$BASE/admin.py" "${CLI_ARGS[@]}" --validate-only
fi
case "$MODE" in
    status|doctor|activity|logs) exec python3 "$BASE/admin.py" "${CLI_ARGS[@]}" ;;
esac
# Проверяем базовое окружение до создания файлов и запуска служб.
[[ $EUID == 0 ]] || { echo 'Run with sudo/root'; exit 1; }
[[ -f /etc/os-release ]] || exit 1
. /etc/os-release
[[ ${ID:-} == ubuntu ]] || { echo 'Only Ubuntu is supported'; exit 1; }
[[ -d /run/systemd/system ]] || { echo 'Requires systemd on a VPS'; exit 1; }
# Не смешиваем старую установку с новыми путями: иначе можно потерять доступ к ключам.
if [[ -e /etc/vps-proxy || -e /etc/systemd/system/vps-proxy.service ]]; then
    echo 'Legacy vps-proxy installation detected. Automatic migration is not supported.'
    echo 'Preserve its settings and credentials before migrating to warp-pipe-proxy. No changes made.'
    exit 1
fi
ROOT=/etc/warp-pipe-proxy
command -v flock >/dev/null || { echo 'flock is required'; exit 1; }
# Export only committed credentials; the installer and device changes hold an exclusive lock.
exec 9>/run/lock/warp-pipe-proxy.lock
case "$MODE" in
    client-config|client-profile|client-qr|device-list)
        flock -s 9
        exec python3 "$BASE/admin.py" "${CLI_ARGS[@]}"
        ;;
esac
flock -n 9 || { echo 'Another installer is running'; exit 1; }
# Удаление не создаёт новый журнал или резервную копию и не запускает откат.
# Python загружает нужные модули до удаления установленной команды и её файлов.
if [[ $MODE == uninstall ]]; then
    exec python3 "$BASE/lifecycle.py" uninstall
fi
# Версию среды и существующий движок проверяем до APT, копий и конфигураций.
RELEASE_ARGS=()
if (( CONTAINER_MODE )); then RELEASE_ARGS+=(--container); fi
if [[ $MODE == install ]]; then
    python3 "$BASE/release.py" preflight "${RELEASE_ARGS[@]}"
fi
install -d -m 700 /var/log/warp-pipe-proxy-installer
RUN=$(date -u +%Y%m%dT%H%M%SZ)-$$
LOG=/var/log/warp-pipe-proxy-installer/$RUN.log
source "$BASE/logging.sh"
# Цвет печатается напрямую в терминал; tee получает только текст баннера.
if [[ $MODE == install ]]; then
    STARTUP_BANNER=$(cat <<'ART'

       ______________
      |==============|     W A R P   P I P E
      |______________|     P R O X Y
         |  |    |
         |  |    |         YOUR SERVER. YOUR TUNNEL.
         |  |    |
         |  |    |         VLESS REALITY
         |_______|         Powered by sing-box

      ==========================================================
                      READY TO WARP! / SETUP START
      ==========================================================
ART
    )
    BANNER_COLOR=''
    BANNER_RESET=''
    if (( LOG_COLOR_ENABLED )); then
        BANNER_COLOR=$'\033[1;32m'
        BANNER_RESET=$'\033[0m'
    fi
    printf '%s' "$BANNER_COLOR"
    printf '%s\n\n' "$STARTUP_BANNER" | tee -a "$LOG"
    printf '%s' "$BANNER_RESET"
fi
# stdout и stderr записываются в журнал до добавления цвета для терминала.
exec > >(tee -a "$LOG" | colorize_output) 2>&1
CURRENT_STAGE='Preparation'
stage() {
    CURRENT_STAGE=$1
    banner "$CURRENT_STAGE"
}
on_error() {
    local status=$1 line=$2
    banner "ERROR | $CURRENT_STAGE" >&2
    log ERROR "FAILED line=$line exit=$status. See $LOG." >&2
    if [[ $MODE == device-revoke ]]; then
        log ERROR 'An incomplete applied revocation leaves the proxy stopped; revoked access is not rolled back. Inspect the recovery instructions below.' >&2
    else
        log ERROR 'Managed configuration will be rolled back if application has started; packages and generated credentials are retained.' >&2
    fi
    exit "$status"
}
trap 'on_error "$?" "$LINENO"' ERR
# runtime.sh использует общие ROOT, BACKUP, STAGE и LOG и регистрирует EXIT-обработчик отката.
source "$BASE/runtime.sh"
read_setting() {
    python3 "$BASE/configure.py" get --key "$1"
}
# Проверяем реальный трафик, а не только успешный запуск процессов.
check_installation() {
    stage 'Checking services, DNS and VLESS Reality'
    log 'Checking configuration, services, recursive DNS and authenticated VLESS Reality'
    sing-box check -c /etc/sing-box/config.json
    wait_services
    dig +time=8 +tries=1 @127.0.0.1 -p "$(read_setting dns_port)" example.com A | grep -q 'status: NOERROR'
    dig +tcp +time=8 +tries=1 @127.0.0.1 -p "$(read_setting dns_port)" example.com A | grep -q 'status: NOERROR'
    # Временный клиент выполняет HTTPS-запрос через VLESS Reality без прямого обхода.
    python3 "$BASE/probe.py"
    wait_services
    if (( ! CONTAINER_MODE )); then
        fail2ban-client status sshd
        ufw status verbose
    else
        log WARN 'Container mode: UFW and fail2ban checks skipped; host firewall must protect published ports'
    fi
    log SUCCESS 'Local checks passed. Verify VLESS from an external client; provider firewall/NAT cannot be checked locally.'
}

# Проверяем права и существующие службы до изменений конфигурации.
check_installation_prerequisites() {
    local helper item port
    stage 'Checking environment, firewall permissions and SSH ports'
    if (( CONTAINER_MODE )); then
        log WARN 'CONTAINER MODE: UFW, fail2ban and BBR will not be managed; existing rules and services are left unchanged'
        log WARN 'Configure access restrictions on the host and publish only the required container ports'
    fi
    firewall_preflight
    firewall_backend_check
    for helper in configure.py probe.py; do
        [[ -f $BASE/$helper ]] || { log ERROR "$helper must be next to warp-pipe-proxy.sh"; exit 1; }
    done
    if [[ ! -e $ROOT/managed ]]; then
        [[ ! -e /etc/sing-box && ! -L /etc/sing-box ]] || { log ERROR 'Existing /etc/sing-box found: refusing to overwrite an unmanaged installation'; exit 1; }
        local dependencies=(unbound)
        if (( ! CONTAINER_MODE )); then dependencies+=(fail2ban); fi
        for item in "${dependencies[@]}"; do
            if [[ -e /etc/$item || -L /etc/$item ]]; then
                check_pristine_package_tree "/etc/$item" "$item"
            fi
        done
    fi
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
    if ! command -v ss >/dev/null; then
        log 'Installing prerequisite iproute2 (ss) before inspecting network listeners'
        local prerequisite
        prerequisite=$(python3 "$BASE/release.py" package iproute2)
        apt-get update
        apt-get install -y "$prerequisite"
        command -v ss >/dev/null || { log ERROR 'iproute2 installation did not provide ss' >&2; exit 1; }
    fi
    # В контейнере SSH не настраиваем: прокси может работать и без SSH-сервера.
    SSH_PORTS=''
    if (( ! CONTAINER_MODE )); then
        SSH_PORTS=$(/usr/sbin/sshd -T | awk '$1 == "port" {print $2}' | sort -nu)
        [[ -n $SSH_PORTS ]] || { log ERROR 'Cannot determine SSH ports'; exit 1; }
        for port in $SSH_PORTS; do
            [[ $port =~ ^[0-9]+$ ]] && ((port >= 1 && port <= 65535))
        done
        log "Starting $MODE; SSH ports from sshd: $(echo "$SSH_PORTS" | tr '\n' ' '); SSH authentication will not be changed"
    fi
    if [[ -n ${UFW_ACTIVE:-} ]]; then
        protect_listeners
    fi
}

# Сохраняем исходные файлы; маркер позволяет повторить прерванную установку.
backup_existing_configuration() {
    local path
    stage 'Backing up configuration'
    install -d -m 700 "$ROOT" /var/lib/warp-pipe-proxy-installer
    BACKUP=/var/lib/warp-pipe-proxy-installer/$RUN
    install -d -m 700 "$BACKUP"
    local backup_paths=(
        /etc/ufw
        /etc/default/ufw
        /etc/sing-box
        /etc/unbound
        /etc/fail2ban
        "$ROOT"
        /etc/systemd/system/warp-pipe-proxy.service
        /etc/sysctl.d/90-warp-pipe-proxy.conf
        /etc/modules-load.d/warp-pipe-proxy.conf
    )
    for path in "${backup_paths[@]}"; do
        if [[ -e $path ]]; then
            cp -a --parents "$path" "$BACKUP/"
        fi
    done
    log "Backup: $BACKUP; log: $LOG"
    touch "$ROOT/managed"
}

# После установки утилит повторяем проверки firewall и занятых портов.
install_system_dependencies() {
    stage 'Installing system packages'
    apt-get update
    local package_specs
    local packages=()
    package_specs=$(python3 "$BASE/release.py" specs "${RELEASE_ARGS[@]}")
    mapfile -t packages <<< "$package_specs"
    apt-get install -y "${packages[@]}"
    firewall_backend_check
    protect_listeners
}

# Добавляем подписанный APT-репозиторий только при отсутствии sing-box.
install_sing_box() {
    local engine_spec
    engine_spec=$(python3 "$BASE/release.py" package sing-box)
    stage 'Installing sing-box and checking its version'
    if ! command -v sing-box >/dev/null; then
        log 'Installing sing-box stable from the official APT repository'
        install -d -m 755 /etc/apt/keyrings
        curl -fsSL --retry 3 https://sing-box.app/gpg.key -o /etc/apt/keyrings/sagernet.asc
        chmod 644 /etc/apt/keyrings/sagernet.asc
        cat > /etc/apt/sources.list.d/warp-pipe-proxy-sagernet.sources <<'EOF'
Types: deb
URIs: https://deb.sagernet.org/
Suites: *
Components: *
Enabled: yes
Signed-By: /etc/apt/keyrings/sagernet.asc
EOF
        chmod 644 /etc/apt/sources.list.d/warp-pipe-proxy-sagernet.sources
        APT_SOURCE_CREATED=1
        apt-get update
        apt-get install -y "$engine_spec"
    fi
    sing-box version
}

# Автоопределение выполняется только впервые; повторный запуск сохраняет ключи.
initialize_settings_and_credentials() {
    local candidates selected host key port
    stage 'Detecting IP, selecting Reality host and preparing keys'
    if [[ ! -f $ROOT/settings.json ]]; then
        log 'Detecting public IPv4 (HTTPS to api.ipify.org; fallback checkip.amazonaws.com)'
        VPS_PUBLIC_IP=${VPS_PUBLIC_IP:-$(curl -4fsS --max-time 15 https://api.ipify.org || curl -4fsS --max-time 15 https://checkip.amazonaws.com)}
        export VPS_PUBLIC_IP
        candidates=${VPS_REALITY_HOST:-'www.microsoft.com www.cloudflare.com'}
        selected=''
        for host in $candidates; do
            [[ $host =~ ^[a-zA-Z0-9.-]+$ && $host != -* ]] || { log ERROR 'Invalid Reality host'; exit 1; }
            log "Checking TLS 1.3 and HTTP/2 for Reality host: $host"
            if timeout 20 openssl s_client -connect "$host:443" -servername "$host" -verify_hostname "$host" -verify_return_error -tls1_3 -alpn h2 </dev/null > "$ROOT/tls-check.txt" 2>&1 && grep -q 'ALPN protocol: h2' "$ROOT/tls-check.txt"; then
                selected=$host
                break
            fi
        done
        [[ -n $selected ]] || { log ERROR 'No Reality candidate passed. Set VPS_REALITY_HOST and retry; see tls-check.txt'; exit 1; }
        export VPS_REALITY_HOST=$selected
    fi
    python3 "$BASE/configure.py" init
    python3 "$BASE/configure.py" summary
    log 'Settings are persistent; existing UUID and Reality keys are reused'
    for key in vless_port dns_port; do
        port=$(read_setting "$key")
        if grep -qx "$port" <<< "$SSH_PORTS"; then
            log ERROR 'A configured proxy port collides with SSH'
            exit 1
        fi
    done
}

# Генерируем конфиг во временном каталоге и проверяем до замены рабочего файла.
prepare_proxy_configuration() {
    stage 'Generating and validating proxy configuration'
    STAGE=$(mktemp -d /var/lib/warp-pipe-proxy-installer/stage.XXXXXX)
    python3 "$BASE/configure.py" render --out "$STAGE"
    sing-box check -c "$STAGE/config.json"
    if [[ -f $STAGE/client-sing-box.json ]]; then sing-box check -c "$STAGE/client-sing-box.json"; fi
    id warp-pipe-proxy >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/warp-pipe-proxy --create-home --shell /usr/sbin/nologin warp-pipe-proxy
    install -d -m 750 -o root -g warp-pipe-proxy /etc/sing-box
}

# Проверяем полные копии конфигураций Unbound и fail2ban, включая их include-файлы.
prepare_dns_and_ssh_protection() {
    stage 'Preparing DNSSEC trust anchor and validating configurations'
    if [[ ! -s /var/lib/unbound/root.key ]]; then
        log 'Preparing missing Unbound DNSSEC trust anchor from dns-root-data'
        if [[ ! -s /usr/share/dns/root.key ]]; then
            log ERROR 'Cannot initialize DNSSEC: /usr/share/dns/root.key is missing or empty; check dns-root-data installation' >&2
            exit 1
        fi
        install -d -m 755 -o unbound -g unbound /var/lib/unbound
        install -m 644 -o unbound -g unbound /usr/share/dns/root.key /var/lib/unbound/root.key
    else
        log 'Existing Unbound DNSSEC trust anchor preserved'
    fi
    cp -a /etc/unbound "$STAGE/unbound"
    install -m 644 "$STAGE/unbound.conf" "$STAGE/unbound/unbound.conf.d/warp-pipe-proxy.conf"
    # Перенаправляем include-пути в копию, иначе проверялся бы старый рабочий конфиг.
    python3 - "$STAGE" <<'PYTHON'
from pathlib import Path
import sys
stage = Path(sys.argv[1])
for path in (stage / 'unbound').rglob('*.conf'):
    path.write_text(path.read_text().replace('/etc/unbound/', str(stage / 'unbound') + '/'))
PYTHON
    unbound-checkconf "$STAGE/unbound/unbound.conf"
    if (( CONTAINER_MODE )); then
        log WARN 'Container mode: SSH jail configuration skipped'
        return 0
    fi
    cp -a /etc/fail2ban "$STAGE/fail2ban"
    cat > "$STAGE/fail2ban/jail.d/warp-pipe-proxy.local" <<EOF
[sshd]
enabled = true
backend = systemd
port = $(echo "$SSH_PORTS" | paste -sd, -)
maxretry = 5
findtime = 10m
bantime = 1h
bantime.increment = true
bantime.factor = 1
bantime.maxtime = 4w
bantime.rndtime = 10m
EOF
    fail2ban-client -c "$STAGE/fail2ban" -t
}

# Служба работает без root и зависит от локального DNS; пока только создаём unit.
prepare_proxy_service() {
    local sing_box_binary
    stage 'Preparing warp-pipe-proxy service'
    sing_box_binary=$(command -v sing-box)
    cat > "$STAGE/warp-pipe-proxy.service" <<EOF
[Unit]
Description=Managed VLESS Reality proxy
Wants=network-online.target
After=network-online.target unbound.service
Requires=unbound.service
[Service]
User=warp-pipe-proxy
Group=warp-pipe-proxy
StateDirectory=warp-pipe-proxy
WorkingDirectory=/var/lib/warp-pipe-proxy
ExecStart=$sing_box_binary run -c /etc/sing-box/config.json
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
EOF
    systemd-analyze verify "$STAGE/warp-pipe-proxy.service"
}

# Снимок отката создаём непосредственно перед заменой конфигов и перезапуском служб.
apply_validated_configuration() {
    firewall_backend_check
    protect_listeners
    begin_transaction
    stage 'Applying validated configurations'
    install -m 600 "$STAGE/settings.json" "$ROOT/settings.json"
    install -m 600 "$STAGE/credentials.json" "$ROOT/credentials.json"
    install -m 640 -o root -g warp-pipe-proxy "$STAGE/config.json" /etc/sing-box/config.json
    install -m 644 "$STAGE/unbound.conf" /etc/unbound/unbound.conf.d/warp-pipe-proxy.conf
    if (( ! CONTAINER_MODE )); then
        install -m 644 "$STAGE/fail2ban/jail.d/warp-pipe-proxy.local" /etc/fail2ban/jail.d/warp-pipe-proxy.local
    fi
    install -m 644 "$STAGE/warp-pipe-proxy.service" /etc/systemd/system/warp-pipe-proxy.service
    unbound-checkconf
    if (( ! CONTAINER_MODE )); then fail2ban-client -t; fi
    systemctl disable --now sing-box
    systemctl daemon-reload
    local dependencies=(unbound)
    if (( ! CONTAINER_MODE )); then dependencies+=(fail2ban); fi
    systemctl enable "${dependencies[@]}" warp-pipe-proxy
    systemctl restart "${dependencies[@]}"
    systemctl restart warp-pipe-proxy
    wait_services
}

# Существующий firewall принадлежит администратору. Правила создаём только
# при первой настройке: отсутствие активной и сохранённой политики проверено выше.
configure_firewall() {
    if (( CONTAINER_MODE )); then
        stage 'Skipping container firewall management'
        log WARN 'UFW is not managed in container mode; host firewall must protect published ports'
        return 0
    fi
    local port expected_ufw=${UFW_ACTIVE:-}
    stage 'Inspecting firewall policy'
    # Если состояние изменилось после снимка, новый запуск должен заново
    # оценить политику. Не применяем правила с устаревшим планом отката.
    firewall_backend_check
    if [[ -n $expected_ufw && $expected_ufw != "$UFW_ACTIVE" ]]; then
        log ERROR 'UFW state changed during installation; refusing to apply a stale firewall plan'
        return 1
    fi
    if [[ $UFW_ACTIVE == yes ]]; then
        log 'Existing active UFW preserved: SSH restrictions, proxy rules and default policies are unchanged'
        log WARN "Allow inbound TCP $(read_setting vless_port) in the existing firewall policy if needed; local checks do not verify external access"
        return 0
    fi
    log 'No existing firewall policy found; initializing UFW for SSH and VLESS'
    # Флаг устанавливаем до первой команды UFW, чтобы откат обработал и частичное применение.
    FIREWALL_CHANGED=1
    for port in $SSH_PORTS; do
        ufw allow "$port/tcp" comment 'warp-pipe-proxy SSH preservation'
    done
    ufw allow "$(read_setting vless_port)/tcp" comment 'warp-pipe-proxy Reality'
    ufw default deny incoming
    ufw default allow outgoing
    ufw --force enable
}

# Сохраняем результаты только после проверок; затем отключаем откат конфигураций.
save_installation_results() {
    stage 'Saving client links and final settings'
    save_default_exports
    touch "$ROOT/installed"
    python3 "$BASE/configure.py" summary > "$ROOT/summary.json"
    install_cli_command
    local lifecycle_args=(record)
    if (( CONTAINER_MODE )); then lifecycle_args+=(--container); fi
    if (( APT_SOURCE_CREATED )); then lifecycle_args+=(--apt-source-created); fi
    python3 "$BASE/lifecycle.py" "${lifecycle_args[@]}"
    # Все обязательные проверки завершены, последующие ошибки не откатывают рабочую установку.
    TRANSACTION=0
}

# BBR выполняется после успешной установки и не должен отменять её результат.
finish_installation() {
    stage 'Configuring TCP BBR (optional)'
    configure_bbr || log WARN 'BBR skipped after an optional optimization error'
    if [[ -f $STAGE/bbr-applied ]]; then
        python3 "$BASE/lifecycle.py" record-host-files --applied
    fi
    rm -rf -- "$STAGE"
    banner 'DONE | Installation and local checks completed'
    log SUCCESS 'SUCCESS: VLESS Reality configured'
    log 'List existing devices: warp-pipe-proxy device-list'
    log 'Add a device: warp-pipe-proxy device-add --device NAME'
    log 'Export its profile: warp-pipe-proxy client-profile --device NAME (or client-qr --device NAME)'
    log 'Use --endpoint LAPTOP_LAN_IP --port PUBLISHED_PORT when exporting for Podman'
    log 'Diagnostics: sudo warp-pipe-proxy status; sudo warp-pipe-proxy doctor; sudo warp-pipe-proxy logs --follow'
    log "Allow inbound TCP $(read_setting vless_port) in the provider firewall"
    if (( CONTAINER_MODE )); then
        log WARN 'CONTAINER MODE: proxy checks passed; UFW, fail2ban and BBR were not managed'
        log 'Repeat --container when running install or check in this environment'
    else
        log 'SSH filters enabled; unverified proxy fail2ban filters deliberately not installed'
    fi
    log WARN 'If ports were changed, old UFW allow rules remain; review ufw status numbered. Cloud firewall and end-to-end Reality require an external client check.'
}

# Вызываем этапы обычными командами, не в условиях if/&&: иначе Bash может отключить errexit внутри функций.
run_installation() {
    python3 "$BASE/lifecycle.py" check-install
    check_cli_paths
    check_installation_prerequisites
    backup_existing_configuration
    install_system_dependencies
    install_sing_box
    python3 "$BASE/release.py" verify "${RELEASE_ARGS[@]}"
    initialize_settings_and_credentials
    prepare_proxy_configuration
    prepare_dns_and_ssh_protection
    prepare_proxy_service
    apply_validated_configuration
    configure_firewall
    check_installation
    save_installation_results
    finish_installation
}

case "$MODE" in
    check)
        python3 "$BASE/release.py" verify "${RELEASE_ARGS[@]}"
        check_installation
        if [[ -n $CHECK_URL ]]; then
            python3 "$BASE/admin.py" doctor --url "$CHECK_URL"
        fi
        ;;
    install) run_installation ;;
    rotate-keys|device-add|device-revoke) update_credentials ;;
esac
