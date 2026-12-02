#!/usr/bin/env bash
# HTTPS proxy installer for a dedicated Ubuntu/Debian VPS.
# Read README.md before running. Disable tracing before reading secrets.
set +x
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

BASE=/etc/foxyproxy-vps
LIB=/usr/local/lib/foxyproxy-vps
SQUID_DIR=/etc/squid
TLS_DIR=/etc/stunnel/foxyproxy-vps
SYSTEMD_DIR=/etc/systemd/system
WORK=''
OWNED=0
SUCCESS=0
MASKED=()

say() { printf '\n%s\n' "$*"; }
die() { printf '\nОшибка: %s\n' "$*" >&2; exit 1; }
ask() { IFS= read -r -p "$2" "$1" || die 'Ввод прерван.'; }
valid_domain() {
    local label
    [[ ${#1} -le 253 && $1 == *.* && $1 != *[!a-z0-9.-]* ]] || return 1
    local -a labels
    IFS=. read -ra labels <<< "$1"
    [[ $1 != *. ]] || return 1
    for label in "${labels[@]}"; do
        [[ ${#label} -ge 1 && ${#label} -le 63 && $label != -* && $label != *- ]] || return 1
    done
    [[ ${labels[-1]} == *[a-z]* ]]
}
valid_port() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$1 <= 65535 && 10#$1 != 80 )); }
valid_ipv4() {
    local octet
    local -a octets
    [[ $1 =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
    IFS=. read -ra octets <<< "$1"
    for octet in "${octets[@]}"; do (( octet <= 255 )) || return 1; done
}

detect_server_ipv4() {
    command -v python3 >/dev/null || return 1
    ip -o -4 addr show scope global | python3 -c '
import ipaddress
import sys

addresses = set()
for line in sys.stdin:
    ip = ipaddress.IPv4Interface(line.split()[3]).ip
    if ip.is_global and not ip.is_multicast and not ip.is_reserved:
        addresses.add(str(ip))

ssh = sys.argv[1].split()
if len(ssh) == 4 and ssh[2] in addresses:
    print(ssh[2])
elif len(addresses) == 1:
    print(next(iter(addresses)))
else:
    sys.exit(1)
' "${SSH_CONNECTION:-}"
}

choose_proxy_host() {
    local detected_ip='' choice
    detected_ip=$(detect_server_ipv4) || detected_ip=''
    say 'Какой адрес использовать для прокси?'
    if [[ -n $detected_ip ]]; then
        printf '  1. Оставить IP-адрес сервера %s (Enter)\n  2. Ввести домен\n  3. Ввести другой IP-адрес\n' "$detected_ip"
    else
        printf '  1. Ввести публичный IP-адрес VPS (Enter)\n  2. Ввести домен\n'
    fi

    while :; do
        ask choice 'Ваш выбор [1]: '
        case ${choice:-1} in
            1)
                CERT_MODE=ip
                if [[ -n $detected_ip ]]; then PROXY_HOST=$detected_ip; return; fi
                break ;;
            2) CERT_MODE=domain; break ;;
            3) if [[ -n $detected_ip ]]; then CERT_MODE=ip; break; fi ;;
        esac
        say 'Выберите один из показанных вариантов.'
    done

    if [[ $CERT_MODE == domain ]]; then
        while :; do
            ask PROXY_HOST 'Домен прокси без https:// и порта: '
            PROXY_HOST=${PROXY_HOST,,}
            if valid_domain "$PROXY_HOST"; then return; fi
            say 'Введите корректный домен, например proxy.example.org.'
        done
    fi

    while :; do
        ask PROXY_HOST 'Публичный IPv4 VPS из панели провайдера без порта: '
        if valid_ipv4 "$PROXY_HOST"; then return; fi
        say 'Введите IPv4 в виде четырёх чисел через точку.'
    done
}

valid_password() {
    [[ ${#1} -ge 6 && ${#1} -le 64 && $1 != *[!a-zA-Z0-9._@%+=:,/!\-]* ]]
}
port_free() {
    # Check both IPv4 and IPv6, including listeners bound to specific addresses.
    local listeners
    listeners=$(ss -H -ltn "sport = :$1") || return 1
    [[ -z $listeners ]]
}
check_acme_port() {
    local listeners
    command -v ss >/dev/null || die 'Для проверки TCP 80 нужен ss из пакета iproute2.'
    # Some builds print a netlink error but still exit with status zero.
    if ! listeners=$(LC_ALL=C ss -H -ltnp 'sport = :80' 2>&1) ||
        [[ -n $listeners && $listeners != LISTEN[[:space:]]* ]]; then
        printf '%s\n' "$listeners" >&2
        die 'Не удалось проверить TCP 80 через ss.'
    fi
    if [[ -n $listeners ]]; then
        printf '\nTCP 80 слушают:\n%s\n' "$listeners" >&2
        die 'TCP 80 занят. Для проверки Let’s Encrypt этому установщику нужен свободный порт 80.'
    fi
}
choose_port() {
    local p
    for p in 443 8443 9443 {20000..20100}; do
        if port_free "$p"; then printf '%s' "$p"; return; fi
    done
    return 1
}
cleanup() {
    local rc=$? unit
    trap - EXIT
    set +e
    unset PASSWORD CONFIRM
    [[ -z $WORK ]] || rm -rf -- "$WORK"
    if (( OWNED )); then
        # Stock package services must never expose an additional plain HTTP port.
        systemctl disable --now squid.service stunnel4.service >/dev/null 2>&1
    fi
    for unit in "${MASKED[@]}"; do systemctl unmask --runtime "$unit" >/dev/null 2>&1; done
    if (( rc != 0 && OWNED && ! SUCCESS )); then
        systemctl disable --now foxyproxy-tls.service foxyproxy-squid.service foxyproxy-renew.timer >/dev/null 2>&1
        printf '\nУстановка не завершена. Прокси остановлен. Пакеты и сертификат могут остаться.\nПовторите запуск после устранения ошибки.\n' >&2
    fi
    exit "$rc"
}

show_result() {
    say 'Параметры для FoxyProxy → Proxies → Add:'
    cat "$BASE/connection.txt"
    say 'Пароль: тот, который вы задали при установке (в открытом виде не сохранён).'
    say 'Выберите этот профиль в меню FoxyProxy и проверьте внешний IP в браузере.'
    say 'Локальная проверка не подтверждает доступность VPS из Интернета: проверьте firewall у провайдера.'
}

select_certbot() {
    CERTBOT=/usr/bin/certbot
    [[ $CERT_MODE == ip ]] || return 0
    if "$CERTBOT" --help all | grep -F -- '--ip-address' >/dev/null; then
        return 0
    fi
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' ||
        die 'Для сертификата на IP нужен Certbot 5.3+ или Python 3.10+ для его установки.'
    say 'Устанавливаем Certbot с поддержкой сертификатов на IP в отдельное окружение…'
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-venv
    python3 -m venv "$LIB/certbot-venv"
    "$LIB/certbot-venv/bin/python" -m pip --isolated install \
        --index-url https://pypi.org/simple 'certbot>=5.3,<6'
    CERTBOT=$LIB/certbot-venv/bin/certbot
}

issue_certificate() {
    local -a identifier=(--domain "$PROXY_HOST")
    if [[ $CERT_MODE == ip ]]; then
        identifier=(--ip-address "$PROXY_HOST" --required-profile shortlived)
    fi
    "$CERTBOT" certonly --standalone --preferred-challenges http --http-01-address 0.0.0.0 \
        --non-interactive --agree-tos --email "$EMAIL" "${identifier[@]}" --cert-name proxy \
        --keep-until-expiring --config-dir "$BASE/acme" \
        --work-dir /var/lib/foxyproxy-acme --logs-dir /var/log/foxyproxy-acme
}

write_configs() {
    local profile_flag='' verify_flag=-verify_hostname
    if [[ $CERT_MODE == ip ]]; then
        profile_flag=' --required-profile shortlived'
        verify_flag=-verify_ip
    fi
    cat > "$SQUID_DIR/foxyproxy-vps.conf" <<EOF
visible_hostname foxyproxy-vps
http_port 127.0.0.1:$INNER
pid_filename none
cache_effective_user proxy
cache_effective_group proxy
auth_param basic program $AUTH_HELPER $SQUID_DIR/foxyproxy-vps.passwords
auth_param basic realm VPS-Proxy
auth_param basic credentialsttl 1 hour
acl authenticated proxy_auth REQUIRED
acl CONNECT method CONNECT
acl web_ports port 80 443
acl tls_ports port 443
acl private_dst dst 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4
acl private_dst dst ::/128 ::1/128 fc00::/7 fe80::/10 ff00::/8
acl this_vps dst $SERVER_IPS
http_access deny !web_ports
http_access deny CONNECT !tls_ports
http_access deny private_dst
http_access deny this_vps
http_access allow authenticated
http_access deny all
cache deny all
access_log none
cache_store_log none
cache_log /dev/stderr
logfile_rotate 0
forwarded_for delete
via off
EOF
    if [[ ${SQUID_BUILD:-} == *--enable-icmp* ]]; then
        printf 'netdb_filename none\npinger_enable off\n' >> "$SQUID_DIR/foxyproxy-vps.conf"
    fi
    cat > "$TLS_DIR/stunnel.conf" <<EOF
foreground = yes
syslog = no
pid =
sslVersionMin = TLSv1.2
cert = $TLS_DIR/certificate.pem
[https-proxy]
accept = 0.0.0.0:$PORT
connect = 127.0.0.1:$INNER
EOF
    chmod 640 "$SQUID_DIR/foxyproxy-vps.conf" "$TLS_DIR/stunnel.conf"
    chown root:proxy "$SQUID_DIR/foxyproxy-vps.conf" "$TLS_DIR/stunnel.conf"

    cat > "$SYSTEMD_DIR/foxyproxy-squid.service" <<EOF
[Unit]
Description=Authenticated loopback forward proxy for FoxyProxy
Wants=network-online.target
After=network-online.target
[Service]
Type=simple
User=proxy
Group=proxy
ExecStart=/usr/sbin/squid -N -f $SQUID_DIR/foxyproxy-vps.conf
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
RestrictSUIDSGID=true
[Install]
WantedBy=multi-user.target
EOF
    cat > "$SYSTEMD_DIR/foxyproxy-tls.service" <<EOF
[Unit]
Description=TLS entry point for FoxyProxy
Requires=foxyproxy-squid.service
After=foxyproxy-squid.service
[Service]
Type=simple
User=proxy
Group=proxy
ExecStart=/usr/bin/stunnel $TLS_DIR/stunnel.conf
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
RestrictSUIDSGID=true
[Install]
WantedBy=multi-user.target
EOF
    cat > "$LIB/renew-cert" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
exec "$CERTBOT" renew --non-interactive --cert-name proxy$profile_flag \\
    --config-dir "$BASE/acme" --work-dir /var/lib/foxyproxy-acme --logs-dir /var/log/foxyproxy-acme "\$@"
EOF
    # PROXY_HOST is validated as a bare IPv4 or an ASCII hostname before rendering.
    cat > "$LIB/deploy-cert" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
LINEAGE="$BASE/acme/live/proxy"
TLS_DIR="$TLS_DIR"
openssl verify -purpose sslserver $verify_flag "$PROXY_HOST" \\
    -CAfile /etc/ssl/certs/ca-certificates.crt \\
    -untrusted "\$LINEAGE/chain.pem" "\$LINEAGE/cert.pem" >/dev/null
new_bundle=\$(mktemp "\$TLS_DIR/.certificate.XXXXXX")
trap 'rm -f -- "\$new_bundle"' EXIT
cat "\$LINEAGE/fullchain.pem" "\$LINEAGE/privkey.pem" > "\$new_bundle"
# Check that the key matches the leaf certificate before replacing the bundle.
cert_key=\$(openssl x509 -in "\$LINEAGE/cert.pem" -noout -pubkey)
private_key=\$(openssl pkey -in "\$LINEAGE/privkey.pem" -pubout)
[[ \$cert_key == "\$private_key" ]]
if cmp -s "\$new_bundle" "\$TLS_DIR/certificate.pem"; then
    if [[ \${1:-} != --initial ]] && systemctl is-enabled --quiet foxyproxy-tls.service &&
        ! systemctl is-active --quiet foxyproxy-tls.service; then
        systemctl restart foxyproxy-tls.service
    fi
    exit 0
fi
chown root:proxy "\$new_bundle"
chmod 640 "\$new_bundle"
mv -f "\$new_bundle" "\$TLS_DIR/certificate.pem"
if [[ \${1:-} != --initial ]]; then
    systemctl restart foxyproxy-tls.service
fi
EOF
    chmod 700 "$LIB/deploy-cert" "$LIB/renew-cert"
    cat > "$SYSTEMD_DIR/foxyproxy-renew.service" <<EOF
[Unit]
Description=Renew the FoxyProxy TLS certificate
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
ExecStart=$LIB/renew-cert --quiet
ExecStartPost=$LIB/deploy-cert
EOF
    cat > "$SYSTEMD_DIR/foxyproxy-renew.timer" <<'EOF'
[Unit]
Description=Check FoxyProxy certificate renewal four times daily
[Timer]
OnCalendar=*-*-* 00,06,12,18:00:00
RandomizedDelaySec=30min
Persistent=true
[Install]
WantedBy=timers.target
EOF
    chmod 644 "$SYSTEMD_DIR"/foxyproxy-{squid,tls,renew}.service "$SYSTEMD_DIR/foxyproxy-renew.timer"
}

check_proxy() {
    # Verify the public domain or IP against the certificate, connecting locally.
    # A config file keeps credentials out of argv and the process list.
    local attempt code
    printf 'proxy = "https://%s:%s"\nproxy-user = "%s:%s"\n' "$PROXY_HOST" "$PORT" "$LOGIN" "$PASSWORD" > "$WORK/curl.conf"
    chmod 600 "$WORK/curl.conf"
    for attempt in {1..15}; do
        if curl --disable --silent --show-error --fail --noproxy '' --config "$WORK/curl.conf" \
            --resolve "$PROXY_HOST:$PORT:127.0.0.1" --connect-timeout 5 --max-time 25 \
            https://example.com/ -o /dev/null 2> "$WORK/curl-error"; then break; fi
        if (( attempt == 15 )); then
            cat "$WORK/curl-error" >&2
            die 'Проверка HTTPS через прокси не прошла. См. journalctl -u foxyproxy-squid -u foxyproxy-tls.'
        fi
        sleep 1
    done
    # HTTP target ensures curl exposes the actual proxy status, including 407.
    code=$(curl --disable --silent --show-error --noproxy '' --proxy "https://$PROXY_HOST:$PORT" \
        --resolve "$PROXY_HOST:$PORT:127.0.0.1" --max-time 15 \
        --output /dev/null --write-out '%{http_code}' http://example.com/)
    [[ $code == 407 ]] || die "Прокси без пароля должен вернуть 407, получен код $code."
    code=$(curl --disable --silent --show-error --noproxy '' --config "$WORK/curl.conf" \
        --resolve "$PROXY_HOST:$PORT:127.0.0.1" --max-time 15 \
        --output /dev/null --write-out '%{http_code}' http://169.254.169.254/)
    [[ $code == 403 ]] || die 'Проверка запрета доступа к метаданным VPS не прошла.'
}

main() {
    case ${1:-} in
        --help|-h)
            printf 'Установка: sudo bash install-proxy.sh\nПроверка TCP 80: sudo bash install-proxy.sh --check-port-80\nСтатус: sudo bash install-proxy.sh --status\nПроверка продления: sudo bash install-proxy.sh --test-renewal\nНужны Ubuntu/Debian, systemd, публичный IPv4 или домен с A-записью на VPS и доступный TCP 80.\n'
            return ;;
        --check-port-80)
            check_acme_port
            say 'TCP 80 свободен на сервере. Проверьте, что входящий TCP 80 разрешён в firewall провайдера.'
            return ;;
        --status)
            (( EUID == 0 )) || die 'Используйте sudo.'
            [[ -f $BASE/complete ]] || die 'Завершённая установка не найдена.'
            show_result
            systemctl --no-pager status foxyproxy-squid.service foxyproxy-tls.service foxyproxy-renew.timer
            return ;;
        --test-renewal)
            (( EUID == 0 )) || die 'Используйте sudo.'
            [[ -f $BASE/complete ]] || die 'Завершённая установка не найдена.'
            if [[ -x $LIB/renew-cert ]]; then
                "$LIB/renew-cert" --dry-run
            else
                /usr/bin/certbot renew --dry-run --cert-name proxy --config-dir "$BASE/acme" \
                    --work-dir /var/lib/foxyproxy-acme --logs-dir /var/log/foxyproxy-acme
            fi
            return ;;
        '') ;;
        *) die 'Неизвестный параметр. Используйте --help.' ;;
    esac
    (( EUID == 0 )) || die 'Запустите: sudo bash install-proxy.sh'
    [[ -t 0 && -t 1 ]] || die 'Запустите файл в интерактивном SSH-терминале, без pipe.'
    [[ -r /etc/os-release ]] || die '/etc/os-release не найден.'
    # shellcheck source=/dev/null
    . /etc/os-release
    [[ $ID == ubuntu || $ID == debian ]] || die 'Поддерживаются только Ubuntu и Debian.'
    command -v systemctl >/dev/null && [[ -d /run/systemd/system ]] || die 'Нужен VPS с systemd.'
    command -v ss >/dev/null || die 'Установите iproute2: sudo apt-get install iproute2'
    command -v flock >/dev/null || die 'Требуется пакет util-linux (flock).'
    exec 9>/run/lock/foxyproxy-installer.lock
    flock -n 9 || die 'Другой экземпляр установщика уже работает.'
    if [[ -f $BASE/complete ]]; then show_result; return; fi
    check_acme_port
    if [[ -e $BASE && ! -f $BASE/installer-owned ]]; then
        die "$BASE уже существует и не принадлежит этому установщику."
    fi
    if [[ ! -f $BASE/installer-owned ]]; then
        local pkg
        for pkg in squid stunnel4; do
            if dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | rg_installed; then
                die "Пакет $pkg уже установлен. Эта версия рассчитана на VPS без существующей установки Squid/stunnel."
            fi
        done
    fi
    say "Система: $PRETTY_NAME. Мастер установки HTTPS-прокси."
    say 'Разрешите входящий TCP 80 в firewall провайдера. Он нужен также для продления сертификата.'
    choose_proxy_host
    if [[ $CERT_MODE == domain ]]; then
        say 'Для подключения по домену нужна A-запись на VPS. Для этой версии не добавляйте AAAA. В Cloudflare выберите DNS only.'
    fi
    while :; do
        ask EMAIL 'Email для регистрации в Let’s Encrypt: '
        [[ $EMAIL =~ ^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]] && break
        say 'Проверьте адрес email.'
    done
    while :; do
        ask LOGIN 'Придумайте логин прокси (латиница, цифры, _ или -, 3–32 символа): '
        [[ $LOGIN =~ ^[a-zA-Z0-9_-]{3,32}$ ]] && break
        say 'Логин должен содержать 3–32 допустимых символа.'
    done
    while :; do
        IFS= read -r -s -p 'Придумайте пароль из 6–64 символов (латиница, цифры, . _ @ % + = : , / ! -): ' PASSWORD || die 'Ввод прерван.'
        printf '\n'
        valid_password "$PASSWORD" || { say 'Неподходящая длина или символы. Попробуйте ещё раз.'; continue; }
        IFS= read -r -s -p 'Повторите пароль: ' CONFIRM || die 'Ввод прерван.'
        printf '\n'
        [[ $PASSWORD == "$CONFIRM" ]] && break
        say 'Пароли не совпадают.'
    done
    unset CONFIRM
    # Stop only our own incomplete installation before selecting ports.
    if [[ -f $BASE/installer-owned ]]; then
        systemctl stop foxyproxy-tls.service foxyproxy-squid.service foxyproxy-renew.timer 2>/dev/null || true
    fi
    local proposed answer unit
    proposed=$(choose_port) || die 'Не удалось подобрать свободный порт.'
    while :; do
        ask PORT "Порт прокси [$proposed], Enter = оставить: "
        PORT=${PORT:-$proposed}
        valid_port "$PORT" && port_free "$PORT" && break
        say 'Порт занят или недопустим. Введите число 1–65535, кроме 80.'
    done
    say "Будут установлены Squid, stunnel и Certbot. Адрес прокси — $PROXY_HOST:$PORT. Логин — $LOGIN."
    say 'Будет принят договор Let’s Encrypt: https://letsencrypt.org/repository/'
    say 'Если UFW активен, будут добавлены разрешения TCP 80 и порта прокси. SSH не меняется.'
    ask answer 'Начать установку? [д/Н]: '
    [[ $answer == д || $answer == Д || $answer == y || $answer == Y ]] || { unset PASSWORD; return; }
    check_acme_port

    install -d -m 750 "$BASE"
    touch "$BASE/installer-owned"
    OWNED=1
    trap cleanup EXIT
    trap 'printf "\nПрервано.\n" >&2; exit 130' INT
    trap 'exit 143' TERM
    trap 'printf "\nСбой на строке %s. Проверьте сообщение выше.\n" "$LINENO" >&2' ERR
    WORK=$(mktemp -d /run/foxyproxy-install.XXXXXX)
    for unit in squid.service stunnel4.service; do
        systemctl is-active --quiet "$unit" && die "Служба $unit уже работает."
        if [[ $(systemctl is-enabled "$unit" 2>/dev/null || true) != masked ]]; then
            systemctl mask --runtime "$unit" >/dev/null
            MASKED+=("$unit")
        fi
    done
    say '1/5. Устанавливаем пакеты из репозиториев системы…'
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        squid stunnel4 certbot apache2-utils ca-certificates curl openssl python3 iproute2
    # Unmask does not start units. Disable vendor defaults before the next boot.
    for unit in "${MASKED[@]}"; do systemctl unmask --runtime "$unit" >/dev/null; done
    MASKED=()
    systemctl disable --now squid.service stunnel4.service >/dev/null 2>&1
    chown root:proxy "$BASE"
    install -d -o root -g proxy -m 750 "$TLS_DIR"
    install -d -m 700 "$LIB" "$BASE/acme" /var/lib/foxyproxy-acme /var/log/foxyproxy-acme
    AUTH_HELPER=/usr/lib/squid/basic_ncsa_auth
    [[ -x $AUTH_HELPER ]] || die 'Не найден помощник авторизации Squid.'
    select_certbot
    local major
    SQUID_BUILD=$(squid -v)
    major=$(sed -nE 's/^Squid Cache: Version ([0-9]+).*/\1/p' <<< "$SQUID_BUILD")
    [[ $major =~ ^[4-7]$ ]] || die 'Эта версия установщика рассчитана на Squid 4–7.'
    curl --version | head -n 1
    curl --version | grep -qw HTTPS-proxy || die 'Системный curl не поддерживает HTTPS-прокси.'

    say '2/5. Проверяем адрес и порты…'
    local public_ips
    public_ips=$(python3 - "$CERT_MODE" "$PROXY_HOST" <<'PY'
import ipaddress, socket, sys
mode, name = sys.argv[1:]
if mode == 'ip':
    addresses = {name}
else:
    try:
        addresses = {r[4][0] for r in socket.getaddrinfo(name, 80, type=socket.SOCK_STREAM)}
    except socket.gaierror:
        sys.exit('Домен не разрешается. Создайте A-запись и дождитесь обновления DNS.')
    if any(':' in a for a in addresses):
        sys.exit('Обнаружена AAAA-запись. Для этой IPv4-версии удалите её и дождитесь обновления DNS.')
ipv4s = [ipaddress.IPv4Address(a) for a in addresses]
if not ipv4s or any(not ip.is_global or ip.is_multicast or ip.is_reserved for ip in ipv4s):
    sys.exit('Укажите публичный IPv4 VPS. Если используете домен, его A-запись должна указывать на этот IPv4.')
print(' '.join(sorted(addresses)))
PY
    )
    say "Публичный IPv4 для проверки Let’s Encrypt: $public_ips"
    port_free "$PORT" || die 'Выбранный порт прокси успел занять другой процесс.'
    INNER=$(python3 - "$PORT" <<'PY'
import socket, sys
with socket.socket() as s:
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    if port == int(sys.argv[1]):
        sys.exit('Повторите запуск: совпали внутренний и внешний порты.')
    print(port)
PY
    )
    SERVER_IPS=$(ip -o addr show scope global | awk '{split($4,a,"/"); printf "%s ",a[1]}')
    [[ -n $SERVER_IPS ]] || die 'Не удалось определить адреса VPS.'
    # Include the public address even if the VPS is behind NAT.
    SERVER_IPS+=" $public_ips"
    SERVER_IPS=$(printf '%s' "$SERVER_IPS" | python3 -c 'import sys; print(" ".join(sorted(set(sys.stdin.read().split()))))')
    if command -v ufw >/dev/null && LC_ALL=C ufw status | grep -q '^Status: active'; then
        ufw allow 80/tcp comment 'FoxyProxy certificate renewal'
        ufw allow "$PORT/tcp" comment 'FoxyProxy TLS'
    fi
    say "В firewall провайдера должны быть разрешены TCP 80 и $PORT."
    ask answer 'Порты разрешены? Нажмите Enter для продолжения: '
    check_acme_port

    say '3/5. Выпускаем доверенный сертификат Let’s Encrypt…'
    issue_certificate

    say '4/5. Настраиваем авторизацию, службы и продление сертификата…'
    printf '%s\n' "$PASSWORD" | htpasswd -i -B -C 10 -c "$SQUID_DIR/foxyproxy-vps.passwords" "$LOGIN" >/dev/null
    chown root:proxy "$SQUID_DIR/foxyproxy-vps.passwords"
    chmod 640 "$SQUID_DIR/foxyproxy-vps.passwords"
    # Verify that this distro's helper can actually read the generated bcrypt hash.
    local auth_result escaped_password
    escaped_password=$(printf '%s' "$PASSWORD" | python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.stdin.read(), safe=""))')
    auth_result=$(printf '%s %s\n' "$LOGIN" "$escaped_password" | "$AUTH_HELPER" "$SQUID_DIR/foxyproxy-vps.passwords")
    [[ $auth_result == OK* ]] || die 'Установленная сборка Squid не поддерживает созданный хеш пароля.'
    unset auth_result escaped_password
    write_configs
    "$LIB/deploy-cert" --initial
    squid -k parse -f "$SQUID_DIR/foxyproxy-vps.conf"
    systemctl daemon-reload
    systemctl enable --now foxyproxy-squid.service foxyproxy-tls.service foxyproxy-renew.timer

    say '5/5. Проверяем TLS, авторизацию, загрузку HTTPS и защиту метаданных…'
    check_proxy
    for unit in foxyproxy-squid.service foxyproxy-tls.service foxyproxy-renew.timer; do
        systemctl is-active --quiet "$unit" || die "Не удалось запустить $unit."
    done
    cat > "$BASE/connection.txt" <<EOF
Название / Title: Мой VPS
Тип / Type: HTTPS
Хост / Hostname: $PROXY_HOST
Порт / Port: $PORT
Логин / Username: $LOGIN
Пароль / Password: задан вами при установке
EOF
    chmod 600 "$BASE/connection.txt"
    touch "$BASE/complete"
    SUCCESS=1
    unset PASSWORD
    say 'Установка завершена. Локальные проверки пройдены. Автопродление включено.'
    show_result
}

rg_installed() { grep -qx 'install ok installed'; }
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
