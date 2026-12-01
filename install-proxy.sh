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
valid_password() {
    [[ ${#1} -ge 16 && ${#1} -le 64 && $1 != *[!a-zA-Z0-9._@%+=:,/!\-]* ]]
}
port_free() {
    # Check both IPv4 and IPv6, including listeners bound to specific addresses.
    local listeners
    listeners=$(ss -H -ltn "sport = :$1") || return 1
    [[ -z $listeners ]]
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

write_configs() {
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
cert = $TLS_DIR/fullchain.pem
key = $TLS_DIR/privkey.pem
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
    # Fixed paths, no user-controlled shell commands in the deploy hook.
    cat > "$LIB/deploy-cert" <<'HOOK'
#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
BASE=/etc/foxyproxy-vps
TLS_DIR=/etc/stunnel/foxyproxy-vps
LINEAGE="$BASE/acme/live/proxy"
[[ ${RENEWED_LINEAGE:-} == "$LINEAGE" ]] || exit 0
openssl x509 -in "$LINEAGE/fullchain.pem" -noout -checkend 0 >/dev/null
install -o root -g proxy -m 640 "$LINEAGE/fullchain.pem" "$TLS_DIR/fullchain.pem.new"
install -o root -g proxy -m 640 "$LINEAGE/privkey.pem" "$TLS_DIR/privkey.pem.new"
mv -f "$TLS_DIR/fullchain.pem.new" "$TLS_DIR/fullchain.pem"
mv -f "$TLS_DIR/privkey.pem.new" "$TLS_DIR/privkey.pem"
if systemctl is-active --quiet foxyproxy-tls.service; then
    systemctl restart foxyproxy-tls.service
fi
HOOK
    chmod 700 "$LIB/deploy-cert"
    cat > "$SYSTEMD_DIR/foxyproxy-renew.service" <<EOF
[Unit]
Description=Renew the FoxyProxy TLS certificate
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/certbot renew --quiet --config-dir $BASE/acme --work-dir /var/lib/foxyproxy-acme --logs-dir /var/log/foxyproxy-acme --deploy-hook $LIB/deploy-cert
EOF
    cat > "$SYSTEMD_DIR/foxyproxy-renew.timer" <<'EOF'
[Unit]
Description=Check FoxyProxy certificate renewal twice daily
[Timer]
OnCalendar=*-*-* 00,12:00:00
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
EOF
    chmod 644 "$SYSTEMD_DIR"/foxyproxy-{squid,tls,renew}.service "$SYSTEMD_DIR/foxyproxy-renew.timer"
}

check_proxy() {
    # Proxy certificate is checked against the public domain, connecting locally.
    # A config file keeps credentials out of argv and the process list.
    local attempt code
    printf 'proxy = "https://%s:%s"\nproxy-user = "%s:%s"\n' "$DOMAIN" "$PORT" "$LOGIN" "$PASSWORD" > "$WORK/curl.conf"
    chmod 600 "$WORK/curl.conf"
    for attempt in {1..15}; do
        if curl --disable --silent --show-error --fail --noproxy '' --config "$WORK/curl.conf" \
            --resolve "$DOMAIN:$PORT:127.0.0.1" --connect-timeout 5 --max-time 25 \
            https://example.com/ -o /dev/null 2> "$WORK/curl-error"; then break; fi
        if (( attempt == 15 )); then
            cat "$WORK/curl-error" >&2
            die 'Проверка HTTPS через прокси не прошла. См. journalctl -u foxyproxy-squid -u foxyproxy-tls.'
        fi
        sleep 1
    done
    # HTTP target ensures curl exposes the actual proxy status, including 407.
    code=$(curl --disable --silent --show-error --noproxy '' --proxy "https://$DOMAIN:$PORT" \
        --resolve "$DOMAIN:$PORT:127.0.0.1" --max-time 15 \
        --output /dev/null --write-out '%{http_code}' http://example.com/)
    [[ $code == 407 ]] || die "Прокси без пароля должен вернуть 407, получен код $code."
    code=$(curl --disable --silent --show-error --noproxy '' --config "$WORK/curl.conf" \
        --resolve "$DOMAIN:$PORT:127.0.0.1" --max-time 15 \
        --output /dev/null --write-out '%{http_code}' http://169.254.169.254/)
    [[ $code == 403 ]] || die 'Проверка запрета доступа к метаданным VPS не прошла.'
}

main() {
    case ${1:-} in
        --help|-h)
            printf 'Установка: sudo bash install-proxy.sh\nСтатус: sudo bash install-proxy.sh --status\nНужны Ubuntu/Debian, systemd, IPv4, домен с A-записью на VPS и свободный TCP 80.\n'
            return ;;
        --status)
            (( EUID == 0 )) || die 'Используйте sudo.'
            [[ -f $BASE/complete ]] || die 'Завершённая установка не найдена.'
            show_result
            systemctl --no-pager status foxyproxy-squid.service foxyproxy-tls.service foxyproxy-renew.timer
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
    say 'Нужен домен (например proxy.example.org) с A-записью на IPv4 этого VPS.'
    say 'В этой версии у домена не должно быть AAAA-записи. В Cloudflare выберите DNS only.'
    say 'Разрешите входящий TCP 80 в firewall провайдера. Он нужен также для продления сертификата.'
    while :; do
        ask DOMAIN 'Домен прокси, без https://: '
        DOMAIN=${DOMAIN,,}
        valid_domain "$DOMAIN" && break
        say 'Введите корректное доменное имя, например proxy.example.org.'
    done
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
        IFS= read -r -s -p 'Придумайте пароль (16–64 символа; латиница, цифры, . _ @ % + = : , / ! -): ' PASSWORD || die 'Ввод прерван.'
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
    port_free 80 || die 'TCP 80 занят. Нужен свободный порт 80 для Let’s Encrypt; работающий веб-сервер скрипт не останавливает.'
    say "Будут установлены Squid, stunnel, Certbot; адрес: $DOMAIN:$PORT; логин: $LOGIN."
    say 'Будет принят договор Let’s Encrypt: https://letsencrypt.org/repository/'
    say 'Если UFW активен, будут добавлены разрешения TCP 80 и порта прокси. SSH не меняется.'
    ask answer 'Начать установку? [д/Н]: '
    [[ $answer == д || $answer == Д || $answer == y || $answer == Y ]] || { unset PASSWORD; return; }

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
    local major
    SQUID_BUILD=$(squid -v)
    major=$(sed -nE 's/^Squid Cache: Version ([0-9]+).*/\1/p' <<< "$SQUID_BUILD")
    [[ $major =~ ^[4-7]$ ]] || die 'Эта версия установщика рассчитана на Squid 4–7.'
    curl --version | head -n 1
    curl --version | grep -qw HTTPS-proxy || die 'Системный curl не поддерживает HTTPS-прокси.'

    say '2/5. Проверяем DNS и порты…'
    python3 - "$DOMAIN" <<'PY'
import ipaddress, socket, sys
name = sys.argv[1]
try:
    addresses = {r[4][0] for r in socket.getaddrinfo(name, 80, type=socket.SOCK_STREAM)}
except socket.gaierror:
    sys.exit('Домен не разрешается. Создайте A-запись и дождитесь обновления DNS.')
if any(':' in a for a in addresses):
    sys.exit('Обнаружена AAAA-запись. Для этой IPv4-версии удалите её и дождитесь обновления DNS.')
if not addresses or any(not ipaddress.ip_address(a).is_global for a in addresses):
    sys.exit('A-запись должна указывать на публичный IPv4 VPS.')
print('IPv4 домена: ' + ', '.join(sorted(addresses)))
PY
    port_free "$PORT" && port_free 80 || die 'Выбранный порт или TCP 80 успел занять другой процесс.'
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
    # Include DNS addresses as well, including a public address behind NAT.
    SERVER_IPS+=" $(python3 - "$DOMAIN" <<'PY'
import socket, sys
print(' '.join(sorted({r[4][0] for r in socket.getaddrinfo(sys.argv[1], 80, socket.AF_INET)})))
PY
    )"
    SERVER_IPS=$(printf '%s' "$SERVER_IPS" | python3 -c 'import sys; print(" ".join(sorted(set(sys.stdin.read().split()))))')
    if command -v ufw >/dev/null && LC_ALL=C ufw status | grep -q '^Status: active'; then
        ufw allow 80/tcp comment 'FoxyProxy certificate renewal'
        ufw allow "$PORT/tcp" comment 'FoxyProxy TLS'
    fi
    say "В firewall провайдера должны быть разрешены TCP 80 и $PORT."
    ask answer 'Порты разрешены? Нажмите Enter для продолжения: '

    say '3/5. Выпускаем доверенный сертификат Let’s Encrypt…'
    certbot certonly --standalone --preferred-challenges http --http-01-address 0.0.0.0 \
        --non-interactive --agree-tos --email "$EMAIL" --domain "$DOMAIN" --cert-name proxy \
        --keep-until-expiring --config-dir "$BASE/acme" \
        --work-dir /var/lib/foxyproxy-acme --logs-dir /var/log/foxyproxy-acme
    openssl x509 -in "$BASE/acme/live/proxy/fullchain.pem" -noout -checkhost "$DOMAIN" >/dev/null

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
    RENEWED_LINEAGE="$BASE/acme/live/proxy" "$LIB/deploy-cert"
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
Хост / Hostname: $DOMAIN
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
