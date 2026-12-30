#!/usr/bin/env bash
# RustDesk 1.1.16 OSS + independent whitelist web panel. Fresh Ubuntu VPS only.
set -Eeuo pipefail
umask 077

usage() {
  cat <<'HELP'
Полная установка RustDesk OSS 1.1.16 с веб-панелью и белым списком.
Условия: чистая Ubuntu 22.04/24.04 x86_64 с systemd, IPv4, доступом к Интернету,
не менее 1 ГБ RAM и 4600 MiB свободного места (желательно 6–8 GiB).

  bash rustdesk-fresh-install.sh --server-address IP_ИЛИ_ДОМЕН

--server-address   Публичный IPv4 или DNS-имя для настроек клиентов.
                   Если не указан, пробуем взять публичный IPv4 интерфейса.
--open-ufw         Добавить разрешения 21115–21117/TCP и 21116/UDP только
                   в уже действующий UFW. Не включает UFW и не открывает 8080.
--help             Показать справку без изменений.

Скрипт не обновляет и не перезаписывает существующую установку RustDesk.
Белый список изначально пустой. Админка доступна только по SSH-туннелю.
HELP
}

PUBLIC_HOST=''
OPEN_UFW=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --help|-h) usage; exit 0;;
    --server-address) [[ $# -ge 2 && -n "$2" ]] || { usage; exit 1; }; PUBLIC_HOST=$2; shift 2;;
    --open-ufw) OPEN_UFW=1; shift;;
    *) echo "Неизвестный параметр: $1"; usage; exit 1;;
  esac
done

[[ $(id -u) = 0 ]] || { echo 'Запустите от root или sudo.'; exit 1; }
[[ $(uname -m) = x86_64 ]] || { echo 'Поддерживается только Linux x86_64.'; exit 1; }
[[ -r /etc/os-release ]] || { echo 'Не удалось определить ОС.'; exit 1; }
. /etc/os-release
[[ ${ID:-} = ubuntu && ( ${VERSION_ID:-} = 22.04 || ${VERSION_ID:-} = 24.04 ) ]] || { echo 'Этот установщик предназначен для Ubuntu 22.04 или 24.04 LTS.'; exit 1; }
[[ -d /run/systemd/system ]] || { echo 'Нужен работающий systemd.'; exit 1; }

assert_fresh() {
  local p u
  for p in /opt/rustdesk /opt/rustdesk-panel /var/lib/rustdesk /var/lib/rustdesk-panel /var/log/rustdesk /etc/rustdesk-panel.env /etc/logrotate.d/rustdesk-fresh-denied; do
    [[ ! -e "$p" && ! -L "$p" ]] || { echo "Найдена существующая установка: $p. Ничего не перезаписываю."; return 1; }
  done
  for u in rustdesksignal rustdeskrelay rustdesk-panel rustdesk-hbbs rustdesk-hbbr; do
    if systemctl cat "$u.service" >/dev/null 2>&1 || [[ -e "/etc/systemd/system/$u.service" || -L "/etc/systemd/system/$u.service" ]]; then
      echo "Служба $u уже существует. Остановка."; return 1
    fi
  done
  for u in rustdesk rustdesk-panel; do
    if getent passwd "$u" >/dev/null || getent group "$u" >/dev/null; then
      echo "Учетная запись или группа $u уже существует. Остановка."; return 1
    fi
  done
}
assert_fresh
exec 9>/run/lock/rustdesk-fresh-install.lock
flock -n 9 || { echo 'Установщик уже выполняется.'; exit 1; }

FREE=$(df -Pm /var/tmp | awk 'END{print $4}')
RAM=$(awk '/MemTotal:/ {print int($2/1024)}' /proc/meminfo)
[[ $FREE -ge 4600 ]] || { echo "Свободно ${FREE} MiB. Нужно минимум 4600 MiB, рекомендуется 6–8 GiB."; exit 1; }
[[ $RAM -ge 900 ]] || { echo "RAM ${RAM} MiB. Нужен VPS минимум с 1 ГБ RAM."; exit 1; }
command -v unshare >/dev/null && unshare --net -- true || { echo 'VPS не позволяет изолировать интеграционный тест. Установку не начинаю.'; exit 1; }

BUILD_TMP=$(mktemp -d /var/tmp/rustdesk-fresh-build.XXXXXXXX)
LOG=$(mktemp /root/rustdesk-fresh-build.XXXXXXXX.log)
SWAP_FILE=''
SWAP_ACTIVE=0
MONITOR=''
UNIT="rustdesk-fresh-build-$$.service"
INSTALLING=0
SUCCESS=0
cleanup() {
  local status=$?
  trap - EXIT
  set +e
  if [[ -n "$MONITOR" ]]; then kill "$MONITOR" 2>/dev/null; wait "$MONITOR" 2>/dev/null; fi
  if systemctl is-active --quiet "$UNIT"; then systemctl stop "$UNIT"; fi
  if [[ $INSTALLING = 1 && $SUCCESS = 0 ]]; then
    echo 'Установка не прошла проверку. Останавливаю только созданные этим скриптом службы.' >&2
    systemctl disable --now rustdesk-panel.service rustdesksignal.service rustdeskrelay.service >/dev/null 2>&1
    echo 'Созданные файлы оставлены для диагностики; повторно не запускайте скрипт поверх них.' >&2
    echo 'Диагностика: journalctl -u rustdesksignal -u rustdeskrelay -u rustdesk-panel -n 80 --no-pager' >&2
  fi
  if [[ $SWAP_ACTIVE = 1 ]]; then
    if swapoff "$SWAP_FILE"; then SWAP_ACTIVE=0; else echo "Swap остался активным: $SWAP_FILE. Не удаляйте до swapoff."; fi
  fi
  if [[ -n "$SWAP_FILE" && $SWAP_ACTIVE = 0 && "$SWAP_FILE" == /var/tmp/rustdesk-fresh-swap.* ]]; then rm -f -- "$SWAP_FILE"; fi
  if [[ "$BUILD_TMP" == /var/tmp/rustdesk-fresh-build.* && -d "$BUILD_TMP" ]]; then rm -rf -- "$BUILD_TMP"; fi
  if [[ $status != 0 ]]; then echo "Установщик завершился с ошибкой. Лог сборки: $LOG"; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo '1/6. Подготовка Ubuntu и инструментов сборки.'
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends git python3 iproute2 util-linux build-essential pkg-config ca-certificates curl cmake protobuf-compiler libssl-dev libsodium-dev logrotate
unshare --net -- sh -c 'ip link set lo up && ip address add 192.0.2.1/32 dev lo' || { echo 'Нет доступа к сетевой namespace для тестов.'; exit 1; }

check_ports() {
  if ss -H -ltn | awk '$4 ~ /:(21115|21116|21117|21118|21119|8080)$/ {found=1} END{exit !found}'; then
    echo 'Один из TCP-портов 21115–21119/8080 уже занят. Остановка.'; return 1
  fi
  if ss -H -lun | awk '$4 ~ /:21116$/ {found=1} END{exit !found}'; then
    echo 'UDP 21116 уже занят. Остановка.'; return 1
  fi
}
check_ports
LOCAL_IP=$(ip -4 route get 192.0.2.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')
[[ -n "$LOCAL_IP" ]] || { echo 'Нет доступного IPv4 для локальных запросов HBBS.'; exit 1; }
if [[ -z "$PUBLIC_HOST" ]]; then
  if python3 - "$LOCAL_IP" <<'PY'
import ipaddress,sys
raise SystemExit(0 if ipaddress.IPv4Address(sys.argv[1]).is_global else 1)
PY
  then PUBLIC_HOST=$LOCAL_IP; else echo 'Локальный IPv4 не публичный. Передайте --server-address ПУБЛИЧНЫЙ_IP_ИЛИ_ДОМЕН'; exit 1; fi
fi
python3 - "$PUBLIC_HOST" "$LOCAL_IP" <<'PY'
import ipaddress,re,sys
public,local=sys.argv[1:]
assert not ipaddress.IPv4Address(local).is_loopback, 'Non-loopback local IPv4 required'
try: ip=ipaddress.IPv4Address(public)
except ValueError:
    valid=(len(public)<=253 and '.' in public and not re.fullmatch(r'[0-9.]+',public) and all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',x) for x in public.rstrip('.').split('.')) and not public.endswith('.'))
    if not valid: raise SystemExit('Некорректный IPv4 или DNS-адрес. Укажите адрес без https:// и без порта.')
else:
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast: raise SystemExit('Некорректный адрес сервера.')
PY

echo '2/6. Подготовка памяти, исходного кода и проверенного патча.'
MEM_MAX=650M; SWAP_MAX=1100M
if [[ $RAM -ge 1700 ]]; then MEM_MAX=1300M; fi
if [[ $RAM -ge 3400 ]]; then MEM_MAX=2200M; fi
if [[ $RAM -lt 1700 && $(awk '/SwapTotal:/ {print $2}' /proc/meminfo) -lt 1048576 ]]; then
  SWAP_FILE=$(mktemp /var/tmp/rustdesk-fresh-swap.XXXXXXXX)
  chmod 0600 "$SWAP_FILE"
  fallocate -l 1280M "$SWAP_FILE"
  mkswap "$SWAP_FILE" >/dev/null
  swapon "$SWAP_FILE" || { echo 'VPS не разрешает включить временный swap. Не начинаю компиляцию на малом объёме RAM.'; exit 1; }
  SWAP_ACTIVE=1
fi

base64 -d > "$BUILD_TMP/payload.tar.gz" <<'PAYLOAD_BASE64'
__PAYLOAD_BASE64__
PAYLOAD_BASE64
printf '%s  %s\n' '__PAYLOAD_SHA256__' "$BUILD_TMP/payload.tar.gz" | sha256sum -c -
mkdir -p "$BUILD_TMP/payload"
tar -xzf "$BUILD_TMP/payload.tar.gz" -C "$BUILD_TMP/payload"
PAYLOAD=$BUILD_TMP/payload
SOURCE=$BUILD_TMP/source
EXPECTED=73523b31cfd25d77dee862e6fc9f5e1fb5e485ef
git clone --depth 1 --branch 1.1.16 https://github.com/rustdesk/rustdesk-server.git "$SOURCE"
[[ $(git -C "$SOURCE" rev-parse HEAD) = "$EXPECTED" ]] || { echo 'Коммит тега 1.1.16 отличается от проверенного. Остановка.'; exit 1; }
git -C "$SOURCE" apply --check "$PAYLOAD/server/allowlist.patch"
git -C "$SOURCE" apply "$PAYLOAD/server/allowlist.patch"
git -C "$SOURCE" submodule update --init --recursive --depth 1

export RUSTUP_HOME="$BUILD_TMP/rustup" CARGO_HOME="$BUILD_TMP/cargo" CARGO_TARGET_DIR="$BUILD_TMP/target"
RUSTUP_BASE=https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu
curl --proto '=https' --tlsv1.2 --fail --location --retry 2 "$RUSTUP_BASE/rustup-init" -o "$BUILD_TMP/rustup-init"
curl --proto '=https' --tlsv1.2 --fail --location --retry 2 "$RUSTUP_BASE/rustup-init.sha256" -o "$BUILD_TMP/rustup-init.sha256"
RUSTUP_HASH=$(awk 'NR==1 {print $1}' "$BUILD_TMP/rustup-init.sha256")
[[ "$RUSTUP_HASH" =~ ^[a-fA-F0-9]{64}$ ]] || { echo 'Не удалось проверить Rustup.'; exit 1; }
printf '%s  %s\n' "$RUSTUP_HASH" "$BUILD_TMP/rustup-init" | sha256sum -c -
chmod 0700 "$BUILD_TMP/rustup-init"
"$BUILD_TMP/rustup-init" -y --no-modify-path --profile minimal --default-toolchain 1.90.0
[[ $(df -Pm "$BUILD_TMP" | awk 'END{print $4}') -ge 2100 ]] || { echo 'Для компиляции осталось менее 2100 MiB. Остановка.'; exit 1; }

echo "3/6. Сборка HBBS и HBBr: один поток, CPU до 75%, память до $MEM_MAX. Не закрывайте SSH."
(
  while sleep 3; do
    if [[ $(df -Pm "$BUILD_TMP" | awk 'END{print $4}') -lt 800 ]]; then
      echo 'Резерв свободного места 800 MiB: останавливаю сборку.' >&2
      systemctl stop "$UNIT" || true
      break
    fi
  done
) &
MONITOR=$!
systemd-run --unit="$UNIT" --wait --pipe --collect \
  --property=MemoryMax="$MEM_MAX" --property=MemorySwapMax="$SWAP_MAX" --property=CPUQuota=75% \
  --property=Nice=15 --property=IOSchedulingClass=idle --property=OOMPolicy=stop \
  --working-directory="$SOURCE" \
  --setenv=RUSTUP_HOME="$RUSTUP_HOME" --setenv=CARGO_HOME="$CARGO_HOME" --setenv=CARGO_TARGET_DIR="$CARGO_TARGET_DIR" \
  --setenv=CARGO_BUILD_JOBS=1 --setenv=CARGO_INCREMENTAL=0 \
  --setenv=CARGO_PROFILE_RELEASE_LTO=false --setenv=CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
  --setenv=CARGO_PROFILE_RELEASE_DEBUG=0 --setenv=CARGO_NET_GIT_FETCH_WITH_CLI=true \
  "$CARGO_HOME/bin/cargo" +1.90.0 build --release --locked --bin hbbs --bin hbbr -j 1 2>&1 | tee "$LOG"
kill "$MONITOR" 2>/dev/null || true; wait "$MONITOR" 2>/dev/null || true; MONITOR=''

echo '4/6. Тестирование регистрации, удаления ID и запуска relay на изолированной сети.'
unshare --net -- bash -c 'ip link set lo up; ip address add 192.0.2.1/32 dev lo; export RD_SMOKE_LOCAL=192.0.2.1; exec python3 "$1" "$2" "$3"' _ \
  "$PAYLOAD/server/smoke_test.py" "$CARGO_TARGET_DIR/release/hbbs" "$CARGO_TARGET_DIR/release/hbbr" 2>&1 | tee -a "$LOG"
python3 -m py_compile "$PAYLOAD/panel/panel.py"
assert_fresh
check_ports

echo '5/6. Установка рабочих файлов и служб под отдельными пользователями.'
INSTALLING=1
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin rustdesk
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin rustdesk-panel
install -d -o root -g root -m 0755 /opt/rustdesk /opt/rustdesk-panel /opt/rustdesk/source
install -d -o rustdesk -g rustdesk -m 0750 /var/lib/rustdesk /var/log/rustdesk
install -d -o rustdesk-panel -g rustdesk-panel -m 0750 /var/lib/rustdesk-panel
install -o root -g root -m 0755 "$CARGO_TARGET_DIR/release/hbbs" "$CARGO_TARGET_DIR/release/hbbr" /opt/rustdesk/
install -o root -g root -m 0644 "$PAYLOAD/panel/panel.py" "$PAYLOAD/panel/index.html" "$PAYLOAD/panel/style.css" "$PAYLOAD/panel/app.js" /opt/rustdesk-panel/
install -o root -g root -m 0644 "$PAYLOAD/server/allowlist.patch" "$PAYLOAD/server/smoke_test.py" "$PAYLOAD/LICENSE" /opt/rustdesk/source/
cat > /opt/rustdesk/source/README.txt <<'SOURCE_INFO'
RustDesk Server OSS 1.1.16, upstream commit:
73523b31cfd25d77dee862e6fc9f5e1fb5e485ef
https://github.com/rustdesk/rustdesk-server
Licensed under AGPL-3.0; see LICENSE.

Corresponding source: checkout that commit with the pinned recursive submodules,
apply allowlist.patch, use Rust 1.90.0 and:
cargo build --release --locked --bin hbbs --bin hbbr
The installer uses one job and disables LTO for low-memory VPS builds.
Make the corresponding source available to users interacting with the modified
server over the network as required by the AGPL. Share the source and patch,
never the private keys, live database, authorization list or panel credentials.

Scope: server registration and rendezvous to an allowed target ID are gated.
Standard RustDesk clients do not authenticate the initiator ID in these HBBS
requests; this is NOT source-device authentication or revocation of established
P2P sessions. Use strong client passwords, 2FA and authenticated network access
such as a per-device-key VPN if strict client identity enforcement is needed.
SOURCE_INFO
chmod 0644 /opt/rustdesk/source/README.txt
printf '{}\n' > "$BUILD_TMP/access.json"
install -o rustdesk-panel -g rustdesk-panel -m 0640 "$BUILD_TMP/access.json" /var/lib/rustdesk-panel/access.json
install -o rustdesk -g rustdesk -m 0640 /dev/null /var/log/rustdesk/denied.log

# Generate the same Ed25519 key format as RustDesk's upstream gen_sk using libsodium.
# No secret is printed. The database directory is group-readable, but the secret key is not.
python3 - <<'PY'
import base64, ctypes, ctypes.util, os, pwd
from pathlib import Path
lib=ctypes.util.find_library('sodium')
if not lib: raise SystemExit('libsodium not found')
sodium=ctypes.CDLL(lib)
sodium.sodium_init.restype=ctypes.c_int
if sodium.sodium_init()<0: raise SystemExit('libsodium init failed')
sodium.crypto_sign_keypair.argtypes=[ctypes.c_void_p,ctypes.c_void_p]
sodium.crypto_sign_keypair.restype=ctypes.c_int
for _ in range(300):
    pk=(ctypes.c_ubyte*32)(); sk=(ctypes.c_ubyte*64)()
    if sodium.crypto_sign_keypair(pk,sk)!=0: raise SystemExit('Key generation failed')
    pub=base64.b64encode(bytes(pk)); secret=base64.b64encode(bytes(sk))
    if b'/' not in pub and b':' not in pub: break
else: raise SystemExit('Could not generate compatible public key')
assert bytes(sk)[32:]==bytes(pk),'Unexpected Ed25519 secret-key format'
account=pwd.getpwnam('rustdesk'); root=Path('/var/lib/rustdesk')
for name,value,mode in [('id_ed25519',secret,0o600),('id_ed25519.pub',pub,0o640)]:
    fd=os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode)
    with os.fdopen(fd,'wb') as file:
        os.fchown(file.fileno(),account.pw_uid,account.pw_gid); os.fchmod(file.fileno(),mode)
        file.write(value); file.flush(); os.fsync(file.fileno())
PY

PANEL_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')
HASH=$(printf '%s' "$PANEL_PASSWORD" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
printf 'PANEL_PASSWORD_HASH=%s\nPANEL_HBBS_ADDRESS=%s\n' "$HASH" "$LOCAL_IP" > /etc/rustdesk-panel.env
chmod 0600 /etc/rustdesk-panel.env
unset HASH

cat > /etc/systemd/system/rustdesksignal.service <<UNITFILE
[Unit]
Description=RustDesk OSS HBBS with ID allowlist
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=rustdesk
Group=rustdesk
SupplementaryGroups=rustdesk-panel
WorkingDirectory=/var/lib/rustdesk
StateDirectory=rustdesk
StateDirectoryMode=0750
LogsDirectory=rustdesk
LogsDirectoryMode=0750
Environment=RD_PANEL_ACCESS_FILE=/var/lib/rustdesk-panel/access.json
Environment=RD_PANEL_DENIED_LOG=/var/log/rustdesk/denied.log
Environment=DB_URL=/var/lib/rustdesk/db_v2.sqlite3
ExecStart=/opt/rustdesk/hbbs -r ${PUBLIC_HOST}:21117 -k _
Restart=on-failure
RestartSec=3
UMask=0027
LimitNOFILE=65536
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ReadOnlyPaths=/var/lib/rustdesk-panel
RestrictSUIDSGID=yes
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
UNITFILE

cat > /etc/systemd/system/rustdeskrelay.service <<'UNITFILE'
[Unit]
Description=RustDesk OSS HBBr relay
After=network-online.target rustdesksignal.service
Wants=network-online.target rustdesksignal.service

[Service]
Type=simple
User=rustdesk
Group=rustdesk
WorkingDirectory=/var/lib/rustdesk
StateDirectory=rustdesk
StateDirectoryMode=0750
ExecStart=/opt/rustdesk/hbbr -k _
Restart=on-failure
RestartSec=3
UMask=0027
LimitNOFILE=65536
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
UNITFILE

cat > /etc/systemd/system/rustdesk-panel.service <<'UNITFILE'
[Unit]
Description=RustDesk independent web panel
After=rustdesksignal.service rustdeskrelay.service
Wants=rustdesksignal.service rustdeskrelay.service

[Service]
Type=simple
User=rustdesk-panel
Group=rustdesk-panel
SupplementaryGroups=rustdesk
WorkingDirectory=/opt/rustdesk-panel
StateDirectory=rustdesk-panel
StateDirectoryMode=0750
EnvironmentFile=/etc/rustdesk-panel.env
Environment=PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/python3 /opt/rustdesk-panel/panel.py
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ReadOnlyPaths=/var/lib/rustdesk /var/log/rustdesk
InaccessiblePaths=/var/lib/rustdesk/id_ed25519
RestrictSUIDSGID=yes
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
UNITFILE
chmod 0644 /etc/systemd/system/rustdesksignal.service /etc/systemd/system/rustdeskrelay.service /etc/systemd/system/rustdesk-panel.service

cat > /etc/logrotate.d/rustdesk-fresh-denied <<'CONF'
/var/log/rustdesk/denied.log {
    su rustdesk rustdesk
    size 1M
    rotate 3
    missingok
    notifempty
    compress
    create 0640 rustdesk rustdesk
}
CONF
chmod 0644 /etc/logrotate.d/rustdesk-fresh-denied

# A root-only password reset utility; the password hash is preserved across normal restarts.
cat > /opt/rustdesk-panel/reset-password.sh <<'RESET'
#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $(id -u) = 0 ]] || { echo 'Run as root.'; exit 1; }
PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')
HASH=$(printf '%s' "$PASSWORD" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
python3 - "$HASH" <<'PY'
import os,sys,tempfile
from pathlib import Path
p=Path('/etc/rustdesk-panel.env'); lines=p.read_text().splitlines(); key='PANEL_PASSWORD_HASH='
assert sum(x.startswith(key) for x in lines)==1,'Invalid configuration'
content='\n'.join(key+sys.argv[1] if x.startswith(key) else x for x in lines)+'\n'
with tempfile.NamedTemporaryFile(dir=p.parent,prefix='.rustdesk-panel-',delete=False) as f:
    os.fchmod(f.fileno(),0o600); f.write(content.encode()); f.flush(); os.fsync(f.fileno()); temp=f.name
os.replace(temp,p)
PY
systemctl restart rustdesk-panel.service
printf 'Логин: admin\nНовый пароль: %s\n' "$PASSWORD"
RESET
chmod 0700 /opt/rustdesk-panel/reset-password.sh

echo '6/6. Проверка реальных служб и разрешений, включение автозапуска.'
systemctl daemon-reload
systemctl start rustdesksignal.service
systemctl start rustdeskrelay.service
sleep 3
systemctl is-active --quiet rustdesksignal.service
systemctl is-active --quiet rustdeskrelay.service

# Check real DB access and atomic policy replacement using the non-root panel account.
PANEL_UID=$(id -u rustdesk-panel); PANEL_GID=$(id -g rustdesk-panel); RD_UID=$(id -u rustdesk); RD_GID=$(id -g rustdesk)
setpriv --reuid="$PANEL_UID" --regid="$PANEL_GID" --groups="$RD_GID" -- env PANEL_HBBS_ADDRESS="$LOCAL_IP" PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY'
import runpy,os,socket
assert not os.access('/var/lib/rustdesk/id_ed25519',os.R_OK), 'Panel can read private key'
app=runpy.run_path('/opt/rustdesk-panel/panel.py',run_name='probe')
assert app['peer_rows']()==[], 'Fresh database is not empty'
assert app['policy_read']()=={}, 'Fresh policy is not empty'
app['policy_write']({})
assert app['online_batch'](['fresh-install-probe'])=={'fresh-install-probe':False}, 'Fresh HBBS status query failed'
for port in (21117,21118,21119):
    with socket.create_connection(('127.0.0.1',port),timeout=4): pass
print('База читается, приватный ключ недоступен панели, HBBS/HBBr отвечают.')
PY
setpriv --reuid="$RD_UID" --regid="$RD_GID" --groups="$PANEL_GID" -- python3 - <<'PY'
import json
with open('/var/lib/rustdesk-panel/access.json') as f: assert json.load(f)=={}
print('HBBS может читать атомарно обновлённый белый список.')
PY
systemctl start rustdesk-panel.service
sleep 12
for name in rustdesksignal rustdeskrelay rustdesk-panel; do systemctl is-active --quiet "$name.service"; done
PANEL_TEST_PASSWORD="$PANEL_PASSWORD" python3 - <<'PY'
import base64,json,os,urllib.request,urllib.error
base='http://127.0.0.1:8080'
try: urllib.request.urlopen(base+'/',timeout=5)
except urllib.error.HTTPError as error: assert error.code==401
else: raise RuntimeError('Panel authentication is not enabled')
auth=base64.b64encode(('admin:'+os.environ['PANEL_TEST_PASSWORD']).encode()).decode()
req=urllib.request.Request(base+'/api/state',headers={'Authorization':'Basic '+auth})
with urllib.request.urlopen(req,timeout=10) as reply: data=json.load(reply)
assert data['policy_ready'] is True and not data['devices'], 'Panel state is invalid'
assert data['services'].get('hbbs') and data['services'].get('hbbr'), 'Panel cannot monitor services'
assert not data.get('error'), data.get('error')
print('Админка отвечает, вход защищён, белый список пуст.')
PY
systemctl enable rustdesksignal.service rustdeskrelay.service rustdesk-panel.service
SUCCESS=1

if [[ $OPEN_UFW = 1 ]]; then
  if command -v ufw >/dev/null && LC_ALL=C ufw status | grep -q '^Status: active'; then
    for spec in 21115/tcp 21116/tcp 21116/udp 21117/tcp; do
      ufw allow "$spec" || echo "Не удалось разрешить $spec в UFW; проверьте вручную."
    done
  else echo 'UFW не активен или не установлен; не меняю firewall.'; fi
fi

PUBLIC_KEY=$(cat /var/lib/rustdesk/id_ed25519.pub)
printf '\nУСТАНОВКА УСПЕШНА\nRustDesk Server OSS 1.1.16 + белый список\nID Server: %s:21116\nRelay Server: %s:21117\nKey (публичный): %s\nAPI Server: оставьте пустым\n\n' "$PUBLIC_HOST" "$PUBLIC_HOST" "$PUBLIC_KEY"
printf 'Админка: http://127.0.0.1:8080/ (через SSH-туннель)\nЛогин: admin\nПароль: %s\n\n' "$PANEL_PASSWORD"
unset PANEL_PASSWORD
echo "SSH-туннель на вашем ПК: ssh -N -L 8080:127.0.0.1:8080 root@$PUBLIC_HOST"
echo 'Если локальный 8080 занят, используйте -L 8081:127.0.0.1:8080 и откройте http://127.0.0.1:8081/'
echo 'Порты VPS/cloud firewall: TCP 21115–21117, UDP 21116. TCP 21118–21119 только для WebSocket; 8080 не открывать.'
echo 'Добавьте нужный RustDesk ID через панель до его регистрации. По умолчанию ни один ID не разрешён.'
echo 'Сброс пароля панели от root: bash /opt/rustdesk-panel/reset-password.sh'
echo "Лог сборки и изолированных тестов: $LOG"
echo 'Исходный патч и лицензия: /opt/rustdesk/source/'
echo 'Белый список контролирует регистрацию и подключения К ID через HBBS, но не аутентифицирует инициатора и не разрывает активные прямые сеансы.'
