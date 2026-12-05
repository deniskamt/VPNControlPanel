#!/usr/bin/env bash
# Установка агента панели на VPN-сервер: Xray-core + агент + systemd-сервис.
#
#   AGENT_TOKEN=<токен из панели> PANEL_URL=https://panel.example.com bash install_agent.sh
#
# Этой же командой агент обновляется: скрипт видит, что он уже установлен,
# переиспользует прежний токен и не качает Xray заново.
#
# Переменные:
#   AGENT_TOKEN  — токен из панели. При обновлении можно не указывать:
#                  берётся из agent.env
#   PANEL_URL         — адрес панели, откуда скачивается agent.py
#   AGENT_SOURCE_FILE — путь к уже скачанному agent.py вместо PANEL_URL
#   AGENT_PORT   — порт агента, по умолчанию 8443
#   XRAY_VERSION — версия ядра, по умолчанию последняя
#   XRAY_FORCE=1 — переустановить Xray, даже если он уже стоит

set -euo pipefail

AGENT_TOKEN="${AGENT_TOKEN:-}"
PANEL_URL="${PANEL_URL:-}"
AGENT_SOURCE_FILE="${AGENT_SOURCE_FILE:-}"
AGENT_PORT="${AGENT_PORT:-8443}"
XRAY_VERSION="${XRAY_VERSION:-latest}"
INSTALL_DIR="/opt/vpn-agent"
ENV_FILE="$INSTALL_DIR/agent.env"

# Что это — установка или обновление, решает наличие агента, а не Xray:
# ядро может быть уже поставлено чужим скриптом.
if [[ -f "$ENV_FILE" || -f "$INSTALL_DIR/agent.py" ]]; then
  IS_UPDATE=1
else
  IS_UPDATE=0
fi

# Обновление не должно требовать бегать за токеном: он уже лежит на сервере.
if [[ -z "$AGENT_TOKEN" && -f "$ENV_FILE" ]]; then
  AGENT_TOKEN="$(sed -n 's/^AGENT_TOKEN=//p' "$ENV_FILE" | tail -1)"
  AGENT_PORT="$(sed -n 's/^AGENT_PORT=//p' "$ENV_FILE" | tail -1)"
  AGENT_PORT="${AGENT_PORT:-8443}"
  [[ -n "$AGENT_TOKEN" ]] && echo "==> Обновление: токен взят из ${ENV_FILE}"
fi

if [[ -z "$AGENT_TOKEN" ]]; then
  # Без токена и без agent.env — значит, агента здесь никогда не ставили.
  # Чаще всего это команда обновления, запущенная на сервере панели вместо
  # VPN-сервера, поэтому говорим об этом прямо.
  echo "Агент на этом сервере не установлен (нет ${ENV_FILE}), поэтому нужен токен." >&2
  echo >&2
  echo "Если вы хотели обновить агента — запускайте эту команду на VPN-сервере," >&2
  echo "а не на сервере панели." >&2
  echo "Если это первая установка — возьмите готовую команду с токеном в панели:" >&2
  echo "  «Серверы» → у нужного сервера кнопка «Установка»." >&2
  exit 1
fi
if [[ -z "$PANEL_URL" && -z "$AGENT_SOURCE_FILE" ]]; then
  echo "Задайте PANEL_URL (адрес панели) или AGENT_SOURCE_FILE (готовый agent.py)" >&2
  exit 1
fi
if [[ -n "$AGENT_SOURCE_FILE" && ( ! -f "$AGENT_SOURCE_FILE" || ! -r "$AGENT_SOURCE_FILE" ) ]]; then
  echo "Не удалось прочитать файл агента: $AGENT_SOURCE_FILE" >&2
  exit 1
fi
if [[ "$EUID" -ne 0 ]]; then
  echo "Запускать нужно от root" >&2
  exit 1
fi

echo "==> Ставим зависимости"
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  # На свежем сервере первые минуты пакеты держит автообновление системы
  # (unattended-upgrades). Ждём его, а не падаем: прерывать его нельзя.
  waited=0
  while fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock >/dev/null 2>&1; do
    if [ "$waited" -eq 0 ]; then
      echo "    система обновляется сама — ждём, пока закончит (обычно 2–10 минут)"
    fi
    if [ "$waited" -ge 1200 ]; then
      echo "Менеджер пакетов занят больше 20 минут — запустите скрипт ещё раз позже" >&2
      exit 1
    fi
    sleep 10
    waited=$((waited + 10))
  done
  APT_WAIT="-o DPkg::Lock::Timeout=600"
  apt-get $APT_WAIT update -qq
  apt-get $APT_WAIT install -y -qq curl unzip ca-certificates python3 python3-venv >/dev/null
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q curl unzip ca-certificates python3 >/dev/null
else
  echo "Неизвестный дистрибутив: поставьте curl, unzip и python3 вручную" >&2
  exit 1
fi

if [[ -x /usr/local/bin/xray && "${XRAY_FORCE:-0}" != "1" ]]; then
  echo "==> Xray уже установлен ($(/usr/local/bin/xray version 2>/dev/null | head -1))"
  echo "    пропускаем скачивание; XRAY_FORCE=1 — переустановить"
  SKIP_XRAY=1
else
  SKIP_XRAY=0
fi

echo "==> Определяем архитектуру"
case "$(uname -m)" in
  x86_64|amd64)  XRAY_ASSET="Xray-linux-64.zip" ;;
  aarch64|arm64) XRAY_ASSET="Xray-linux-arm64-v8a.zip" ;;
  armv7l)        XRAY_ASSET="Xray-linux-arm32-v7a.zip" ;;
  *) echo "Неподдерживаемая архитектура: $(uname -m)" >&2; exit 1 ;;
esac

if [[ "$SKIP_XRAY" == "0" ]]; then
echo "==> Ставим Xray-core ($XRAY_ASSET)"
if [[ "$XRAY_VERSION" == "latest" ]]; then
  XRAY_URL="https://github.com/XTLS/Xray-core/releases/latest/download/${XRAY_ASSET}"
else
  XRAY_URL="https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${XRAY_ASSET}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
curl -fsSL "$XRAY_URL" -o "$TMP_DIR/xray.zip"
unzip -oq "$TMP_DIR/xray.zip" -d "$TMP_DIR/xray"
install -m 755 "$TMP_DIR/xray/xray" /usr/local/bin/xray
mkdir -p /usr/local/share/xray /usr/local/etc/xray
for asset in geoip.dat geosite.dat; do
  [[ -f "$TMP_DIR/xray/$asset" ]] && install -m 644 "$TMP_DIR/xray/$asset" /usr/local/share/xray/
done
else
  mkdir -p /usr/local/share/xray /usr/local/etc/xray
fi

# Hysteria2 — второе ядро, для сетей с потерями. Ставим всегда: подключение
# на нём может появиться в панели позже, а идти на сервер второй раз ради
# одного бинарника не хочется. Не скачался — не беда: агент (с версии 7)
# докачает его сам, когда панель пришлёт подключение Hysteria2.
case "$(uname -m)" in
  x86_64|amd64)  HYSTERIA_ASSET="hysteria-linux-amd64" ;;
  aarch64|arm64) HYSTERIA_ASSET="hysteria-linux-arm64" ;;
  armv7l)        HYSTERIA_ASSET="hysteria-linux-armv7" ;;
  *)             HYSTERIA_ASSET="" ;;
esac
if [[ -n "$HYSTERIA_ASSET" ]]; then
  echo "==> Ставим Hysteria2 ($HYSTERIA_ASSET)"
  HYSTERIA_URL="https://github.com/apernet/hysteria/releases/latest/download/${HYSTERIA_ASSET}"
  if curl -fsSL "$HYSTERIA_URL" -o /tmp/hysteria.bin; then
    install -m 755 /tmp/hysteria.bin /usr/local/bin/hysteria
    rm -f /tmp/hysteria.bin
  else
    echo "   не скачался — агент попробует снова, когда понадобится Hysteria2" >&2
  fi
fi

download_agent_chunks() (
  local url="$1" destination="$2" metadata expected size part offset end received status
  metadata="$(curl -fsSL --connect-timeout 8 --max-time 12 "${url}.meta")" || return 1
  if [[ ! "$metadata" =~ ^([a-f0-9]{64})[[:space:]]([1-9][0-9]*)$ ]]; then
    echo "    Панель вернула неверный размер или контрольную сумму агента" >&2
    return 1
  fi
  expected="${BASH_REMATCH[1]}"
  size="${BASH_REMATCH[2]}"
  part="$(mktemp "${destination}.part.XXXXXX")" || return 1
  trap 'rm -f -- "$part"' EXIT
  : > "$destination" || return 1
  for ((offset = 0; offset < size; offset += 8192)); do
    end=$((offset + 8191))
    if (( end >= size )); then end=$((size - 1)); fi
    status="$(curl -fsSL --connect-timeout 8 --max-time 15 --retry 1 --retry-max-time 20 \
      -H 'Accept-Encoding: identity' --range "${offset}-${end}" \
      --output "$part" --write-out '%{http_code}' "$url")" || return 1
    received="$(wc -c < "$part")" || return 1
    if [[ "$status" != 206 ]] || (( received != end - offset + 1 )); then
      echo "    Сервер не отдал ожидаемый диапазон ${offset}–${end}" >&2
      return 1
    fi
    cat "$part" >> "$destination" || return 1
  done
  if ! printf '%s  %s\n' "$expected" "$destination" | sha256sum --check --status; then
    echo "    Контрольная сумма agent.py не совпала. Повторите установку после обновления панели." >&2
    return 1
  fi
)

echo "==> Ставим агента в $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"
NEW_AGENT="$INSTALL_DIR/agent.py.new"
if [[ -n "$AGENT_SOURCE_FILE" ]]; then
  echo "    Берём agent.py из локального файла"
  if ! cp -- "$AGENT_SOURCE_FILE" "$NEW_AGENT"; then
    rm -f "$NEW_AGENT"
    echo "Не удалось скопировать файл агента: $AGENT_SOURCE_FILE" >&2
    exit 1
  fi
else
  AGENT_URL="${PANEL_URL%/}/install/agent.py"
  echo "    Скачиваем agent.py с панели"
  if ! curl -fsSL --connect-timeout 8 --max-time 25 "$AGENT_URL" -o "$NEW_AGENT"; then
    echo "    Повторяем скачивание частями по 8 КиБ"
    if ! download_agent_chunks "$AGENT_URL" "$NEW_AGENT"; then
      rm -f "$NEW_AGENT"
      echo "Не удалось скачать agent.py с панели. Перенесите полный файл на сервер и укажите AGENT_SOURCE_FILE." >&2
      exit 1
    fi
  fi
fi
if ! grep -q "class XrayProcess" "$NEW_AGENT"; then
  rm -f "$NEW_AGENT"
  echo "Полученный файл не похож на agent.py" >&2
  exit 1
fi

if [[ ! -x "$INSTALL_DIR/venv/bin/pip" ]]; then
  echo "    Создаём виртуальное окружение Python"
  if ! timeout --kill-after=5s 120s python3 -m venv "$INSTALL_DIR/venv"; then
    rm -f "$NEW_AGENT"
    echo "Не удалось создать виртуальное окружение. Проверьте вывод Python выше." >&2
    exit 1
  fi
fi

if ! "$INSTALL_DIR/venv/bin/python" -m py_compile "$NEW_AGENT"; then
  rm -f "$NEW_AGENT"
  echo "Файл агента не прошёл проверку Python" >&2
  exit 1
fi

echo "    Ставим зависимости агента через pip"
# Используем pip из виртуального окружения без отдельной загрузки обновления.
# Диапазоны допускают колёса для свежих версий Python.
# FastAPI 0.165.1 передаёт позиционные аргументы в get_logger, которые
# OpenTelemetry 1.46 больше не принимает. Снимите ограничение после исправления FastAPI.
if ! timeout --kill-after=5s 240s "$INSTALL_DIR/venv/bin/python" -m pip \
    --disable-pip-version-check --timeout 15 --retries 2 install \
    --constraint <(printf '%s\n' 'opentelemetry-api<1.46') \
    "fastapi>=0.115.6,<1" "uvicorn>=0.34.0,<1"; then
  rm -f "$NEW_AGENT"
  echo "Не удалось установить зависимости агента. Проверьте вывод pip и доступ сервера к настроенному индексу Python-пакетов." >&2
  exit 1
fi

# До успешной установки зависимостей оставляем прежний файл агента на месте.
mv "$NEW_AGENT" "$INSTALL_DIR/agent.py"

cat > "$INSTALL_DIR/agent.env" <<EOF
AGENT_TOKEN=${AGENT_TOKEN}
AGENT_PORT=${AGENT_PORT}
XRAY_BIN=/usr/local/bin/xray
XRAY_CONFIG=/usr/local/etc/xray/config.json
XRAY_ASSETS=/usr/local/share/xray
EOF
chmod 600 "$INSTALL_DIR/agent.env"

# Пустой конфиг, чтобы агент стартовал до первой синхронизации с панелью.
if [[ ! -f /usr/local/etc/xray/config.json ]]; then
  cat > /usr/local/etc/xray/config.json <<'EOF'
{
  "log": {"loglevel": "warning"},
  "inbounds": [],
  "outbounds": [{"protocol": "freedom", "tag": "DIRECT"}]
}
EOF
fi

echo "==> Настраиваем systemd"
cat > /etc/systemd/system/vpn-agent.service <<EOF
[Unit]
Description=VPN Panel Node Agent
After=network.target

[Service]
Type=simple
EnvironmentFile=${INSTALL_DIR}/agent.env
ExecStart=${INSTALL_DIR}/venv/bin/python ${INSTALL_DIR}/agent.py
Restart=always
RestartSec=5
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable vpn-agent >/dev/null 2>&1 || true
# Именно restart, а не enable --now: при обновлении уже запущенный сервис
# от --now не перезапустится и продолжит работать на прежнем agent.py.
systemctl restart vpn-agent
sleep 2
systemctl --no-pager --lines=10 status vpn-agent || true

if [[ "$IS_UPDATE" == "1" ]]; then
  cat <<EOF

==> Агент обновлён и перезапущен. Порт ${AGENT_PORT}, токен не менялся.
Xray: $(/usr/local/bin/xray version 2>/dev/null | head -1)
Логи агента:  journalctl -u vpn-agent -f
EOF
else
  cat <<EOF

==> Готово.
Агент слушает порт ${AGENT_PORT}.

ВАЖНО: закройте этот порт для всех, кроме адреса панели, например:
  ufw allow from <IP панели> to any port ${AGENT_PORT} proto tcp
  ufw deny ${AGENT_PORT}/tcp

Логи агента:  journalctl -u vpn-agent -f
EOF
fi
