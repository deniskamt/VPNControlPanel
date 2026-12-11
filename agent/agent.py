"""Агент ноды: единственное, что ставится на VPN-сервер.

Задачи агента:
  * принимать конфиг Xray от панели и применять его;
  * держать Xray живым (запускает его как дочерний процесс — systemd для
    самого Xray не нужен, агент и есть супервизор);
  * отдавать панели статистику трафика по пользователям и метрики сервера.

Зависимости: fastapi + uvicorn. Xray-ядро ставится отдельно (см.
scripts/install_agent.sh).

Запуск:
    AGENT_TOKEN=... python3 agent.py

Авторизация — общий bearer-токен, который панель хранит в поле node.agent_token.
Порт агента НЕ должен торчать в интернет: закройте его файрволом на все
адреса, кроме адреса панели.
"""

from __future__ import annotations

import concurrent.futures
import hmac
import ipaddress
import platform
import secrets
import shutil
import tempfile
import zipfile
import json
import os
import re
import socket
import ssl
import subprocess
import threading
import urllib.request
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional

import uvicorn
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query

# Версия агента. Увеличивается при каждом изменении этого файла: панель
# сравнивает её со своей и показывает, на каких нодах агент устарел.
AGENT_VERSION = 12

AGENT_TOKEN = os.getenv("AGENT_TOKEN", "")
AGENT_HOST = os.getenv("AGENT_HOST", "0.0.0.0")
AGENT_PORT = int(os.getenv("AGENT_PORT", "8443"))
XRAY_BIN = os.getenv("XRAY_BIN", "/usr/local/bin/xray")
XRAY_CONFIG = Path(os.getenv("XRAY_CONFIG", "/usr/local/etc/xray/config.json"))
XRAY_ASSETS = os.getenv("XRAY_ASSETS", "/usr/local/share/xray")
XRAY_API = os.getenv("XRAY_API", "127.0.0.1:10085")
ACCESS_LOG = Path(os.getenv("XRAY_ACCESS_LOG", "/usr/local/etc/xray/access.log"))
# Сколько байт с конца access-лога читать при подсчёте устройств.
ACCESS_TAIL_BYTES = int(os.getenv("XRAY_ACCESS_TAIL", str(2 * 1024 * 1024)))
# Куда складывать вывод ядра, чтобы при падении было что показать панели.
STDOUT_LOG = Path(os.getenv("XRAY_STDOUT_LOG", "/usr/local/etc/xray/xray-stdout.log"))
# Hysteria2 — отдельный процесс рядом с Xray: QUIC, свой конфиг, свои
# счётчики. Его может не быть на ноде вовсе — тогда агент просто не станет
# его запускать, а панель увидит это в ошибке при заливке конфига.
HYSTERIA_BIN = os.getenv("HYSTERIA_BIN", "/usr/local/bin/hysteria")
HYSTERIA_CONFIG = Path(
    os.getenv("HYSTERIA_CONFIG", "/usr/local/etc/xray/hysteria.json")
)
HYSTERIA_STDOUT_LOG = Path(
    os.getenv("HYSTERIA_STDOUT_LOG", "/usr/local/etc/xray/hysteria-stdout.log")
)
HYSTERIA_CERT = Path(os.getenv("HYSTERIA_CERT", "/usr/local/etc/xray/hysteria.crt"))
HYSTERIA_KEY = Path(os.getenv("HYSTERIA_KEY", "/usr/local/etc/xray/hysteria.key"))

SSL_CERTFILE = os.getenv("SSL_CERTFILE", "")
SSL_KEYFILE = os.getenv("SSL_KEYFILE", "")

_core_lock = threading.Lock()


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    xray.start()
    # Конфиг Hysteria2 мог остаться с прошлого запуска — поднимаем и её,
    # иначе после перезагрузки сервера протокол молча пропал бы.
    hysteria.start()
    stopping = threading.Event()
    watchdog = threading.Thread(target=_watch_xray, args=(stopping,), daemon=True)
    watchdog.start()
    try:
        yield
    finally:
        stopping.set()
        watchdog.join()
        hysteria.stop()
        xray.stop()


app = FastAPI(
    title="VPN Panel Node Agent", docs_url=None, redoc_url=None, lifespan=lifespan
)


def require_token(authorization: str = Header(default="")) -> None:
    if not AGENT_TOKEN:
        raise HTTPException(500, "AGENT_TOKEN не задан на ноде")
    # Сравнение в постоянном времени, чтобы токен нельзя было подобрать по таймингу.
    if not hmac.compare_digest(authorization, f"Bearer {AGENT_TOKEN}"):
        raise HTTPException(401, "Неверный токен")


def _meaningful_output(text: str, limit: int = 1200) -> str:
    """Выжимка из вывода ядра: только то, что объясняет отказ.

    Приветствие с версией и строки [Info] о чтении конфига ничего не говорят,
    а вытесняют собой саму причину.
    """
    noise = ("Penetrates Everything", "A unified platform", "[Info]", "[Debug]")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    meaningful = [
        line
        for line in lines
        if not line.startswith("Xray ") and not any(bit in line for bit in noise)
    ]
    return " ".join(meaningful or lines)[-limit:]


class XrayProcess:
    """Супервизор дочернего процесса Xray."""

    def __init__(self) -> None:
        self.process: Optional[subprocess.Popen] = None
        self.started_at: Optional[float] = None
        self.last_error: str = ""
        self.config_hash: str = ""
        # Путь берётся из применённого конфига: панель решает, куда Xray
        # пишет access-лог, и агент должен читать именно этот файл.
        self.access_log: Path = ACCESS_LOG
        self._log_handle = None

    @property
    def running(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def version(self) -> str:
        try:
            output = subprocess.run(
                [XRAY_BIN, "version"], capture_output=True, text=True, timeout=10
            ).stdout
        except (OSError, subprocess.SubprocessError) as exc:
            self.last_error = str(exc)
            return ""
        match = re.search(r"Xray\s+([0-9][^\s(]*)", output)
        return match.group(1) if match else output.strip().splitlines()[0][:32]

    def start(self) -> None:
        if self.running:
            return
        if not XRAY_CONFIG.exists():
            self.last_error = f"нет конфига {XRAY_CONFIG}"
            return

        env = dict(os.environ, XRAY_LOCATION_ASSET=XRAY_ASSETS)
        # Вывод ядра пишем в файл, а не в трубу: причину падения Xray печатает
        # в stdout, и раньше она пропадала в DEVNULL, оставляя бесполезное
        # «xray упал». Труба тут не годится — при работе ядро пишет много,
        # буфер заполнится и процесс встанет.
        try:
            STDOUT_LOG.parent.mkdir(parents=True, exist_ok=True)
            self._log_handle = open(STDOUT_LOG, "wb")
        except OSError:
            self._log_handle = None

        try:
            self.process = subprocess.Popen(
                [XRAY_BIN, "run", "-config", str(XRAY_CONFIG)],
                env=env,
                stdout=self._log_handle or subprocess.DEVNULL,
                stderr=subprocess.STDOUT if self._log_handle else subprocess.DEVNULL,
            )
        except OSError as exc:
            self.last_error = f"не удалось запустить xray: {exc}"
            self.process = None
            return

        self.started_at = time.time()
        # Даём ядру мгновение упасть на битом конфиге, чтобы вернуть панели
        # осмысленную ошибку, а не «всё хорошо».
        time.sleep(1.0)
        if not self.running:
            self.last_error = self.output_tail() or (
                "Xray завершился сразу после запуска и ничего не написал; "
                f"его вывод на ноде — {STDOUT_LOG}"
            )
        else:
            self.last_error = ""

    def output_tail(self, limit: int = 1200) -> str:
        """Последние строки вывода ядра — то, что оно сказало перед падением."""
        if not STDOUT_LOG.exists():
            return ""
        try:
            text = STDOUT_LOG.read_text("utf-8", errors="replace")
        except OSError:
            return ""
        return _meaningful_output(text, limit)

    def test_config(self, path: Path) -> str:
        """Проверить конфиг ядром, ничего не запуская.

        `xray run -test` печатает точную причину отказа и выходит. Ошибку в
        конфиге так видно до подмены рабочего файла — Xray даже не
        перезапускается, и клиенты ничего не замечают. Порты при этом не
        занимаются, так что «адрес уже используется» ловится только на
        настоящем старте — для этого проверка и не единственная.
        """
        try:
            result = subprocess.run(
                [XRAY_BIN, "run", "-test", "-config", str(path)],
                capture_output=True,
                text=True,
                timeout=20,
                env=dict(os.environ, XRAY_LOCATION_ASSET=XRAY_ASSETS),
            )
        except (OSError, subprocess.SubprocessError):
            # Не смогли даже спросить ядро — это не повод отвергать конфиг,
            # пусть решает настоящий запуск.
            return ""
        if result.returncode == 0:
            return ""
        return _meaningful_output(result.stdout + result.stderr) or (
            f"xray run -test завершился с кодом {result.returncode}"
        )

    def stop(self) -> None:
        if not self.process:
            return
        self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
        self.process = None
        self.started_at = None
        if self._log_handle is not None:
            try:
                self._log_handle.close()
            finally:
                self._log_handle = None

    def restart(self) -> None:
        self.stop()
        self.start()


xray = XrayProcess()


def _watch_xray(stopping: threading.Event) -> None:
    delay = 5
    retry_at = 0.0
    while not stopping.wait(5):
        with _core_lock:
            if stopping.is_set():
                return
            if xray.running:
                if xray.started_at and time.time() - xray.started_at >= 300:
                    delay, retry_at = 5, 0.0
                continue
            if not XRAY_CONFIG.is_file() or time.monotonic() < retry_at:
                continue
            print("Xray stopped; retrying saved configuration", flush=True)
            xray.restart()
            retry_at = time.monotonic() + delay
            delay = min(delay * 2, 300)


class HysteriaProcess:
    """Супервизор Hysteria2. Устроен проще Xray: конфиг проверяем запуском.

    Отдельный процесс нужен потому, что Hysteria2 — не транспорт Xray, а своё
    ядро: QUIC, свой формат конфига и своя статистика по пользователям.
    """

    def __init__(self) -> None:
        self.process: Optional[subprocess.Popen] = None
        self.last_error: str = ""
        self.stats_url: str = ""
        self.stats_secret: str = ""
        self.install_error: str = ""
        self._install_tried_at: float = 0.0
        self._log_handle = None

    @property
    def available(self) -> bool:
        return Path(HYSTERIA_BIN).exists()

    @property
    def running(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def version(self) -> str:
        if not self.available:
            return ""
        try:
            output = subprocess.run(
                [HYSTERIA_BIN, "version"], capture_output=True, text=True, timeout=10
            ).stdout
        except (OSError, subprocess.SubprocessError):
            return ""
        match = re.search(r"Version:\s*(\S+)", output)
        return match.group(1) if match else ""

    def output_tail(self, limit: int = 1200) -> str:
        if not HYSTERIA_STDOUT_LOG.exists():
            return ""
        try:
            return _meaningful_output(
                HYSTERIA_STDOUT_LOG.read_text("utf-8", errors="replace"), limit
            )
        except OSError:
            return ""

    def stop(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.process = None
        if self._log_handle is not None:
            self._log_handle.close()
            self._log_handle = None

    def start(self) -> None:
        if self.running or not HYSTERIA_CONFIG.exists():
            return
        if not self.available:
            self.last_error = (
                f"нет бинарника {HYSTERIA_BIN}, и скачать его не удалось"
                + (f" ({self.install_error})" if self.install_error else "")
                + " — проверьте, открывается ли с сервера github.com"
            )
            return
        try:
            HYSTERIA_STDOUT_LOG.parent.mkdir(parents=True, exist_ok=True)
            self._log_handle = open(HYSTERIA_STDOUT_LOG, "wb")
        except OSError:
            self._log_handle = None
        try:
            self.process = subprocess.Popen(
                [HYSTERIA_BIN, "server", "-c", str(HYSTERIA_CONFIG)],
                stdout=self._log_handle or subprocess.DEVNULL,
                stderr=subprocess.STDOUT if self._log_handle else subprocess.DEVNULL,
            )
        except OSError as exc:
            self.last_error = f"не удалось запустить hysteria: {exc}"
            self.process = None
            return

        # Даём процессу мгновение упасть на битом конфиге: панели нужна
        # причина, а не «всё хорошо» с мёртвым сервером.
        time.sleep(1.5)
        self.last_error = "" if self.running else (
            self.output_tail() or "hysteria завершился сразу после запуска"
        )

    def restart(self) -> None:
        self.stop()
        self.start()

    def install(self) -> bool:
        """Скачать бинарник Hysteria2, если его нет.

        Скрипт установки ставит его сам, но при сбое скачивания молча идёт
        дальше, а самообновление агента приносит только agent.py. Без этого
        нода с подключением Hysteria2 навсегда оставалась в ошибке.
        """
        if self.available:
            return True
        # Панель повторяет заливку каждый цикл опроса — без паузы при
        # закрытом GitHub каждый её запрос висел бы на скачивании.
        if time.time() - self._install_tried_at < 600:
            return False
        self._install_tried_at = time.time()
        asset = _HYSTERIA_ASSETS.get(platform.machine().lower())
        if not asset:
            self.install_error = f"неизвестная архитектура {platform.machine()}"
            return False
        url = f"https://github.com/apernet/hysteria/releases/latest/download/{asset}"
        target = Path(HYSTERIA_BIN)
        staged = target.with_name(target.name + ".new")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with urllib.request.urlopen(url, timeout=60) as response, open(staged, "wb") as out:
                shutil.copyfileobj(response, out)
            staged.chmod(0o755)
            check = subprocess.run([str(staged), "version"], capture_output=True, text=True, timeout=10)
            if check.returncode != 0:
                raise RuntimeError("скачанный файл не запускается")
            os.replace(staged, target)
        except Exception as exc:  # noqa: BLE001 — любая беда со скачиванием
            staged.unlink(missing_ok=True)
            self.install_error = f"{url}: {exc}"
            return False
        self.install_error = ""
        return True

    def certificate_fingerprint(self) -> str:
        """Отпечаток SHA-256 сертификата — по нему клиент и проверяет сервер.

        Отключать проверку («insecure») больше нельзя: свежие ядра на такой
        конфиг отвечают ошибкой и не поднимают вообще ничего. Вместо этого
        клиенту передаётся отпечаток, и он принимает ровно этот сертификат.
        """
        if not HYSTERIA_CERT.exists():
            return ""
        try:
            result = subprocess.run(
                ["openssl", "x509", "-noout", "-fingerprint", "-sha256",
                 "-in", str(HYSTERIA_CERT)],
                capture_output=True, text=True, timeout=20,
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        # openssl печатает «sha256 Fingerprint=AB:CD:...» — нужна правая часть.
        _, _, value = (result.stdout or "").partition("=")
        return value.strip()

    def ensure_certificate(self, common_name: str) -> str:
        """Самоподписанный сертификат для QUIC.

        Своего домена у ноды обычно нет, а без сертификата Hysteria2 не
        поднимется вовсе. Клиент проверяет его по отпечатку.
        """
        if HYSTERIA_CERT.exists() and HYSTERIA_KEY.exists():
            return ""
        HYSTERIA_CERT.parent.mkdir(parents=True, exist_ok=True)
        try:
            result = subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256",
                    "-days", "3650", "-nodes",
                    "-keyout", str(HYSTERIA_KEY), "-out", str(HYSTERIA_CERT),
                    "-subj", f"/CN={common_name}",
                ],
                capture_output=True, text=True, timeout=60,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return f"не выпустить сертификат для hysteria: {exc}"
        if result.returncode != 0:
            return f"openssl не смог выпустить сертификат: {result.stderr.strip()[:200]}"
        return ""

    def traffic(self, reset: bool = True) -> Dict[str, Dict[str, int]]:
        """Счётчики по пользователям с обнулением — как у Xray.

        В ответе Hysteria2 tx — то, что пользователь отправил, rx — что
        получил (проверено замером: скачивание даёт больший rx).
        """
        if not (self.running and self.stats_url):
            return {}
        try:
            request = urllib.request.Request(
                f"{self.stats_url}/traffic" + ("?clear=1" if reset else ""),
                headers={"Authorization": self.stats_secret},
            )
            with urllib.request.urlopen(request, timeout=5) as response:
                data = json.loads(response.read().decode("utf-8") or "{}")
        except Exception:
            # Статистика — не повод ронять весь ответ агента: Xray-счётчики
            # панель всё равно получит.
            return {}
        return {
            name: {
                "uplink": int(item.get("tx", 0) or 0),
                "downlink": int(item.get("rx", 0) or 0),
            }
            for name, item in data.items()
            if isinstance(item, dict)
        }


_HYSTERIA_ASSETS = {
    "x86_64": "hysteria-linux-amd64", "amd64": "hysteria-linux-amd64",
    "aarch64": "hysteria-linux-arm64", "arm64": "hysteria-linux-arm64",
    "armv7l": "hysteria-linux-armv7",
}

hysteria = HysteriaProcess()


def _same_text(path: Path, text: str) -> bool:
    try:
        return path.read_text(encoding="utf-8") == text
    except OSError:
        return False


def apply_hysteria(config: Optional[Dict[str, Any]]) -> None:
    """Записать конфиг Hysteria2 и перезапустить его.

    None значит «на этой ноде его быть не должно» — тогда процесс глушим,
    иначе выключённое в панели подключение продолжало бы работать.
    """
    if not config:
        hysteria.stop()
        HYSTERIA_CONFIG.unlink(missing_ok=True)
        hysteria.stats_url = ""
        return

    config = dict(config)
    common_name = config.pop("selfSignedFor", "")
    if common_name:
        problem = hysteria.ensure_certificate(str(common_name))
        if problem:
            raise HTTPException(400, problem)
        config["tls"] = {"cert": str(HYSTERIA_CERT), "key": str(HYSTERIA_KEY)}

    stats = config.get("trafficStats") or {}
    hysteria.stats_url = f"http://{stats.get('listen', '')}" if stats.get("listen") else ""
    hysteria.stats_secret = str(stats.get("secret") or "")

    hysteria.install()

    text = json.dumps(config, indent=2, ensure_ascii=False)
    # Тот же конфиг на живом процессе — не трогаем: перезапуск оборвал бы
    # всех, кто сидит на Hysteria2, без всякой пользы.
    if hysteria.running and _same_text(HYSTERIA_CONFIG, text):
        return
    HYSTERIA_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    HYSTERIA_CONFIG.write_text(text, encoding="utf-8")
    hysteria.restart()
    if not hysteria.running:
        raise HTTPException(400, f"Hysteria2 не запустилась: {hysteria.last_error}")


def _read_cpu_times() -> tuple[int, int]:
    with open("/proc/stat", "r", encoding="utf-8") as handle:
        parts = [int(value) for value in handle.readline().split()[1:]]
    idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
    return sum(parts), idle


_cpu_snapshot = _read_cpu_times()


def cpu_percent() -> float:
    """Загрузка CPU между двумя вызовами /health."""
    global _cpu_snapshot
    total, idle = _read_cpu_times()
    prev_total, prev_idle = _cpu_snapshot
    _cpu_snapshot = (total, idle)
    delta_total = total - prev_total
    if delta_total <= 0:
        return 0.0
    return round(100.0 * (1 - (idle - prev_idle) / delta_total), 1)


def mem_percent() -> float:
    values: Dict[str, int] = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as handle:
        for line in handle:
            key, _, rest = line.partition(":")
            values[key] = int(rest.split()[0])
    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", 0)
    if not total:
        return 0.0
    return round(100.0 * (total - available) / total, 1)


def system_uptime() -> int:
    with open("/proc/uptime", "r", encoding="utf-8") as handle:
        return int(float(handle.readline().split()[0]))


@app.get("/health", dependencies=[Depends(require_token)])
def health() -> Dict[str, Any]:
    return {
        "ok": xray.running,
        "agent_version": AGENT_VERSION,
        "xray_running": xray.running,
        "xray_version": xray.version(),
        "config_hash": xray.config_hash,
        "error": xray.last_error,
        "output": xray.output_tail(400),
        "cpu_percent": cpu_percent(),
        "mem_percent": mem_percent(),
        "uptime": system_uptime(),
        "xray_uptime": int(time.time() - xray.started_at) if xray.started_at else 0,
        # Панель по этим полям понимает, есть ли на ноде Hysteria2 и жива ли
        # она: без бинарника подключение просто не поднимется.
        "hysteria_available": hysteria.available,
        "hysteria_running": hysteria.running,
        "hysteria_version": hysteria.version(),
        "hysteria_cert_sha256": hysteria.certificate_fingerprint(),
        "hysteria_error": hysteria.last_error,
    }


def _vless_parts(config):
    """Отделить списки клиентов, сохранив всё остальное для точного сравнения."""
    structure = []
    users = {}
    for inbound in config.get("inbounds", []):
        if inbound.get("protocol") != "vless":
            structure.append(inbound)
            continue
        opts = dict(inbound["settings"])
        clients = opts.pop("clients", [])
        tag = inbound["tag"]
        accounts = {client["email"]: client for client in clients}
        if not tag or tag in users or not all(accounts) or len(accounts) != len(clients):
            raise ValueError("ambiguous VLESS clients")
        users[tag] = accounts
        structure.append({**inbound, "settings": opts})
    return {**config, "inbounds": structure}, users


def _patch_vless(previous, desired):
    """При любом частичном ответе ядра вызывающий загрузит весь проверенный конфиг."""
    try:
        old_structure, old = _vless_parts(previous)
        new_structure, new = _vless_parts(desired)
        if old_structure != new_structure:
            return False
        changes = []
        for inbound in desired.get("inbounds", []):
            tag = inbound.get("tag")
            if inbound.get("protocol") != "vless":
                continue
            remove = [email for email, user in old[tag].items() if new[tag].get(email) != user]
            add = [user for email, user in new[tag].items() if old[tag].get(email) != user]
            if remove or add:
                changes.append((inbound, remove, add))
        if sum(len(remove) + len(add) for _, remove, add in changes) > 32:
            return False
        deadline = time.monotonic() + 10
        with tempfile.TemporaryDirectory() as work:
            for inbound, remove, add in changes:
                tag = inbound["tag"]
                if remove and not _user_command("rmu", [f"-tag={tag}", "--", *remove],
                                                len(remove), deadline):
                    return False
                if add:
                    part = {**inbound, "settings": {**inbound["settings"], "clients": add}}
                    path = Path(work) / "users.json"
                    path.write_text(json.dumps({"inbounds": [part]}), encoding="utf-8")
                    if not _user_command("adu", [str(path)], len(add), deadline):
                        return False
        return xray.running
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        return False


def _user_command(command, args, count, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return False
    result = subprocess.run(
        [XRAY_BIN, "api", command, f"--server={XRAY_API}", *args],
        capture_output=True, text=True, timeout=min(remaining, 5),
    )
    verb = "Added" if command == "adu" else "Removed"
    # Xray может завершиться с кодом 0 даже после частичного применения.
    return result.returncode == 0 and result.stdout.rstrip().endswith(
        f"{verb} {count} user(s) in total."
    )


@app.post("/config", dependencies=[Depends(require_token)])
def apply_config(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    with _core_lock:
        return _apply_config(payload)


def _apply_config(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Проверить и применить конфиг под блокировкой процесса Xray."""
    config = payload.get("config")
    if not isinstance(config, dict):
        raise HTTPException(400, "Ожидается поле config с объектом конфига")

    XRAY_CONFIG.parent.mkdir(parents=True, exist_ok=True)

    # Xray отказывается стартовать, если не может открыть файл access-лога, —
    # каталог под него надо создать заранее, иначе нода ляжет на пустом месте.
    access_log = (config.get("log") or {}).get("access")
    if isinstance(access_log, str) and access_log not in ("", "none"):
        try:
            Path(access_log).parent.mkdir(parents=True, exist_ok=True)
            Path(access_log).touch(exist_ok=True)
        except OSError as exc:
            raise HTTPException(
                400, f"не создать файл access-лога {access_log}: {exc}"
            ) from exc
        xray.access_log = Path(access_log)

    text = json.dumps(config, indent=2, ensure_ascii=False)

    # Тот же конфиг на работающем Xray — перезапуск ничего не даст, а всех
    # подключённых оборвёт. Так бывало каждый цикл опроса: если падала
    # Hysteria2, панель заливала конфиг снова и снова, и Xray на ноде
    # перезапускался раз в минуту. И после самообновления агента тоже.
    if xray.running and _same_text(XRAY_CONFIG, text):
        apply_hysteria(payload.get("hysteria"))
        xray.config_hash = str(payload.get("hash") or "")
        return _applied()

    # Отвергнутый конфиг остаётся на диске: без него причину не воспроизвести
    # руками — рабочий файл к этому моменту уже откачен на прежний.
    # Расширение обязано остаться .json: формат Xray определяет по имени файла
    # и на «config.json.rejected» отвечает «Failed to get format» — то есть
    # забраковал бы любой, даже совершенно исправный конфиг.
    rejected = XRAY_CONFIG.with_name(f"{XRAY_CONFIG.stem}.rejected.json")
    where = f"конфиг сохранён на ноде: {rejected}"

    # Сначала проверка без запуска: ошибку в конфиге ловим до того, как
    # тронули рабочий файл, и Xray продолжает работать как ни в чём не бывало.
    rejected.write_text(text, encoding="utf-8")
    problem = xray.test_config(rejected)
    if problem:
        raise HTTPException(400, f"Конфиг не принят Xray: {problem} ({where})")

    backup = XRAY_CONFIG.with_suffix(".json.bak")
    if XRAY_CONFIG.exists():
        backup.write_text(XRAY_CONFIG.read_text(encoding="utf-8"), encoding="utf-8")

    previous = None
    if payload.get("hot_users") is True and xray.running and backup.exists() and XRAY_CONFIG.exists():
        try:
            previous = json.loads(backup.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass

    # После аварийного рестарта служба должна прочитать целиком новый файл.
    if XRAY_CONFIG.exists():
        shutil.copymode(XRAY_CONFIG, rejected)
    os.replace(rejected, XRAY_CONFIG)
    patched = previous is not None and _patch_vless(previous, config)
    if not patched:
        xray.restart()

    if not xray.running:
        # Запоминаем причину до отката: перезапуск на старом конфиге пройдёт
        # успешно и затрёт last_error, а панели нужна именно первая ошибка.
        reason = xray.last_error or "Xray не запустился"
        rejected.write_text(text, encoding="utf-8")
        if backup.exists():
            # Откатываемся на прошлый рабочий конфиг, чтобы нода не легла.
            XRAY_CONFIG.write_text(backup.read_text(encoding="utf-8"), encoding="utf-8")
            xray.restart()
        raise HTTPException(400, f"Конфиг не принят Xray: {reason} ({where})")

    # Конфиг принят — держать копию отвергнутого незачем.
    rejected.unlink(missing_ok=True)

    # Hysteria2 применяем после Xray: если её конфиг забракован, Xray уже
    # работает на новом и об этом честно скажет исключение.
    apply_hysteria(payload.get("hysteria"))

    xray.config_hash = str(payload.get("hash") or "")
    return _applied()


def _applied() -> Dict[str, Any]:
    return {
        "ok": True,
        "xray_running": xray.running,
        "xray_version": xray.version(),
        "hysteria_running": hysteria.running,
        "hysteria_version": hysteria.version(),
        "hysteria_cert_sha256": hysteria.certificate_fingerprint(),
        "config_hash": xray.config_hash,
    }


@app.post("/restart", dependencies=[Depends(require_token)])
def restart() -> Dict[str, Any]:
    with _core_lock:
        xray.restart()
        return {"ok": xray.running, "error": xray.last_error}


def _exit_for_restart() -> None:
    """Выйти, чтобы systemd поднял агента с новым кодом."""
    time.sleep(1.0)  # успеть отдать ответ панели
    xray.stop()
    # os._exit, а не sys.exit: мы в отдельном потоке, обычный выход его не
    # завершит процесс. Restart=always в юните поднимет агента заново.
    os._exit(0)


@app.post("/update", dependencies=[Depends(require_token)])
def update(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    """Заменить собственный код на присланный панелью и перезапуститься.

    Обновлять агента руками через ssh на каждой ноде — то, из-за чего он
    месяцами остаётся старым, а панель получает бесполезные сообщения об
    ошибках. Код приходит от панели, с которой агент и так связан токеном,
    так что отдельного канала доверия здесь не появляется.
    """
    source = payload.get("source")
    if not isinstance(source, str) or not source.strip():
        raise HTTPException(400, "Ожидается поле source с кодом агента")

    # Две проверки перед подменой: это действительно агент и он хотя бы
    # компилируется. Записать сюда обрывок файла — значит потерять ноду.
    if "class XrayProcess" not in source:
        raise HTTPException(400, "Присланный код не похож на агента")
    try:
        compile(source, "agent.py", "exec")
    except SyntaxError as exc:
        raise HTTPException(400, f"Присланный код не компилируется: {exc}")

    target = Path(__file__).resolve()
    try:
        backup = target.with_suffix(".py.bak")
        backup.write_text(target.read_text(encoding="utf-8"), encoding="utf-8")
        target.write_text(source, encoding="utf-8")
    except OSError as exc:
        raise HTTPException(500, f"не удалось записать {target}: {exc}")

    threading.Thread(target=_exit_for_restart, daemon=True).start()
    return {
        "ok": True,
        "previous_version": AGENT_VERSION,
        "version": payload.get("version"),
        "path": str(target),
        "restarting": True,
    }


def _query_stats(reset: bool) -> Dict[str, int]:
    command = [XRAY_BIN, "api", "statsquery", f"--server={XRAY_API}"]
    if reset:
        command.append("-reset")
    result = subprocess.run(command, capture_output=True, text=True, timeout=20)
    if result.returncode != 0:
        raise HTTPException(503, f"Xray API недоступен: {result.stderr.strip()[:300]}")
    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise HTTPException(503, f"Не разобрать ответ Xray API: {exc}") from exc
    return {
        item["name"]: int(item.get("value", 0) or 0)
        for item in data.get("stat", [])
        if item.get("name")
    }


# Xray пишет строки вида:
# 2026/08/07 21:28:39.492233 from 127.0.0.1:54342 accepted tcp:example.com:443 \
#   [VLESS-REALITY >> DIRECT] email: user_1
# Адрес идёт сразу после "from", без указания протокола; у IPv6 он в скобках.
# Строки служебного api-inbound не содержат email и отсекаются сами.
_ACCESS_RE = re.compile(
    r"^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})[^ ]* from "
    r"(?:tcp:|udp:)?\[?(?P<ip>[0-9a-fA-F.:]+?)\]?:\d+ .*email: (?P<email>\S+)"
)


@app.get("/online", dependencies=[Depends(require_token)])
def online(minutes: int = Query(default=5, ge=1, le=1440)) -> Dict[str, Any]:
    """Кто и с каких адресов подключался за последние `minutes` минут.

    Считается по access-логу Xray. Панель по этим данным показывает число
    устройств и следит за лимитом.
    """
    log_path = xray.access_log
    if not log_path.exists():
        return {"users": {}, "log": str(log_path), "available": False}

    # Читаем хвост файла: лог может быть большим, а нужны свежие строки.
    try:
        with open(log_path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - ACCESS_TAIL_BYTES))
            tail = handle.read().decode("utf-8", "replace")
    except OSError as exc:
        raise HTTPException(503, f"не читается access-лог: {exc}") from exc

    since = time.time() - minutes * 60
    users: Dict[str, set] = {}

    for line in tail.splitlines():
        match = _ACCESS_RE.match(line)
        if not match:
            continue
        try:
            moment = time.mktime(time.strptime(match.group("ts"), "%Y/%m/%d %H:%M:%S"))
        except ValueError:
            continue
        if moment < since:
            continue
        users.setdefault(match.group("email"), set()).add(match.group("ip"))

    return {
        "users": {email: sorted(ips) for email, ips in users.items()},
        "log": str(log_path),
        "available": True,
        "window_minutes": minutes,
    }


@app.get("/stats", dependencies=[Depends(require_token)])
def stats(reset: bool = Query(default=True)) -> Dict[str, Any]:
    """Счётчики трафика.

    reset=true (по умолчанию) обнуляет счётчики в Xray, поэтому панель
    получает дельту с прошлого опроса и просто прибавляет её.
    """
    raw = _query_stats(reset)

    users: Dict[str, Dict[str, int]] = {}
    inbounds: Dict[str, Dict[str, int]] = {}
    total_up = total_down = 0

    for name, value in raw.items():
        parts = name.split(">>>")
        if len(parts) != 4:
            continue
        kind, target, _, direction = parts
        if direction not in ("uplink", "downlink"):
            continue
        if kind == "user":
            users.setdefault(target, {"uplink": 0, "downlink": 0})[direction] += value
        elif kind == "inbound":
            inbounds.setdefault(target, {"uplink": 0, "downlink": 0})[
                direction
            ] += value
            if target != "api":
                if direction == "uplink":
                    total_up += value
                else:
                    total_down += value

    # Счётчики Hysteria2 приходят отдельно — складываем их с Xray, чтобы
    # панель видела один трафик пользователя, а не два по половинке.
    for username, counters in hysteria.traffic(reset).items():
        into = users.setdefault(username, {"uplink": 0, "downlink": 0})
        into["uplink"] += counters["uplink"]
        into["downlink"] += counters["downlink"]
        total_up += counters["uplink"]
        total_down += counters["downlink"]

    return {
        "users": users,
        "inbounds": inbounds,
        "total": {"uplink": total_up, "downlink": total_down},
    }


# --- Проверка маскировочных доменов ------------------------------------------
#
# Годится ли домен для REALITY, зависит от того, откуда смотреть: TLS 1.3,
# HTTP/2, сертификат и задержка у сайта с CDN разные в разных городах.
# Поэтому проверка живёт в агенте — панель спрашивает каждую ноду сама.

PROBE_TIMEOUT = 6.0
PROBE_LIMIT = 80
_HOSTNAME_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _certificate_names(cert: Optional[Dict[str, Any]]) -> List[str]:
    if not cert:
        return []
    names = [value for key, value in cert.get("subjectAltName", ()) if key == "DNS"]
    for field in cert.get("subject", ()):
        for key, value in field:
            if key == "commonName" and value not in names:
                names.append(value)
    return names


def _covers(domain: str, names: List[str]) -> bool:
    for name in names:
        if name == domain:
            return True
        if name.startswith("*.") and domain.endswith(name[1:]) and domain.count(".") == name.count("."):
            return True
    return False


def probe_domain(domain: str) -> Dict[str, Any]:
    """Проверить домен так, как его будет использовать REALITY."""
    result: Dict[str, Any] = {"domain": domain, "ok": False, "ms": None, "note": ""}
    context = ssl.create_default_context()
    context.set_alpn_protocols(["h2", "http/1.1"])
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    started = time.monotonic()
    try:
        with socket.create_connection((domain, 443), timeout=PROBE_TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=domain) as tls:
                result["ms"] = round((time.monotonic() - started) * 1000)
                alpn = tls.selected_alpn_protocol()
                names = _certificate_names(tls.getpeercert())
    except ssl.SSLError as exc:
        reason = getattr(exc, "reason", "") or str(exc)
        if "VERSION" in reason.upper() or "PROTOCOL" in reason.upper():
            result["note"] = "нет TLS 1.3"
        else:
            result["note"] = f"TLS не сложился: {reason}"
        return result
    except socket.timeout:
        result["note"] = "таймаут"
        return result
    except OSError as exc:
        result["note"] = f"недоступен: {exc.strerror or exc}"
        return result

    if alpn != "h2":
        result["note"] = "нет HTTP/2"
    elif not _covers(domain, names):
        result["note"] = "сертификат выписан на другое имя"
    else:
        result["ok"] = True
        result["note"] = "годится"
    return result


@app.post("/probe", dependencies=[Depends(require_token)])
def probe(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    """Проверить список доменов с этой ноды — параллельно, с общим таймаутом."""
    raw = payload.get("domains") or []
    domains = []
    for item in raw[:PROBE_LIMIT]:
        name = str(item).strip().lower()
        # Только имена хостов: ручка не должна становиться сканером чего угодно.
        if _HOSTNAME_RE.match(name) and name not in domains:
            domains.append(name)
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(probe_domain, domains))
    return {"results": results}


# --- Соседи по подсети ---------------------------------------------------------
#
# Самый правдоподобный маскировочный домен — сайт, который живёт в том же
# дата-центре, что и нода: пара «IP хостера + SNI его соседа» выглядит
# обычным трафиком, а пара «IP хостера + SNI корпорации с CDN» — нет.
# Так подбирает домены RealiTLScanner, и это главный совет отчётов осени 2026.
# Скан бережный: только порт 443 своей /24, одно соединение на адрес.

NEIGHBOR_CONNECT_TIMEOUT = 1.5
NEIGHBOR_WORKERS = 64
NEIGHBOR_NAMES_LIMIT = 120
# Своя /24 — это 254 адреса, и соседей там бывает мало. У хостера обычно
# несколько подсетей подряд — смотрим /22 (1022 адреса). Шире не надо:
# дальше это уже не «соседи», и скан становится заметным.
NEIGHBOR_DEFAULT_PREFIX = 22
NEIGHBOR_MIN_PREFIX = 22


def _neighbor_names(ip: str) -> List[str]:
    """Имена из сертификата соседа — если он отдаёт настоящий TLS 1.3."""
    try:
        raw = socket.create_connection((ip, 443), timeout=NEIGHBOR_CONNECT_TIMEOUT)
    except OSError:
        return []
    context = ssl.create_default_context()
    # Имени мы не знаем — его и ищем. Цепочку при этом проверяем: соседи с
    # самоподписанным сертификатом для маскировки не годятся.
    context.check_hostname = False
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2", "http/1.1"])
    try:
        with raw, context.wrap_socket(raw, server_hostname=None) as tls:
            tls.settimeout(PROBE_TIMEOUT)
            if tls.selected_alpn_protocol() != "h2":
                return []
            names = _certificate_names(tls.getpeercert())
    except (OSError, ssl.SSLError, ValueError):
        return []
    result = []
    for name in (item.lower() for item in names):
        # «*.example.com» — сам example.com тоже может подойти: проверим.
        if name.startswith("*."):
            name = name[2:]
        if _HOSTNAME_RE.match(name) and name not in result:
            result.append(name)
    return result


@app.post("/neighbors", dependencies=[Depends(require_token)])
def neighbors(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    """Найти маскировочные домены среди соседей ноды по /24."""
    try:
        own = ipaddress.IPv4Address(str(payload.get("ip") or ""))
    except ipaddress.AddressValueError:
        raise HTTPException(400, "нужен IPv4-адрес ноды") from None
    if not own.is_global:
        raise HTTPException(400, "адрес ноды не публичный — соседей искать негде")
    try:
        prefix = int(payload.get("prefix") or NEIGHBOR_DEFAULT_PREFIX)
    except (TypeError, ValueError):
        prefix = NEIGHBOR_DEFAULT_PREFIX
    prefix = min(max(prefix, NEIGHBOR_MIN_PREFIX), 24)
    subnet = ipaddress.IPv4Network(f"{own}/{prefix}", strict=False)
    hosts = [str(ip) for ip in subnet.hosts() if ip != own]

    found: Dict[str, str] = {}
    per_ip: List[List[str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=NEIGHBOR_WORKERS) as pool:
        for ip, names in zip(hosts, pool.map(_neighbor_names, hosts)):
            fresh = [name for name in names if name not in found]
            for name in fresh:
                found[name] = ip
            if fresh:
                per_ip.append(fresh)
    # По кругу: сначала первое имя каждого соседа, потом вторые и так далее.
    # Иначе один сосед с сертификатом на сотню имён съел бы весь лимит.
    names: List[str] = []
    depth = 0
    while len(names) < NEIGHBOR_NAMES_LIMIT and any(len(item) > depth for item in per_ip):
        names += [item[depth] for item in per_ip if len(item) > depth]
        depth += 1
    names = names[:NEIGHBOR_NAMES_LIMIT]

    def check(name: str) -> Dict[str, Any]:
        result = probe_domain(name)
        result["neighbor_ip"] = found[name]
        try:
            resolved = {info[4][0] for info in socket.getaddrinfo(name, 443, socket.AF_INET)}
        except OSError:
            resolved = set()
        # Домен годится как сосед, только если и по DNS он ведёт в эту же
        # подсеть: иначе нода будет ходить за ним через полмира.
        result["same_subnet"] = any(ipaddress.IPv4Address(ip) in subnet for ip in resolved)
        return result

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(check, names))
    results.sort(key=lambda r: (not (r["ok"] and r["same_subnet"]), r.get("ms") or 10**6))
    return {"subnet": str(subnet), "scanned": len(hosts), "results": results}


# --- Обновление Xray -------------------------------------------------------------

_XRAY_ASSETS = {
    "x86_64": "Xray-linux-64.zip", "amd64": "Xray-linux-64.zip",
    "aarch64": "Xray-linux-arm64-v8a.zip", "arm64": "Xray-linux-arm64-v8a.zip",
    "armv7l": "Xray-linux-arm32-v7a.zip",
}


@app.post("/update-xray", dependencies=[Depends(require_token)])
def update_xray(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    with _core_lock:
        return _update_xray(payload)


def _update_xray(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Поставить другую версию ядра Xray — с проверкой и откатом.

    Новое ядро сначала проверяет текущий конфиг; заменяется оно только если
    конфиг принят, а если после перезапуска не поднялось — возвращается
    прежнее. Нода не должна остаться без Xray из-за обновления.
    """
    version = str(payload.get("version") or "")
    if not re.fullmatch(r"v\d+\.\d+\.\d+", version):
        raise HTTPException(400, "версия вида v26.10.21")
    asset = _XRAY_ASSETS.get(platform.machine().lower())
    if not asset:
        raise HTTPException(400, f"неизвестная архитектура {platform.machine()}")
    url = f"https://github.com/XTLS/Xray-core/releases/download/{version}/{asset}"

    before = xray.version()
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "xray.zip"
        try:
            with urllib.request.urlopen(url, timeout=120) as response, open(archive, "wb") as out:
                shutil.copyfileobj(response, out)
            with zipfile.ZipFile(archive) as bundle:
                bundle.extract("xray", tmp)
        except Exception as exc:  # noqa: BLE001 — любая беда со скачиванием
            raise HTTPException(502, f"не удалось скачать {url}: {exc}") from exc
        fresh = Path(tmp) / "xray"
        fresh.chmod(0o755)

        if XRAY_CONFIG.exists():
            check = subprocess.run(
                [str(fresh), "run", "-test", "-c", str(XRAY_CONFIG)],
                capture_output=True, text=True, timeout=60,
            )
            if check.returncode != 0:
                tail = _meaningful_output((check.stdout or "") + (check.stderr or ""))
                raise HTTPException(400, f"Xray {version} не принял текущий конфиг: {tail}")

        target = Path(XRAY_BIN)
        backup = target.with_name(target.name + ".bak")
        if target.exists():
            shutil.copy2(target, backup)
        # Через временный файл и rename: занятый работающим процессом
        # бинарник напрямую не перезаписать.
        staged = target.with_name(target.name + ".new")
        shutil.copy2(fresh, staged)
        os.replace(staged, target)

    xray.restart()
    if not xray.running:
        reason = xray.last_error or "Xray не запустился"
        if backup.exists():
            os.replace(backup, target)
            xray.restart()
        raise HTTPException(400, f"Xray {version} не запустился, возвращена прежняя версия: {reason}")
    return {"ok": True, "previous": before, "xray_version": xray.version()}


# --- Зонд: проверка серверов глазами пользователя ----------------------------
#
# Агент, поставленный на сервер в другой стране (например, в России), может
# работать зондом: панель присылает ему исходящие соединения Xray — ровно
# такие, как в подписке пользователя, — и он по очереди подключается через
# каждый сервер. Так видно, работает ли VPN там, где живут пользователи, а не
# только «сервер включён».
#
# Для каждой цели три проверки:
#   tls      — TLS-рукопожатие с сервером под маскировочным SNI: доходит ли
#              соединение вообще (ТСПУ рвёт его ещё до туннеля);
#   tunnel   — запрос через туннель: поднимается ли подключение на самом деле;
#   download — загрузка ~1 МБ через туннель: не «замерзает» ли соединение
#              после первых килобайт, как бывает при фильтрации 2026 года.

CHECK_URL = os.getenv("CHECK_URL", "https://www.gstatic.com/generate_204")
CHECK_DOWNLOAD_BYTES = max(1, int(os.getenv("CHECK_DOWNLOAD_BYTES", "1000000")))
CHECK_DOWNLOAD_URL = os.getenv(
    "CHECK_DOWNLOAD_URL", f"https://speed.cloudflare.com/__down?bytes={CHECK_DOWNLOAD_BYTES}"
)
CHECK_LIMIT = 64
CHECK_WORKERS = int(os.getenv("CHECK_WORKERS", "4"))
CHECK_TLS_TIMEOUT = 8.0
CHECK_TUNNEL_TIMEOUT = 15
CHECK_DOWNLOAD_TIMEOUT = 25


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _network_error(exc: BaseException) -> str:
    if isinstance(exc, socket.timeout):
        return "таймаут"
    if isinstance(exc, ConnectionResetError):
        return "соединение сброшено"
    if isinstance(exc, ConnectionRefusedError):
        return "порт закрыт"
    if isinstance(exc, ssl.SSLError):
        return f"TLS не сложился: {getattr(exc, 'reason', '') or exc}"
    if isinstance(exc, OSError):
        return exc.strerror or str(exc)
    return str(exc)


def check_tls(host: str, port: int, sni: str) -> Dict[str, Any]:
    """Рукопожатие TLS с сервером под тем SNI, что стоит в подписке.

    Сертификат не проверяем: у REALITY это сертификат маскировочного сайта,
    у TLS-подключения — свой. Важно одно: доходит ли рукопожатие.
    """
    result: Dict[str, Any] = {"ok": False, "ms": None, "error": ""}
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=CHECK_TLS_TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=sni or None) as tls:
                result["ms"] = round((time.monotonic() - started) * 1000)
                result["version"] = tls.version()
                result["ok"] = True
    except Exception as exc:  # noqa: BLE001 — любая сетевая беда и есть результат
        result["error"] = _network_error(exc)
    return result


def _curl(port: int, url: str, max_time: int) -> Dict[str, Any]:
    """Запрос через локальный SOCKS-порт Xray. curl, а не urllib: в
    стандартной библиотеке нет SOCKS, а curl есть на любом сервере."""
    # --noproxy "" обязателен: иначе curl по переменной NO_PROXY пойдёт к
    # адресу напрямую, мимо туннеля, и проверка «пройдёт» на мёртвом сервере.
    command = [
        "curl", "-sS", "-o", "/dev/null", "--noproxy", "",
        "--socks5-hostname", f"127.0.0.1:{port}",
        "-m", str(max_time), "-w", "%{http_code} %{time_total} %{size_download}", url,
    ]
    env = {key: value for key, value in os.environ.items()
           if key.lower() not in ("no_proxy", "http_proxy", "https_proxy", "all_proxy")}
    try:
        done = subprocess.run(command, capture_output=True, text=True,
                              timeout=max_time + 5, env=env)
    except FileNotFoundError:
        return {"ok": False, "error": "на сервере нет curl"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "таймаут"}
    parts = (done.stdout or "").split()
    code = int(parts[0]) if parts and parts[0].isdigit() else 0
    seconds = float(parts[1]) if len(parts) > 1 else 0.0
    size = int(float(parts[2])) if len(parts) > 2 else 0
    error = (done.stderr or "").strip().splitlines()[-1][:200] if done.stderr else ""
    if error.startswith("curl: "):
        error = error[6:]
    return {"code": code, "ms": round(seconds * 1000), "bytes": size,
            "ok": done.returncode == 0 and 200 <= code < 400, "error": error}


def _wait_port(port: int, process: subprocess.Popen, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.1)
    return False


# Временный процесс для проверки нового SNI. Одна проверка на ноду.
_preview_lock = threading.Lock()
_preview = {}


def _stop_preview(lease: str) -> None:
    with _preview_lock:
        if _preview.get("lease") != lease:
            return
        process = _preview["process"]
        process.terminate()
        process.wait()
        _preview["timer"].cancel()
        _preview.clear()


@app.post("/domain-preview", dependencies=[Depends(require_token)])
def start_domain_preview(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    domain = payload.get("domain", "")
    if not isinstance(domain, str) or not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", domain):
        raise HTTPException(400, "Недопустимый домен")
    port = int(os.getenv("DOMAIN_PREVIEW_PORT", "24443"))
    with _preview_lock:
        if _preview:
            raise HTTPException(409, "Уже запущена проверка домена")
        config = json.loads(XRAY_CONFIG.read_text(encoding="utf-8"))
        inbound = next((i for i in config["inbounds"] if i.get("tag") == payload.get("tag")), None)
        if not inbound or inbound.get("streamSettings", {}).get("security") != "reality":
            raise HTTPException(400, "Подключение REALITY отсутствует в рабочей конфигурации")
        clients = [c for c in inbound["settings"].get("clients", [])
                   if c.get("email", "").split("|")[0] == "__probe__"]
        if not clients:
            raise HTTPException(409, "В конфигурации нет служебного ключа зонда")
        if any(str(i.get("port")) == str(port) for i in config["inbounds"]) or port == AGENT_PORT:
            raise HTTPException(409, "Проверочный порт занят рабочим подключением")
        inbound["port"] = port
        inbound["settings"]["clients"] = clients
        reality = inbound["streamSettings"]["realitySettings"]
        reality["dest"] = domain + ":443"
        reality["serverNames"] = [domain]
        config["inbounds"] = [inbound]
        api = config.pop("api", {})
        rules = config.get("routing", {}).get("rules", [])
        config["routing"]["rules"] = [r for r in rules if r.get("outboundTag") != api.get("tag")]
        config["log"] = {"loglevel": "none"}
        # GNU timeout завершит временное ядро и при аварийной остановке агента.
        # Открытый чужим процессом порт не должен пройти проверку готовности.
        try:
            with socket.socket() as test_socket:
                test_socket.bind(("0.0.0.0", port))
        except OSError as exc:
            raise HTTPException(409, f"Проверочный порт {port} занят") from exc
        with tempfile.TemporaryDirectory(prefix="vpn-domain-") as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            process = subprocess.Popen(
                ["timeout", "-k", "2", "120", XRAY_BIN, "run", "-config", str(path)],
                start_new_session=True, env=dict(os.environ, XRAY_LOCATION_ASSET=XRAY_ASSETS),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            if not _wait_port(port, process) or process.poll() is not None:
                process.terminate()
                process.wait()
                raise HTTPException(409, "Не удалось открыть проверочный порт")
        lease = secrets.token_hex(16)
        timer = threading.Timer(115, _stop_preview, args=(lease,))
        timer.daemon = True
        _preview.update(lease=lease, timer=timer, process=process)
        timer.start()
        return {"lease": lease, "port": port}


@app.post("/domain-preview/stop", dependencies=[Depends(require_token)])
def stop_domain_preview(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    _stop_preview(str(payload.get("lease") or ""))
    return {"ok": True}


def check_tunnel(outbound: Dict[str, Any]) -> Dict[str, Any]:
    """Поднять Xray-клиент с этим исходящим и сходить через него в интернет."""
    result: Dict[str, Any] = {
        "tunnel": {"ok": False, "ms": None, "error": ""},
        "download": {"ok": False, "ms": None, "bytes": 0, "error": ""},
    }
    port = _free_port()
    outbound = dict(outbound, tag="proxy")
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": port, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
        }],
        "outbounds": [outbound],
    }
    with tempfile.TemporaryDirectory(prefix="vpn-check-") as tmp:
        path = Path(tmp) / "config.json"
        log = Path(tmp) / "xray.log"
        path.write_text(json.dumps(config), encoding="utf-8")
        env = dict(os.environ, XRAY_LOCATION_ASSET=XRAY_ASSETS)
        with open(log, "wb") as out:
            try:
                process = subprocess.Popen(
                    [XRAY_BIN, "run", "-config", str(path)],
                    env=env, stdout=out, stderr=subprocess.STDOUT,
                )
            except OSError as exc:
                result["tunnel"]["error"] = f"не запустить xray: {exc}"
                return result
            try:
                if not _wait_port(port, process):
                    text = log.read_text("utf-8", errors="replace")
                    result["tunnel"]["error"] = (
                        "Xray-клиент не поднялся: " + (_meaningful_output(text, 300) or "без вывода")
                    )
                    return result
                tunnel = _curl(port, CHECK_URL, CHECK_TUNNEL_TIMEOUT)
                result["tunnel"] = {"ok": tunnel["ok"], "ms": tunnel.get("ms"),
                                    "error": tunnel.get("error", "")}
                if not tunnel["ok"] and not tunnel.get("error"):
                    result["tunnel"]["error"] = f"ответ {tunnel.get('code')}"
                if tunnel["ok"]:
                    down = _curl(port, CHECK_DOWNLOAD_URL, CHECK_DOWNLOAD_TIMEOUT)
                    enough = down.get("bytes", 0) >= CHECK_DOWNLOAD_BYTES * 0.9
                    result["download"] = {
                        "ok": bool(down["ok"] and enough), "ms": down.get("ms"),
                        "bytes": down.get("bytes", 0), "error": down.get("error", ""),
                    }
                    if not result["download"]["ok"] and not result["download"]["error"]:
                        result["download"]["error"] = (
                            f"получено {down.get('bytes', 0)} из {CHECK_DOWNLOAD_BYTES} байт"
                        )
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
    return result


def check_target(target: Dict[str, Any]) -> Dict[str, Any]:
    result: Dict[str, Any] = {"key": target.get("key")}
    host, port, sni = target.get("host"), target.get("port"), target.get("sni") or ""
    if host and port:
        result["tls"] = check_tls(str(host), int(port), str(sni))
    result.update(check_tunnel(target["outbound"]))
    return result


@app.post("/check", dependencies=[Depends(require_token)])
def check(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    """Проверить серверы через присланные исходящие Xray — параллельно."""
    targets = []
    for item in (payload.get("targets") or [])[:CHECK_LIMIT]:
        if not isinstance(item, dict) or not isinstance(item.get("outbound"), dict):
            raise HTTPException(400, "каждая цель — объект с полем outbound")
        if not str(item.get("key") or ""):
            raise HTTPException(400, "у каждой цели должен быть key")
        targets.append(item)
    if not Path(XRAY_BIN).exists():
        raise HTTPException(500, f"нет ядра {XRAY_BIN}: переустановите агента")
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, CHECK_WORKERS)) as pool:
        results = list(pool.map(check_target, targets))
    return {"results": results, "agent_version": AGENT_VERSION}


REACH_LIMIT = 256
REACH_TIMEOUT = float(os.getenv("REACH_TIMEOUT", "5"))


def reach_one(item: Dict[str, Any]) -> Dict[str, Any]:
    """Доходит ли TCP до порта. «closed» (сервер ответил отказом) — тоже
    хороший знак: путь открыт, просто там никто не слушает. Плохо — timeout:
    по дороге пакеты глушат (блокировка или файрвол)."""
    host, port = str(item.get("host") or ""), int(item.get("port") or 0)
    result: Dict[str, Any] = {"host": host, "port": port, "state": "error", "ms": None}
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=REACH_TIMEOUT):
            result["state"] = "open"
    except socket.timeout:
        result["state"] = "timeout"
    except ConnectionRefusedError:
        result["state"] = "closed"
    except OSError as exc:
        result["error"] = _network_error(exc)
    result["ms"] = round((time.monotonic() - started) * 1000)
    return result


@app.post("/reach", dependencies=[Depends(require_token)])
def reach(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    """Проверить, доходят ли соединения до портов отсюда — параллельно."""
    items = []
    for item in (payload.get("targets") or [])[:REACH_LIMIT]:
        if not isinstance(item, dict) or not item.get("host") or not item.get("port"):
            raise HTTPException(400, "каждая цель — объект с host и port")
        items.append(item)
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        results = list(pool.map(reach_one, items))
    return {"results": results, "agent_version": AGENT_VERSION}


def main() -> None:
    if not AGENT_TOKEN:
        raise SystemExit("Переменная AGENT_TOKEN обязательна")
    ssl_kwargs = {}
    if SSL_CERTFILE and SSL_KEYFILE:
        ssl_kwargs = {"ssl_certfile": SSL_CERTFILE, "ssl_keyfile": SSL_KEYFILE}
    uvicorn.run(app, host=AGENT_HOST, port=AGENT_PORT, log_level="info", **ssl_kwargs)


if __name__ == "__main__":
    main()
