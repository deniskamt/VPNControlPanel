"""Зонд: агент проверяет серверы, подключаясь через них как пользователь.

Настоящая проверка поднимает настоящий Xray: локальный «VPN-сервер» и
локальный веб-сервер вместо интернета. Без ядра (переменная XRAY_TEST_BIN)
эти тесты пропускаются; проверка входных данных идёт всегда.
"""

import http.server
import importlib.util
import json
import os
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

AUTH = {"Authorization": "Bearer check-token"}
XRAY = os.getenv("XRAY_TEST_BIN", "")
needs_xray = pytest.mark.skipif(
    not (XRAY and Path(XRAY).exists()), reason="нужен настоящий Xray в XRAY_TEST_BIN"
)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def agent(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_TOKEN", "check-token")
    monkeypatch.setenv("XRAY_BIN", XRAY or str(tmp_path / "no-xray"))
    monkeypatch.setenv("XRAY_CONFIG", str(tmp_path / "config.json"))  # зонду конфиг не нужен
    monkeypatch.setenv("XRAY_STDOUT_LOG", str(tmp_path / "stdout.log"))
    spec = importlib.util.spec_from_file_location(
        "agent_check", Path(__file__).resolve().parents[1] / "agent" / "agent.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["agent_check"] = module
    spec.loader.exec_module(module)
    try:
        with TestClient(module.app) as client:
            yield module, client
    finally:
        sys.modules.pop("agent_check", None)


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path.startswith("/204"):
            self.send_response(204)
            self.end_headers()
            return
        body = b"x" * 1_000_000
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def internet():
    """Локальный «интернет»: /204 и файл на мегабайт."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture
def vpn_server(tmp_path):
    """Настоящий Xray-сервер VLESS на локальном порту."""
    port, client_id = _free_port(), str(uuid.uuid4())
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "vless",
                      "settings": {"clients": [{"id": client_id}], "decryption": "none"},
                      "streamSettings": {"network": "tcp"}}],
        "outbounds": [{"protocol": "freedom"}],
    }
    path = tmp_path / "server.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    process = subprocess.Popen([XRAY, "run", "-config", str(path)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    yield port, client_id
    process.terminate()
    process.wait(timeout=5)


def _outbound(port: int, client_id: str) -> dict:
    return {"protocol": "vless", "settings": {"vnext": [{
        "address": "127.0.0.1", "port": port,
        "users": [{"id": client_id, "encryption": "none"}]}]},
        "streamSettings": {"network": "tcp", "security": "none"}}


def test_check_requires_token(agent):
    _, client = agent
    assert client.post("/check", json={"targets": []}).status_code == 401


def test_check_rejects_targets_without_outbound(agent):
    _, client = agent
    response = client.post("/check", json={"targets": [{"key": "a"}]}, headers=AUTH)
    assert response.status_code == 400


@needs_xray
def test_working_server_passes_tunnel_and_download(agent, internet, vpn_server):
    module, client = agent
    module.CHECK_URL = f"{internet}/204"
    module.CHECK_DOWNLOAD_URL = f"{internet}/file"
    port, client_id = vpn_server
    response = client.post("/check", headers=AUTH, json={"targets": [
        {"key": "ok", "outbound": _outbound(port, client_id),
         "host": "127.0.0.1", "port": port, "sni": "www.example.com"},
    ]})
    assert response.status_code == 200, response.text
    result = response.json()["results"][0]
    assert result["key"] == "ok"
    assert result["tunnel"]["ok"] is True, result
    assert result["download"]["ok"] is True and result["download"]["bytes"] >= 900_000, result
    # Сервер без TLS: рукопожатие не складывается — и это видно отдельно.
    assert result["tls"]["ok"] is False and result["tls"]["error"]


@needs_xray
def test_wrong_key_and_dead_server_fail(agent, internet, vpn_server):
    module, client = agent
    module.CHECK_URL = f"{internet}/204"
    module.CHECK_DOWNLOAD_URL = f"{internet}/file"
    port, _ = vpn_server
    dead = _free_port()
    response = client.post("/check", headers=AUTH, json={"targets": [
        {"key": "wrong-key", "outbound": _outbound(port, str(uuid.uuid4()))},
        {"key": "dead", "outbound": _outbound(dead, str(uuid.uuid4())),
         "host": "127.0.0.1", "port": dead, "sni": "www.example.com"},
    ]})
    assert response.status_code == 200, response.text
    by_key = {item["key"]: item for item in response.json()["results"]}
    for key in ("wrong-key", "dead"):
        assert by_key[key]["tunnel"]["ok"] is False, by_key[key]
        assert by_key[key]["download"]["ok"] is False
    assert by_key["dead"]["tls"]["error"] == "порт закрыт"


def test_reach_tells_open_closed_and_requires_token(agent):
    _, client = agent
    assert client.post("/reach", json={"targets": []}).status_code == 401
    listening = socket.socket()
    listening.bind(("127.0.0.1", 0))
    listening.listen()
    closed = _free_port()
    try:
        response = client.post("/reach", headers=AUTH, json={"targets": [
            {"host": "127.0.0.1", "port": listening.getsockname()[1]},
            {"host": "127.0.0.1", "port": closed},
        ]})
    finally:
        listening.close()
    assert response.status_code == 200, response.text
    states = [item["state"] for item in response.json()["results"]]
    assert states == ["open", "closed"]
    assert client.post("/reach", headers=AUTH, json={"targets": [{"host": "x"}]}).status_code == 400


def test_neighbor_names_keep_wildcard_base(agent, monkeypatch):
    module, _ = agent

    class FakeTLS:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def settimeout(self, value):
            pass

        def selected_alpn_protocol(self):
            return "h2"

        def getpeercert(self):
            return {}

    class FakeContext:
        check_hostname = True
        minimum_version = None

        def set_alpn_protocols(self, protos):
            pass

        def wrap_socket(self, raw, server_hostname=None):
            return FakeTLS()

    class Raw:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(module.socket, "create_connection", lambda *a, **k: Raw())
    monkeypatch.setattr(module.ssl, "create_default_context", lambda: FakeContext())
    monkeypatch.setattr(module, "_certificate_names",
                        lambda cert: ["*.shop.example", "shop.example", "Www.Blog.Example"])
    assert module._neighbor_names("10.0.0.1") == ["shop.example", "www.blog.example"]


def test_domain_preview_uses_only_probe_key_and_cleans_up(agent, monkeypatch, tmp_path):
    module, client = agent
    config = {"inbounds": [{"tag": "vision", "listen": "0.0.0.0", "port": 443,
              "settings": {"clients": [{"email": "user|1"}, {"email": "__probe__|1"}]},
              "streamSettings": {"security": "reality", "realitySettings": {"dest": "old:443"}}}],
              "api": {"tag": "api"}, "routing": {"rules": []}}
    original = json.dumps(config)
    module.XRAY_CONFIG.write_text(original)
    port = _free_port()
    monkeypatch.setenv("DOMAIN_PREVIEW_PORT", str(port))
    captured = {}
    class Process:
        def __init__(self, command, **kwargs):
            captured.update(json.loads(Path(command[-1]).read_text()))

        def poll(self):
            return None

        def terminate(self):
            captured["stopped"] = True

        def wait(self):
            pass

    monkeypatch.setattr(module.subprocess, "Popen", Process)
    monkeypatch.setattr(module, "_wait_port", lambda *args: True)
    payload = {"tag": "vision", "domain": "candidate.example"}
    assert client.post("/domain-preview", json=payload).status_code == 401
    with socket.socket() as busy:
        busy.bind(("0.0.0.0", port))
        assert client.post("/domain-preview", json=payload, headers=AUTH).status_code == 409
    lease = client.post("/domain-preview", json=payload, headers=AUTH).json()
    assert lease["port"] == port
    assert client.post("/domain-preview", json=payload, headers=AUTH).status_code == 409
    preview = captured["inbounds"][0]
    assert preview["settings"]["clients"] == [{"email": "__probe__|1"}]
    assert preview["streamSettings"]["realitySettings"]["dest"] == "candidate.example:443"
    assert preview["port"] == port
    client.post("/domain-preview/stop", headers=AUTH, json={"lease": "stale"})
    assert not captured.get("stopped")
    client.post("/domain-preview/stop", headers=AUTH, json=lease)
    assert captured["stopped"] and not module._preview
    assert module.XRAY_CONFIG.read_text() == original


def test_preview_stop_closes_only_the_temporary_listener(agent, monkeypatch, tmp_path):
    module, client = agent
    executable = tmp_path / "test-listener"
    executable.write_text(
        f"#!{sys.executable}\n"
        "import json, socket, sys, time\n"
        "port = json.load(open(sys.argv[-1]))['inbounds'][0]['port']\n"
        "with socket.socket() as sock:\n"
        "    sock.bind(('127.0.0.1', port))\n"
        "    sock.listen()\n"
        "    time.sleep(120)\n"
    )
    executable.chmod(0o700)
    port = _free_port()
    monkeypatch.setenv("DOMAIN_PREVIEW_PORT", str(port))
    monkeypatch.setattr(module, "XRAY_BIN", str(executable))
    with socket.socket() as live:
        live.bind(("127.0.0.1", 0))
        live.listen()
        original = json.dumps({"inbounds": [{"tag": "in", "port": live.getsockname()[1],
            "settings": {"clients": [{"email": "__probe__|1"}]},
            "streamSettings": {"security": "reality", "realitySettings": {}}}],
            "routing": {"rules": []}})
        module.XRAY_CONFIG.write_text(original)
        response = client.post("/domain-preview", headers=AUTH, json={"tag": "in", "domain": "test.example"})
        assert response.status_code == 200
        assert client.post("/domain-preview/stop", headers=AUTH, json=response.json()).is_success
        with socket.socket() as check:
            assert check.connect_ex(("127.0.0.1", port)) != 0
        with socket.create_connection(live.getsockname(), timeout=1):
            pass
        assert module.XRAY_CONFIG.read_text() == original


@needs_xray
def test_live_vless_change_preserves_stream_and_recovers_core(agent, tmp_path, monkeypatch):
    """Два клиента на реальном ядре. Первый передаёт данные до и после отзыва второго."""
    import socketserver

    module, api = agent
    vpn, control = _free_port(), _free_port()
    a, b = [dict(id=str(uuid.uuid4()), email=name) for name in ("first", "second")]
    monkeypatch.setattr(module, "XRAY_API", f"127.0.0.1:{control}")
    inbound = {"tag": "vpn", "listen": "127.0.0.1", "port": vpn, "protocol": "vless",
               "settings": {"decryption": "none", "clients": [a]}}
    config = {"inbounds": [inbound], "outbounds": [{"protocol": "freedom"}],
              "api": {"tag": "api", "listen": f"127.0.0.1:{control}", "services": ["HandlerService"]}}

    def apply(clients):
        inbound["settings"]["clients"] = clients
        response = api.post("/config", json={"config": config, "hot_users": True}, headers=AUTH)
        assert response.status_code == 200, response.text

    class Echo(socketserver.BaseRequestHandler):
        def handle(self):
            while data := self.request.recv(65536):
                self.request.sendall(data)

    def transfer(sock):
        chunk = b"nexlo-transfer" * 2048
        sock.sendall(chunk)
        with sock.makefile("rb") as reader:
            return reader.read(len(chunk)) == chunk

    apply([a])
    pid = module.xray.process.pid
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo) as echo:
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        forwards, outs, rules = [], [], []
        for user in [a, b]:
            tag = user["email"]
            forwards.append({"tag": tag, "listen": "127.0.0.1", "port": _free_port(),
                             "protocol": "dokodemo-door",
                             "settings": {"address": "127.0.0.1", "port": echo.server_address[1]}})
            outs.append({**_outbound(vpn, user["id"]), "tag": tag})
            rules.append({"type": "field", "inboundTag": [tag], "outboundTag": tag})
        path = tmp_path / "client.json"
        path.write_text(json.dumps({"inbounds": forwards, "outbounds": outs, "routing": {"rules": rules}}))
        client = subprocess.Popen([XRAY, "run", "-c", str(path)], stdout=subprocess.DEVNULL)
        try:
            def connect(index):
                return socket.create_connection(("127.0.0.1", forwards[index]["port"]), timeout=3)

            deadline = time.monotonic() + 5
            while True:
                try:
                    first = connect(0)
                    break
                except ConnectionRefusedError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
            with first:
                assert transfer(first)
                apply([a, b])
                with connect(1) as second:
                    assert transfer(second)
                apply([a])
                assert transfer(first)
                assert module.xray.process.pid == pid
                with connect(1) as revoked:
                    try:
                        assert not transfer(revoked)
                    except (ConnectionResetError, BrokenPipeError):
                        pass
            module.xray.process.kill()
            module.xray.process.wait(timeout=3)
            deadline = time.monotonic() + 12
            while not module.xray.running and time.monotonic() < deadline:
                time.sleep(0.1)
            assert module.xray.running and module.xray.process.pid != pid
            with connect(0) as restored:
                assert transfer(restored)
            # В этой ветке ядро успело применить операцию, но агент не
            # получил подтверждение. Полный конфиг восстанавливает согласованность.
            user_command = module._user_command
            def ambiguous_result(*args):
                assert user_command(*args)
                return False
            monkeypatch.setattr(module, "_user_command", ambiguous_result)
            restored_pid = module.xray.process.pid
            apply([a, b])
            assert module.xray.process.pid != restored_pid
            with connect(1) as second:
                assert transfer(second)
        finally:
            client.terminate()
            client.wait(timeout=5)
            echo.shutdown()
