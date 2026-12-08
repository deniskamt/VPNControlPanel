"""Зонд: что он проверяет, как сводит результаты и что попадает на серверы."""

import os
from types import SimpleNamespace

os.environ.setdefault("SUBSCRIPTION_SECRET", "test-secret")

from app.models.enums import NetworkType, ProxyType, SecurityType, UserStatus  # noqa: E402
from app.services import client_config, probe, probe_identity, stats_email  # noqa: E402
from app.services.xray_config import build_node_config  # noqa: E402

REALITY = {
    "dest": "www.microsoft.com:443",
    "serverNames": ["www.microsoft.com"],
    "privateKey": "PRIVATE",
    "publicKey": "PUBLIC",
    "shortIds": ["ab12"],
    "flow": "xtls-rprx-vision",
}

PROBE_KEY = {
    "vless": {"id": "99999999-9999-4999-8999-999999999999"},
    "vmess": {"id": "88888888-8888-4888-8888-888888888888"},
    "trojan": {"password": "probe-pass"},
    "shadowsocks": {"password": "probe-ss"},
}


def make_inbound(**overrides):
    data = {
        "id": 1, "tag": "VLESS-REALITY", "protocol": ProxyType.vless,
        "listen": "0.0.0.0", "port": 443, "network": NetworkType.tcp,
        "security": SecurityType.reality, "settings": dict(REALITY),
        "sniffing": True, "is_enabled": True, "hosts": [],
    }
    data.update(overrides)
    return SimpleNamespace(**data)


def make_node(inbounds, **overrides):
    data = {
        "id": 1, "name": "DE-1", "address": "de1.example.com", "country": "DE",
        "inbounds": inbounds, "is_enabled": True, "sort_order": 0, "agent_host": None,
        "agent_port": 8443,
    }
    data.update(overrides)
    return SimpleNamespace(**data)


def key():
    return probe_identity.as_user(PROBE_KEY)


def test_targets_use_each_servers_own_masking_domain():
    settings = dict(REALITY, nodeDomains={"2": "www.nvidia.com"})
    inbound = make_inbound(settings=settings)
    first = make_node([inbound])
    second = make_node([inbound], id=2, name="NL-1", address="nl1.example.com", sort_order=1)

    targets = probe.build_targets([second, first], key())
    assert [t["key"] for t in targets] == ["1:1:0", "2:1:0"]
    by_node = {t["label"]["node"]: t for t in targets}

    # Общий домен у первого, свой — у второго, как в подписке.
    assert by_node["DE-1"]["sni"] == "www.microsoft.com"
    assert by_node["NL-1"]["sni"] == "www.nvidia.com"
    reality = by_node["NL-1"]["outbound"]["streamSettings"]["realitySettings"]
    assert reality["serverName"] == "www.nvidia.com"
    # Подключаемся к адресу именно этого сервера и с ключом зонда.
    server = by_node["NL-1"]["outbound"]["settings"]["vnext"][0]
    assert server["address"] == "nl1.example.com"
    assert server["users"][0]["id"] == PROBE_KEY["vless"]["id"]
    assert by_node["NL-1"]["host"] == "nl1.example.com" and by_node["NL-1"]["port"] == 443


def test_json_subscription_uses_the_same_reality_domain_as_the_probe():
    inbound = make_inbound(settings=dict(REALITY, nodeDomains={"2": "node.example.com"}))
    first = make_node([inbound])
    second = make_node([inbound], id=2)

    for node, expected in ((first, "www.microsoft.com"), (second, "node.example.com")):
        outbound = client_config.build_outbound(key(), inbound, node)
        target = probe.build_targets([node], key())[0]
        assert outbound["streamSettings"]["realitySettings"]["serverName"] == target["sni"] == expected

    host = SimpleNamespace(
        id=1, address=None, port=None, network=None, security=None,
        sni="host.example.com", fingerprint=None, remark="Host", is_disabled=False, node_id=2,
    )
    inbound.hosts = [host]
    outbound = client_config.build_outbound(key(), inbound, second, host)
    target = probe.build_targets([second], key())[0]
    assert outbound["streamSettings"]["realitySettings"]["serverName"] == target["sni"] == host.sni


def test_disabled_servers_inbounds_and_hysteria_are_skipped():
    hysteria = make_inbound(id=2, tag="HY2", protocol=ProxyType.hysteria2,
                            network=NetworkType.tcp, security=SecurityType.tls, settings={})
    off = make_inbound(id=3, tag="OFF", is_enabled=False)
    nodes = [
        make_node([make_inbound(), hysteria, off]),
        make_node([make_inbound()], id=2, is_enabled=False),
    ]
    assert [t["key"] for t in probe.build_targets(nodes, key())] == ["1:1:0"]


def _result(key, tunnel=True, download=True):
    return {"key": key, "tls": {"ok": True, "ms": 40},
            "tunnel": {"ok": tunnel, "error": None if tunnel else "таймаут"},
            "download": {"ok": download, "bytes": 1_000_000 if download else 12_000,
                         "error": None if download else "соединение замерзает"}}


def test_merge_alerts_after_two_failures_and_on_recovery():
    targets = probe.build_targets([make_node([make_inbound()])], key())
    state, events = probe.merge({}, targets, [_result("1:1:0")], "t1")
    assert state["1:1:0"]["state"] == "ok" and events == []

    # Один провал — ещё не повод будить админа.
    state, events = probe.merge(state, targets, [_result("1:1:0", tunnel=False)], "t2")
    assert state["1:1:0"]["fail_streak"] == 1 and events == []
    assert state["1:1:0"]["last_ok_at"] == "t1"

    state, events = probe.merge(state, targets, [_result("1:1:0", tunnel=False)], "t3")
    assert [kind for kind, _ in events] == ["down"]
    assert "Из «Россия» не работает" in probe.alert_text("Россия", events)

    # Повторно о том же не пишем.
    state, events = probe.merge(state, targets, [_result("1:1:0", tunnel=False)], "t4")
    assert events == []

    state, events = probe.merge(state, targets, [_result("1:1:0")], "t5")
    assert [kind for kind, _ in events] == ["up"]
    assert state["1:1:0"]["fail_streak"] == 0 and state["1:1:0"]["alerted"] is False


def test_frozen_download_is_slow_not_ok():
    targets = probe.build_targets([make_node([make_inbound()])], key())
    state, _ = probe.merge({}, targets, [_result("1:1:0", download=False)], "t1")
    entry = state["1:1:0"]
    assert entry["state"] == "slow"
    assert "загрузка обрывается" in entry["reason"]


def test_missing_result_counts_as_failure():
    targets = probe.build_targets([make_node([make_inbound()])], key())
    state, _ = probe.merge({}, targets, [], "t1")
    assert state["1:1:0"]["state"] == "fail"


def test_probe_key_goes_to_server_config_only_when_given():
    inbound = make_inbound()
    user = SimpleNamespace(
        username="user_1", status=UserStatus.active, expired=False, limited=False,
        inbounds=[inbound],
        proxy_settings=lambda wanted: {"id": "11111111-2222-3333-4444-555555555555"}
        if wanted == ProxyType.vless else None,
        allowed_on=lambda node: True,
    )
    node = make_node([inbound])

    def names(config):
        return [stats_email.parse(c["email"])[0] for c in config["inbounds"][1]["settings"]["clients"]]

    assert names(build_node_config(node, [user])) == ["user_1"]
    assert sorted(names(build_node_config(node, [user], key()))) == ["__probe__", "user_1"]


def test_reason_tells_russian_block_from_dead_server():
    base = {"state": "fail", "address": "de1.example.com:8443",
            "tls": {"ok": False, "error": "таймаут"}, "tunnel": {"ok": False}}
    assert "заблокирован в России" in probe.reason(dict(base, control={"ok": True}))
    assert "недоступен и из Европы" in probe.reason(dict(base, control={"ok": False, "error": "таймаут"}))
    handshake_only = dict(base, tls={"ok": True}, control=None)
    assert "не принял ключ" in probe.reason(handshake_only)


def test_control_check_from_panel():
    import asyncio
    import socket

    async def go():
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            closed = sock.getsockname()[1]
        targets = [{"key": "a", "host": "127.0.0.1", "port": port},
                   {"key": "b", "host": "127.0.0.1", "port": closed},
                   {"key": "c", "host": "127.0.0.1", "port": port}]
        results = [{"key": "a", "tls": {"ok": False}}, {"key": "b", "tls": {"ok": False}},
                   {"key": "c", "tls": {"ok": True}}]
        await probe._add_control(targets, results)
        server.close()
        return results

    a, b, c = asyncio.run(go())
    assert a["control"]["ok"] is True
    assert b["control"] == {"ok": False, "error": "порт закрыт"}
    assert "control" not in c  # до сервера дошли — контроль не нужен


def test_shadowsocks_target_builds():
    """Раньше генератор исходящего Shadowsocks падал с TypeError — и вместе с
    ним вся проверка зонда и мост, если на сервере есть Shadowsocks."""
    from app.services import shadowsocks

    ss = make_inbound(id=5, tag="SS", protocol=ProxyType.shadowsocks, security=SecurityType.none,
                      settings={"method": "2022-blake3-aes-128-gcm", "password": "U0VSVkVSS0VZMTIzNDU2Nw=="})
    plain = make_inbound(id=6, tag="SS-OLD", protocol=ProxyType.shadowsocks,
                         security=SecurityType.none, settings={"method": "aes-128-gcm"})
    targets = probe.build_targets([make_node([ss, plain])], key())
    by_tag = {t["label"]["inbound"]: t["outbound"]["settings"]["servers"][0] for t in targets}
    own = shadowsocks.client_password("probe-ss", "2022-blake3-aes-128-gcm")
    assert by_tag["SS"]["password"] == f"U0VSVkVSS0VZMTIzNDU2Nw==:{own}"
    assert by_tag["SS-OLD"]["password"] == "probe-ss"


def test_one_missed_run_is_not_an_error():
    import asyncio

    class Session:
        async def commit(self):
            pass

    p = SimpleNamespace(name="Россия", fixes={}, status="connected", message=None)
    asyncio.run(probe._unreachable(Session(), p, "таймаут"))
    assert p.status == "connected" and "повторю" in p.message
    asyncio.run(probe._unreachable(Session(), p, "таймаут"))
    assert p.status == "error" and "2 проверки подряд" in p.message
    probe._reachable(p)
    assert p.fixes["misses"] == 0


def test_domain_tester_validates_only_selected_inbounds(monkeypatch):
    import asyncio

    server = make_node([make_inbound(id=1), make_inbound(id=2)])
    stopped = []

    class ServerAgent:
        def __init__(self, node):
            assert node is server

        async def start_preview(self, tag, domain):
            assert domain == "candidate.example"
            return {"port": 24443, "lease": "lease"}

        async def stop_preview(self, lease):
            stopped.append(lease)

    class Agent:
        async def check(self, targets):
            assert [target["key"] for target in targets] == ["1:1:0"]
            outbound = targets[0]["outbound"]
            assert outbound["settings"]["vnext"][0]["port"] == 24443
            assert outbound["streamSettings"]["realitySettings"]["serverName"] == "candidate.example"
            return {"results": [_result("1:1:0", tunnel=False), _result("1:2:0")]}

    async def identity(session, *, create):
        return key()

    monkeypatch.setattr(probe_identity, "load", identity)
    monkeypatch.setattr(probe, "NodeClient", ServerAgent)
    tester = probe.domain_tester(object(), Agent())
    assert asyncio.run(tester(server, "candidate.example", {1})) == set()
    assert stopped == ["lease"]


def test_probe_recovers_token_from_registered_agent_at_the_same_endpoint():
    import asyncio
    import sqlite3

    from sqlalchemy.dialects import sqlite
    from app.services.node_client import NodeUnauthorized

    class Session:
        async def scalars(self, statement):
            query = str(statement.compile(
                dialect=sqlite.dialect(), compile_kwargs={"literal_binds": True}
            ))
            with sqlite3.connect(":memory:") as database:
                database.execute(
                    "CREATE TABLE nodes (address, agent_host, agent_port, agent_tls, agent_token)"
                )
                database.executemany("INSERT INTO nodes VALUES (?, ?, ?, ?, ?)", [
                    ("public.example", "Agent.Example", 8443, False, "registered"),
                    ("agent.example", "other-agent.example", 8443, False, "other-host"),
                    ("agent.example", None, 443, False, "other-port"),
                    ("agent.example", None, 8443, True, "other-scheme"),
                ])
                rows = database.execute(query).fetchall()
            return SimpleNamespace(all=lambda: [row[0] for row in rows])

    class Agent:
        token = "probe-only"

        def __init__(self, expected_token):
            self.expected_token = expected_token
            self.attempted = []

        async def health(self):
            self.attempted.append(self.token)
            if self.token != self.expected_token:
                raise NodeUnauthorized("invalid token")
            return {"agent_version": 10}

    for accepted in (True, False):
        item = SimpleNamespace(
            name="Россия", address="agent.example", agent_port=8443,
            agent_tls=False, agent_token="probe-only",
        )
        client = Agent("registered" if accepted else "unknown")
        if accepted:
            result = asyncio.run(probe._agent_health(Session(), item, client))
            assert result == {"agent_version": 10}
            assert item.agent_token == client.token == "registered"
        else:
            import pytest

            with pytest.raises(NodeUnauthorized):
                asyncio.run(probe._agent_health(Session(), item, client))
            assert item.agent_token == client.token == "probe-only"
        assert client.attempted == ["probe-only", "registered"]


def test_probe_edit_validates_agent_token_before_saving(monkeypatch):
    import asyncio

    from app.models.probe import Probe
    from app.services.node_client import NodeUnauthorized
    from app.web import probes

    checks = []
    scheduled = []

    class Client:
        def __init__(self, candidate):
            self.candidate = candidate

        async def health(self):
            checks.append(self.candidate.agent_base_url)
            if self.candidate.agent_token != "verified-token":
                raise NodeUnauthorized("invalid token")
            return {"agent_version": 10}

    class Session:
        def __init__(self):
            self.item = Probe(
                name="Россия", address="old.example", agent_port=8443, agent_token="previous-token",
                status="error", is_enabled=True, fixes={"misses": 64, "log": [{"text": "past"}]},
            )
            self.commits = []

        async def get(self, model, item_id):
            assert model is Probe and item_id == 1
            return self.item

        async def commit(self):
            self.commits.append((self.item.agent_token, self.item.address))

    async def audit(*args, **kwargs):
        assert "verified-token" not in repr(kwargs)

    monkeypatch.setattr(probes, "NodeClient", Client)
    monkeypatch.setattr(probes, "log_action", audit)
    monkeypatch.setattr(probes.probe_service, "run_in_background", scheduled.append)

    for supplied, expected, checked, endpoint in [
        ("wrong-token", "previous-token", True, "old.example"),
        (" verified-token ", "verified-token", True, "new.example"),
        ("", "previous-token", False, "new.example"),
    ]:
        session = Session()
        checks.clear()
        scheduled.clear()
        response = asyncio.run(probes.update_probe(
            1, "Россия", "new.example", 8444, True, False, supplied, session,
            SimpleNamespace(username="admin"),
        ))
        assert response.status_code == 303
        assert session.commits == [(expected, endpoint)]
        assert checks == (["https://new.example:8444"] if checked else [])
        assert scheduled == ([1] if expected == "verified-token" else [])
        assert session.item.fixes["misses"] == (0 if scheduled else 64)
        assert session.item.fixes["log"] == [{"text": "past"}]


def test_probe_page_shows_shared_controls_once_for_multiple_probes(monkeypatch):
    import asyncio

    from starlette.requests import Request

    from app.models.enums import NodeStatus
    from app.models.probe import Probe
    from app.web import probes

    outcome = "Helsinki: восстановлен прежний домен"
    fixtures = [
        Probe(
            id=probe_id, name=name, address=address, agent_port=8443,
            is_enabled=True, status="connected", agent_token=f"test-token-{probe_id}",
            results={}, domains={},
            fixes={"open": [outcome, "Нужна проверка порта"], "domain_results": {
                "1": {"at": "2026-12-05T12:00:00", "text": outcome},
            }} if probe_id == 1 else {},
        )
        for probe_id, name, address in [(1, "Россия", "first.example"), (2, "Резерв", "second.example")]
    ]
    pinned = make_node([], id=10, name="Закреплённый сервер", bridge=False,
                       probe_hidden=False, probe_keep_visible=True)
    bridge = make_node([], id=20, name="Мост", bridge=True, agent_token="test-token-1",
                       probe_hidden=False, probe_keep_visible=False, status=NodeStatus.connected)

    async def load_nodes(_session, *, only_enabled):
        assert only_enabled is False
        return [pinned, bridge]

    class Session:
        async def execute(self, _statement):
            return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: fixtures))

    monkeypatch.setattr(probes, "load_nodes", load_nodes)
    monkeypatch.setattr(probes, "bundled_version", lambda: 10)
    request = Request({"type": "http", "method": "GET", "path": "/probes", "headers": []})
    response = asyncio.run(probes.list_probes(request, Session(), SimpleNamespace(username="admin")))
    html = response.body.decode()

    assert response.status_code == 200
    assert 'href="/probes"' in html and 'class="active"' in html
    assert html.count('id="probe-1"') == html.count('id="probe-2"') == 1
    assert html.count('action="/probes/unhide/10"') == 1
    assert html.count("Мосты через Россию") == 1
    assert "Этот агент также используется серверами Закреплённый сервер" in html
    assert html.count(outcome) == 1 and "Нужна проверка порта" in html
    assert probes._back(2).headers["location"] == "/probes#probe-2"


def test_bridge_upstreams_exclude_russian_servers_and_shared_agents():
    from app.services import bridge

    bridge_node = make_node([make_inbound()], bridge=True, agent_host="bridge.example")
    duplicate = make_node([make_inbound()], id=2, agent_host="BRIDGE.example")
    russian = make_node([make_inbound()], id=3, country="Россия", address="russia.example")
    foreign = make_node([make_inbound()], id=4, country="FI", address="finland.example")
    hidden = make_node([make_inbound()], id=5, country="NL", probe_hidden=True)
    disconnected = make_node([make_inbound()], id=6, is_enabled=False)
    nodes = [bridge_node, duplicate, russian, foreign, hidden, disconnected]

    assert bridge.upstream_nodes(nodes) == [foreign]
    assert [item["tag"] for item in bridge.upstream_outbounds(nodes, key())] == ["up-4-1-0"]


def test_probe_attributes_exit_checks_only_to_a_bridge_on_the_same_agent(monkeypatch):
    import asyncio

    from app.models.probe import Probe
    from app.web import probes

    bridge = make_node([], id=10, bridge=True, agent_host="shared.example", agent_token="one", probe_hidden=False)
    foreign = make_node([], id=20, bridge=False, probe_hidden=False)
    results = {
        "10:1:0": {"node_id": 10, "state": "fail", "tls": {"ok": True},
                   "tunnel": {"ok": False}, "reason": "generic historic message"},
        "20:1:0": {"node_id": 20, "state": "ok"},
        "20:2:0": {"node_id": 20, "state": "fail"},
    }
    sources = [
        Probe(id=1, address="shared.example", agent_port=8443, agent_token="one",
              results=results, fixes={}, domains={}),
        Probe(id=2, address="other.example", agent_port=8443, agent_token="two",
              results=results, fixes={}, domains={}),
    ]

    class Session:
        async def execute(self, _statement):
            return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: sources))

    monkeypatch.setattr(probes, "bundled_version", lambda: 10)
    first, second = asyncio.run(probes._probe_panels(Session(), [bridge, foreign]))
    assert first["rows"][0]["exit_summary"] == (1, 2)
    assert "TLS до моста" in first["rows"][0]["reason"]
    assert "exit_summary" not in second["rows"][0]
    assert "exit_summary" not in first["rows"][1]
