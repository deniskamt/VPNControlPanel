"""Сквозной тест: API ботов, веб-панель, выдача подписки.

Требует живой Postgres. Запуск:

    TEST_DATABASE_URL=postgresql://postgres:postgres@localhost:5432/vpnpanel \\
        pytest tests/test_e2e.py

Без переменной тест пропускается, чтобы обычный прогон не требовал базы.
"""

import base64
import os
import re

import pytest

# Переменные окружения выставляет tests/conftest.py — до импорта приложения.
pytestmark = pytest.mark.skipif(
    not os.getenv("TEST_DATABASE_URL"), reason="нужен TEST_DATABASE_URL с живым Postgres"
)


@pytest.fixture(scope="module")
def client():
    import asyncio

    from fastapi.testclient import TestClient
    from sqlalchemy.ext.asyncio import create_async_engine

    from app.core.config import settings
    from app.main import app
    from app.models import Base

    async def reset() -> None:
        # Отдельный движок в отдельном цикле: пул основного движка должен
        # остаться нетронутым, иначе TestClient получит соединения чужого loop.
        temporary = create_async_engine(settings.DATABASE_URL)
        async with temporary.begin() as connection:
            await connection.run_sync(Base.metadata.drop_all)
        await temporary.dispose()

    asyncio.run(reset())

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(scope="module")
def token(client):
    response = client.post(
        "/api/admin/token", data={"username": "admin", "password": "admin-password"}
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


@pytest.fixture(scope="module")
def auth(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def inbound(client):
    """Заводим подключение и сервер через веб-панель — как это делает админ."""
    import json

    # До входа панель должна отправлять на форму логина.
    assert client.get("/", follow_redirects=False).status_code == 303

    login = client.post(
        "/login",
        data={"username": "admin", "password": "admin-password", "next": "/"},
        follow_redirects=False,
    )
    assert login.status_code == 303, login.text

    created = client.post(
        "/inbounds/create",
        data={
            "tag": "VLESS-REALITY",
            "protocol": "vless",
            "port": 443,
            "network": "tcp",
            "security": "reality",
            "listen": "0.0.0.0",
            "settings": json.dumps(
                {
                    "dest": "www.microsoft.com:443",
                    "serverNames": ["www.microsoft.com"],
                    "privateKey": "PRIVATE",
                    "publicKey": "PUBLIC",
                    "shortIds": ["ab12"],
                    "flow": "xtls-rprx-vision",
                }
            ),
        },
        follow_redirects=False,
    )
    assert created.status_code == 303, created.text

    page = client.get("/inbounds")
    assert "VLESS-REALITY" in page.text

    # Агента на этом «сервере» нет — залить конфиг не выйдет, и это ожидаемо:
    # проверяем, что панель переживает недоступную ноду.
    node = client.post(
        "/nodes/create",
        data={
            "name": "NL-1",
            "address": "nl1.example.com",
            "agent_host": "127.0.0.1",
            "agent_port": 9,
            "agent_token": "node-token",
            "country": "NL",
            "inbound_ids": [1],
        },
        follow_redirects=False,
    )
    assert node.status_code == 303, node.text


def test_wrong_password_rejected(client):
    response = client.post(
        "/api/admin/token", data={"username": "admin", "password": "nope"}
    )
    assert response.status_code == 401


def test_api_requires_token(client):
    assert client.get("/api/users").status_code == 401


def test_bot_flow_create_user(client, auth, inbound):
    """Именно так пользователя заводит NexloVPN после оплаты."""
    response = client.post(
        "/api/user",
        headers=auth,
        json={
            "username": "user_12345",
            "proxies": {"vless": {}},
            "inbounds": {"vless": ["VLESS-REALITY"]},
            "expire": 4102444800,
            "data_limit": 214748364800,
            "data_limit_reset_strategy": "month",
        },
    )
    assert response.status_code == 200, response.text
    data = response.json()

    assert data["username"] == "user_12345"
    assert data["status"] == "active"
    assert data["subscription_url"].startswith("https://vpn.example.com/c/")
    assert data["proxies"]["vless"]["id"]
    assert data["inbounds"] == {"vless": ["VLESS-REALITY"]}
    assert len(data["links"]) == 1
    assert data["links"][0].startswith("vless://")


def test_unlimited_user_reports_zeroes_not_nulls(client, auth):
    """Боты считают expire и data_limit числами: `expire - now`, `used /
    data_limit`. Marzban отдавал в этих полях ноль, и null вместо него ронял
    бота на ровном месте — «unsupported operand type(s) for -: NoneType»."""
    client.post(
        "/api/user",
        headers=auth,
        json={"username": "user_forever", "proxies": {"vless": {}}},
    )

    user = client.get("/api/user/user_forever", headers=auth).json()
    assert user["expire"] == 0
    assert user["data_limit"] == 0

    listed = client.get("/api/users", headers=auth).json()["users"]
    forever = next(item for item in listed if item["username"] == "user_forever")
    assert forever["expire"] == 0 and forever["data_limit"] == 0

    token = user["subscription_url"].rsplit("/", 1)[-1]
    info = client.get(f"/c/{token}/info").json()
    assert info["expire"] == 0 and info["data_limit"] == 0

    by_token = client.get("/api/sub", headers=auth, params={"token": token}).json()
    assert by_token["expire"] == 0


def test_duplicate_user_rejected(client, auth):
    response = client.post(
        "/api/user", headers=auth, json={"username": "user_12345", "proxies": {"vless": {}}}
    )
    assert response.status_code == 409


def test_subscription_link_serves_configs(client, auth):
    user = client.get("/api/user/user_12345", headers=auth).json()
    path = user["subscription_url"].replace("https://vpn.example.com", "")

    response = client.get(path, headers={"User-Agent": "v2rayNG/1.8.5"})
    assert response.status_code == 200

    links = base64.b64decode(response.text).decode().splitlines()
    assert len(links) == 1
    assert links[0].startswith("vless://")
    assert "pbk=PUBLIC" in links[0]
    assert "PRIVATE" not in links[0]

    # Заголовки, по которым клиент показывает остаток трафика и срок.
    assert "total=214748364800" in response.headers["subscription-userinfo"]
    assert response.headers["profile-title"].startswith("base64:")


def test_subscription_autoformat_is_scoped(client, auth, inbound, monkeypatch):
    from app.core.config import settings
    from app.services import users

    name = "format_pilot"
    result = client.post("/api/user", headers=auth, json={
        "username": name, "proxies": {"vless": {}}, "inbounds": {"vless": ["VLESS-REALITY"]},
    })
    assert result.status_code in (200, 201), result.text
    path = result.json()["subscription_url"].replace("https://vpn.example.com", "")
    happ = {"User-Agent": "Happ/3.1"}
    legacy = client.get(path, headers=happ).text
    assert base64.b64decode(legacy).startswith(b"vless://")
    monkeypatch.setattr(settings, "SUBSCRIPTION_PILOT_USERS", name)
    response = client.get(path, headers=happ)
    assert response.json()[0]["outbounds"][0]["protocol"] == "vless"
    assert "User-Agent" in response.headers["Vary"]
    assert client.get(path, headers={"User-Agent": "v2rayNG/1.8.5"}).text == legacy
    assert client.get(path + "?format=plain", headers=happ).text.startswith("vless://")

    async def mixed(*args):
        return ["vless://example", "hysteria2://example"]
    monkeypatch.setattr(users, "user_links", mixed)
    assert b"hysteria2://" in base64.b64decode(client.get(path, headers=happ).text)


def test_renewal_keeps_uuid_and_link(client, auth):
    """Продление не должно менять ключи — иначе у клиента отвалится конфиг."""
    before = client.get("/api/user/user_12345", headers=auth).json()

    updated = client.put(
        "/api/user/user_12345",
        headers=auth,
        json={
            "expire": 4102531200,
            "data_limit": 214748364800,
            "proxies": {"vless": {}},
            "inbounds": {"vless": ["VLESS-REALITY"]},
        },
    ).json()

    assert updated["expire"] == 4102531200
    assert updated["proxies"]["vless"]["id"] == before["proxies"]["vless"]["id"]
    assert updated["subscription_url"] == before["subscription_url"]


def test_expired_user_returns_to_active_on_renewal(client, auth):
    client.post(
        "/api/user", headers=auth, json={"username": "user_old", "proxies": {"vless": {}},
                                         "expire": 1000000000}
    )
    assert client.get("/api/user/user_old", headers=auth).json()["status"] == "active"

    renewed = client.put(
        "/api/user/user_old", headers=auth, json={"expire": 4102444800}
    ).json()
    assert renewed["status"] == "active"


def test_revoke_breaks_old_link_and_issues_new(client, auth):
    old = client.get("/api/user/user_12345", headers=auth).json()
    old_path = old["subscription_url"].replace("https://vpn.example.com", "")
    old_uuid = old["proxies"]["vless"]["id"]

    revoked = client.post("/api/user/user_12345/revoke_sub", headers=auth).json()

    assert revoked["proxies"]["vless"]["id"] != old_uuid
    assert revoked["subscription_url"] != old["subscription_url"]
    assert client.get(old_path).status_code == 404
    new_path = revoked["subscription_url"].replace("https://vpn.example.com", "")
    assert client.get(new_path).status_code == 200


def test_inbounds_endpoint_shape_matches_marzban(client, auth):
    data = client.get("/api/inbounds", headers=auth).json()
    assert "vless" in data
    assert data["vless"][0]["tag"] == "VLESS-REALITY"


def test_app_sub_endpoint(client, auth):
    """AppVPN узнаёт актуальный адрес подписки через /api/sub."""
    user = client.get("/api/user/user_12345", headers=auth).json()
    token = user["subscription_url"].rsplit("/", 1)[1]

    data = client.get("/api/sub", params={"token": token}).json()
    assert data["subscription_url"] == user["subscription_url"]


def test_delete_user(client, auth):
    assert client.delete("/api/user/user_old", headers=auth).status_code == 200
    assert client.get("/api/user/user_old", headers=auth).status_code == 404


def test_web_pages_render(client, inbound):
    for path in ("/", "/nodes", "/users", "/inbounds", "/logs", "/settings"):
        page = client.get(path)
        assert page.status_code == 200, path
        assert "VPN" in page.text

    assert "user_12345" in client.get("/users").text


def test_audit_log_records_actions(client):
    page = client.get("/logs")
    assert "user.create" in page.text
    assert "user.revoke_sub" in page.text


def test_quick_create_makes_working_inbound(client, inbound):
    """Шаблон должен давать подключение, готовое к работе без правок."""
    created = client.post(
        "/inbounds/quick",
        data={
            "preset": "vless_reality",
            "port": 8443,
            "masking_domain": "www.samsung.com",
        },
        follow_redirects=False,
    )
    assert created.status_code == 303, created.text

    page = client.get("/inbounds").text
    # Tag берётся из названия шаблона: «VLESS + REALITY + Vision».
    assert "VLESS-REALITY-VISION" in page

    # Приватный ключ уходит в конфиг сервера, публичный там не нужен —
    # он живёт только в ссылке клиента. (В разметке кавычки экранированы,
    # поэтому ищем имена полей без них.)
    config = client.get("/nodes/1/config").text
    assert "privateKey" in config
    assert "publicKey" not in config


def test_node_config_page_shows_generated_config(client, inbound):
    page = client.get("/nodes/1/config")
    assert page.status_code == 200
    assert "config.json" in page.text
    assert "dokodemo-door" in page.text  # служебный api-inbound для статистики


def test_user_page_shows_qr_and_links(client, auth):
    """Подписку должно быть видно как ссылкой, так и QR-кодом."""
    users = client.get("/api/users", headers=auth).json()["users"]
    assert users

    listing = client.get("/users").text
    assert users[0]["username"] in listing

    detail = client.get("/users/1")
    assert detail.status_code == 200
    assert 'class="segno"' in detail.text  # инлайновый SVG с QR
    assert "vless://" in detail.text


def test_subscription_headers_carry_announce_and_support(client, auth, inbound):
    """Оформление профиля уезжает клиенту заголовками ответа подписки."""
    from base64 import b64decode

    saved = client.post(
        "/settings/subscription",
        data={
            "subscription_title": "МойVPN",
            "subscription_update_interval": "6",
            "support_url": "https://t.me/support_bot",
            "announce_url": "https://example.com/news",
            "announce": "Первая строка\nВторая строка",
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303

    user = client.get("/api/user/user_12345", headers=auth).json()
    path = user["subscription_url"].replace("https://vpn.example.com", "")
    response = client.get(path, headers={"User-Agent": "v2rayTun/5.0"})

    assert response.status_code == 200
    # Кириллица и переносы строк в заголовок иначе не помещаются.
    assert b64decode(response.headers["profile-title"][len("base64:"):]).decode() == "МойVPN"
    announce = b64decode(response.headers["announce"][len("base64:"):]).decode()
    assert announce == "Первая строка\nВторая строка"
    assert response.headers["support-url"] == "https://t.me/support_bot"
    assert response.headers["announce-url"] == "https://example.com/news"
    assert response.headers["profile-update-interval"] == "6"


def test_empty_announce_is_not_sent(client, auth, inbound):
    """Пустое объявление не должно превращаться в пустую плашку в приложении."""
    client.post(
        "/settings/subscription",
        data={"subscription_title": "VPN", "subscription_update_interval": "12",
              "announce": "", "announce_url": "", "support_url": ""},
        follow_redirects=False,
    )
    user = client.get("/api/user/user_12345", headers=auth).json()
    path = user["subscription_url"].replace("https://vpn.example.com", "")
    response = client.get(path)

    assert "announce" not in response.headers
    assert "support-url" not in response.headers


def test_new_inbound_reaches_existing_users(client, auth, inbound):
    """Ровно жалоба администратора: создал протокол — а у людей его нет.

    Проверяется на настоящей базе: и выдача подключения существующим
    пользователям, и ключи протокола, без которых ссылку не собрать.
    """
    client.post(
        "/api/user",
        headers=auth,
        json={"username": "user_links", "proxies": {"vless": {}}, "expire": 0},
    )
    before = client.get("/api/user/user_links", headers=auth).json()
    assert set(before["proxies"]) == {"vless"}

    created = client.post(
        "/inbounds/quick",
        data={"preset": "shadowsocks_2022", "port": 9389},
        follow_redirects=False,
    )
    assert created.status_code == 303, created.text

    after = client.get("/api/user/user_links", headers=auth).json()
    # Ключ Shadowsocks выдан сам, иначе подключение молча не появилось бы.
    assert "shadowsocks" in after["proxies"]
    assert any(link.startswith("ss://") for link in after["links"]), after["links"]


def test_obfuscated_inbound_reaches_both_subscriptions(client, auth, inbound):
    """Маскировка должна доезжать и обычной ссылкой (через extra), и JSON."""
    client.post(
        "/api/user",
        headers=auth,
        json={"username": "user_json", "proxies": {"vless": {}}, "expire": 0},
    )
    created = client.post(
        "/inbounds/quick",
        data={
            "preset": "vless_reality_xhttp",
            "port": 9443,
            "masking_domain": "www.samsung.com",
            "obfuscate": "1",
        },
        follow_redirects=False,
    )
    assert created.status_code == 303, created.text

    token = client.get("/api/user/user_json", headers=auth).json()["subscription_url"]
    token = token.rstrip("/").split("/")[-1]

    links = client.get(f"/c/{token}?format=plain").text
    profiles = client.get(f"/c/{token}?format=json").json()

    import json as _json
    import urllib.parse as _url

    xhttp_links = [line for line in links.splitlines() if "type=xhttp" in line]
    assert xhttp_links, "маскированное подключение обязано быть в обычной подписке"
    params = dict(_url.parse_qsl(_url.urlparse(xhttp_links[0]).query))
    assert _json.loads(params["extra"])["xPaddingMethod"] == "tokenish"
    xhttp_profiles = [
        profile for profile in profiles
        if profile["outbounds"][0]["streamSettings"]["network"] == "xhttp"
    ]
    assert xhttp_profiles, "маскированное подключение обязано быть в JSON-подписке"
    block = xhttp_profiles[0]["outbounds"][0]["streamSettings"]["xhttpSettings"]
    assert block["mode"] == "stream-one"
    assert block["xPaddingMethod"] == "tokenish"
    # Профиль соединений должен доехать вместе с маскировкой.
    assert block["extra"]["xmux"]["maxConnections"] == 2


def test_grant_all_button_hands_out_an_older_inbound(client, auth, inbound):
    """Подключения, созданные до автоматической выдачи, раздаются кнопкой."""
    client.post(
        "/api/user",
        headers=auth,
        json={"username": "user_grant", "proxies": {"vless": {}},
              "inbounds": {"vless": ["VLESS-REALITY"]}, "expire": 0},
    )
    before = client.get("/api/user/user_grant", headers=auth).json()
    assert "trojan" not in before["proxies"]

    created = client.post(
        "/inbounds/create",
        data={
            "tag": "TROJAN-OLD", "protocol": "trojan", "port": 9444,
            "network": "tcp", "security": "tls", "listen": "0.0.0.0",
            "settings": '{"sni": "vpn.example.com"}',
        },
        follow_redirects=False,
    )
    assert created.status_code == 303, created.text

    # Снимаем подключение у пользователя, изображая созданное «до фикса».
    page = client.get("/inbounds").text
    assert "TROJAN-OLD" in page
    client.post(
        "/users/1/update",
        data={"user_status": "active", "inbound_ids": [1]},
        follow_redirects=False,
    )

    granted = client.post("/inbounds/2/grant-all", follow_redirects=False)
    assert granted.status_code == 303

    after = client.get("/api/user/user_grant", headers=auth).json()
    assert "trojan" in after["proxies"]
    assert any(link.startswith("trojan://") for link in after["links"]), after["links"]


def test_subscription_page_shows_what_the_client_will_see(client, auth, inbound):
    """Раздел «Подписка»: строки должны совпадать с тем, что уходит клиенту."""
    client.post(
        "/api/user",
        headers=auth,
        json={"username": "user_view", "proxies": {"vless": {}},
              "inbounds": {"vless": ["VLESS-REALITY"]}, "expire": 0},
    )
    user = client.get("/api/user/user_view", headers=auth).json()

    page = client.get("/subscription").text
    assert "Конфигурации в подписке" in page
    # Сервер и подключение из фикстуры видны в списке.
    assert "VLESS-REALITY" in page
    assert "NL-1" in page


def test_subscription_page_explains_what_is_missing(client, auth, inbound):
    """Пустая строка подписки должна объясняться, а не оставлять гадать."""
    client.post(
        "/api/user",
        headers=auth,
        json={"username": "user_blocked", "proxies": {"vless": {}}, "expire": 0},
    )
    blocked = client.get("/api/user/user_blocked", headers=auth).json()

    # Закрываем пользователю единственный сервер — подписка должна опустеть,
    # а причина появиться в списке «не попало».
    users_page = client.get("/users").text
    assert "user_blocked" in users_page

    user_id = None
    import re
    for match in re.finditer(r'href="/users/(\d+)"', users_page):
        candidate = client.get(f"/users/{match.group(1)}").text
        if "user_blocked" in candidate.split("</h1>")[0]:
            user_id = match.group(1)
            break
    assert user_id, "не нашли карточку пользователя"

    client.post(f"/users/{user_id}/nodes", data={}, follow_redirects=False)
    page = client.get(f"/subscription?user_id={user_id}").text
    assert "Не попало в подписку" in page
    assert "закрыт для этого пользователя" in page


def test_subscription_host_can_be_created_and_changes_the_name(client, auth, inbound):
    """Настройка строки — то, ради чего раздел и нужен."""
    # Свой пользователь: у соседних тестов доступ к серверу мог быть закрыт.
    client.post(
        "/api/user",
        headers=auth,
        json={"username": "user_host", "proxies": {"vless": {}},
              "inbounds": {"vless": ["VLESS-REALITY"]}, "expire": 0},
    )
    username = "user_host"

    created = client.post(
        "/subscription/hosts/create",
        data={
            "inbound_id": 1,
            "node_id": 1,
            "remark": "{flag} Мой сервер — {protocol}",
            "address": "cdn.example.com",
            "port": 2053,
            "sni": "cdn.example.com",
        },
        follow_redirects=False,
    )
    assert created.status_code == 303, created.text

    links = client.get(f"/api/user/{username}", headers=auth).json()["links"]
    assert any("cdn.example.com%3A2053" in link or "cdn.example.com:2053" in link
               for link in links), links
    assert any("%D0%9C%D0%BE%D0%B9%20%D1%81%D0%B5%D1%80%D0%B2%D0%B5%D1%80" in link
               for link in links), "название из настройки должно попасть в ссылку"


def _in_own_loop(coro_factory):
    """Выполнить работу с базой в отдельном движке и цикле.

    Пул основного движка принадлежит циклу TestClient — брать из него
    соединения через asyncio.run нельзя, asyncpg на этом ломается.
    """
    import asyncio

    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.core.config import settings

    async def run():
        engine = create_async_engine(settings.DATABASE_URL)
        maker = async_sessionmaker(engine, expire_on_commit=False)
        try:
            async with maker() as session:
                return await coro_factory(session)
        finally:
            await engine.dispose()

    return asyncio.run(run())


def test_traffic_resets_by_strategy_and_unblocks_user(client, auth):
    """Лимит без сброса — мина: трафик копится вечно, и при очередном
    продлении человек навсегда остаётся limited и без связи на всех серверах.
    Marzban обнулял счётчик раз в период, панель должна так же."""
    from datetime import datetime, timedelta

    from sqlalchemy import select

    from app.models import User
    from app.services.node_manager import apply_traffic_resets, enforce_limits

    client.post(
        "/api/user",
        headers=auth,
        json={"username": "user_heavy", "proxies": {"vless": {}},
              "data_limit": 200, "data_limit_reset_strategy": "month"},
    )

    def потратить(used: int, дней_назад: int):
        async def работа(session):
            user = await session.scalar(
                select(User).where(User.username == "user_heavy")
            )
            user.used_traffic = used
            user.traffic_reset_at = datetime.utcnow() - timedelta(days=дней_назад)
            await session.commit()
        _in_own_loop(работа)

    def прогнать():
        async def работа(session):
            сброшено = await apply_traffic_resets(session)
            await enforce_limits(session)
            return сброшено
        return _in_own_loop(работа)

    # Лимит потрачен, но месяц ещё не прошёл — сброса нет, доступ закрыт.
    потратить(used=250, дней_назад=10)
    assert прогнать() == 0
    assert client.get("/api/user/user_heavy", headers=auth).json()["status"] == "limited"

    # Прошёл месяц: трафик обнуляется, накопленное уходит в пожизненный
    # счётчик, а пользователь возвращается в строй сам.
    потратить(used=250, дней_назад=31)
    assert прогнать() == 1

    user = client.get("/api/user/user_heavy", headers=auth).json()
    assert user["used_traffic"] == 0
    assert user["lifetime_used_traffic"] >= 250
    assert user["status"] == "active"


def test_no_reset_strategy_leaves_traffic_alone(client, auth):
    """Стратегия no_reset (по умолчанию) ничего не обнуляет."""
    from datetime import datetime, timedelta

    from sqlalchemy import select

    from app.models import User
    from app.services.node_manager import apply_traffic_resets

    client.post(
        "/api/user",
        headers=auth,
        json={"username": "user_forever_traffic", "proxies": {"vless": {}}},
    )

    async def работа(session):
        user = await session.scalar(
            select(User).where(User.username == "user_forever_traffic")
        )
        user.used_traffic = 999
        user.traffic_reset_at = datetime.utcnow() - timedelta(days=400)
        await session.commit()
        return await apply_traffic_resets(session)

    assert _in_own_loop(работа) == 0
    assert client.get("/api/user/user_forever_traffic",
                      headers=auth).json()["used_traffic"] == 999


def _subscription_names(client, auth):
    """Названия конфигураций в том порядке, в каком их получит приложение."""
    from urllib.parse import unquote

    user = client.get("/api/user/user_12345", headers=auth).json()
    path = user["subscription_url"].replace("https://vpn.example.com", "")
    response = client.get(path, headers={"User-Agent": "v2rayNG/1.8.5"})
    links = base64.b64decode(response.text).decode().splitlines()
    return [unquote(link.rsplit("#", 1)[-1]) for link in links]


def test_subscription_rows_can_be_interleaved(client, auth, inbound):
    """Две записи одного сервера должны уметь разойтись.

    Порядок в подписке сквозной: между записями одного сервера можно
    поставить запись другого — ради этого и делались стрелки.
    """
    second = client.post(
        "/nodes/create",
        data={
            "name": "DE-1",
            "address": "de1.example.com",
            "agent_host": "127.0.0.1",
            "agent_port": 9,
            "agent_token": "node-token",
            "country": "DE",
            "inbound_ids": [1],
        },
        follow_redirects=False,
    )
    assert second.status_code == 303, second.text

    # Номер пользователя берём со страницы: в Marzban-совместимом API его нет.
    page = client.get("/subscription").text
    user_id = re.search(r'value="(\d+)"[^>]*>\s*user_12345', page).group(1)

    created = client.post(
        "/subscription/hosts/create",
        data={
            "inbound_id": 1,
            "node_id": 1,
            "remark": "через фронт",
            "address": "front.example.com",
            "user_id": user_id,
        },
        follow_redirects=False,
    )
    assert created.status_code == 303, created.text

    # Номер немецкого сервера — из его же строки: в форме «создать настройку»
    # он стоит в выборе, к чему настройку применить.
    page = client.get(f"/subscription?user_id={user_id}").text
    german_id = re.search(r'<option value="(\d+)"[^>]*>только DE-1<', page).group(1)

    names = _subscription_names(client, auth)
    assert "через фронт" in names, names
    # На сервере NL-1 две записи одного подключения, и они стоят рядом.
    mine = next(index for index, name in enumerate(names) if "Мой сервер" in name)
    front = names.index("через фронт")
    assert abs(mine - front) == 1, names

    # Двигаем немецкий сервер вниз — он должен встать между ними.
    moved = client.post(
        "/subscription/rows/move",
        data={
            "direction": "down",
            "node_id": german_id,
            "inbound_id": 1,
            "host_id": 0,
            "user_id": user_id,
        },
        follow_redirects=False,
    )
    assert moved.status_code == 303, moved.text

    names = _subscription_names(client, auth)
    mine = next(index for index, name in enumerate(names) if "Мой сервер" in name)
    german = next(index for index, name in enumerate(names) if "DE-1" in name)
    front = names.index("через фронт")
    assert mine < german < front, names


def test_pages_show_flag_images(client, inbound):
    """Флаг в панели — картинка: эмодзи рисуется не в каждой системе."""
    page = client.get("/nodes").text
    assert '<img class="flag" src="/static/flags/nl.svg"' in page
    assert client.get("/static/flags/nl.svg").status_code == 200

    # В названии конфигурации флаг тоже подменяется картинкой, а сам текст
    # уходит клиенту с эмодзи — иначе приложение не нарисует иконку страны.
    assert "/static/flags/de.svg" in client.get("/subscription").text


def test_users_page_shows_presence(client, auth, inbound):
    """Точка «в сети» и понятный статус вместо значения из базы."""
    page = client.get("/users").text
    assert 'class="dot offline"' in page, "нет точки присутствия"
    assert "не подключался" in page
    # Статус словом, а не «active».
    assert "активен" in page

    user_id = re.search(r'value="(\d+)"[^>]*>\s*user_12345', client.get("/subscription").text)
    card = client.get(f"/users/{user_id.group(1)}").text
    assert 'class="dot ' in card


def test_node_row_keeps_rare_actions_behind_a_toggle(client, inbound):
    """Восемь кнопок в строке растягивали её на пол-экрана."""
    page = client.get("/nodes").text

    # Наружу — то, чем пользуются каждый день.
    assert ">Конфиг<" in page and ">Изменить<" in page and ">Ещё<" in page
    # Остальное — в скрытой строке, а не в самой строке сервера.
    row, rest = page.split('id="more-', 1)
    assert "Перезапустить" not in row, "редкое действие осталось в строке"
    assert "Перезапустить" in rest and "Удалить" in rest


def test_checkboxes_are_ours_not_the_system_ones(client, inbound):
    """Системная галочка на тёмном фоне — белый квадрат из оформления ОС."""
    css = client.get("/static/css/app.css").text

    assert 'input[type="checkbox"]' in css
    assert "appearance: none" in css
    # Отклик на нажатие и своя стрелка у выпадающего списка.
    assert 'input[type="checkbox"]:active' in css
    assert "select::-ms-expand" in css


def test_protocols_can_be_switched_per_node_without_deleting(client, auth, inbound):
    """Поменять протоколы у сервера — не удаляя ни подключения, ни настроек.

    Раньше из «Подписки» можно было только выключить подключение сразу у всех.
    Убрать его с одного сервера — значит поменять список серверов, а не что-то
    удалить: настройки строк и ключи пользователей остаются на месте.
    """
    client.post(
        "/api/user",
        headers=auth,
        json={"username": "user_matrix", "proxies": {"vless": {}},
              "inbounds": {"vless": ["VLESS-REALITY"]}, "expire": 0},
    )
    # Своя настройка строки: она должна пережить и снятие, и возврат галочки.
    client.post(
        "/subscription/hosts/create",
        data={"inbound_id": 1, "node_id": 1, "remark": "{flag} Проверка"},
        follow_redirects=False,
    )
    hosts_before = client.get("/subscription").text.count("Проверка")

    detached = client.post(
        "/subscription/nodes/1/inbounds/1/detach", data={}, follow_redirects=False
    )
    assert detached.status_code == 303, detached.text

    # Подключение осталось в панели — исчезло только с этого сервера.
    assert "VLESS-REALITY" in client.get("/inbounds").text
    links = client.get("/api/user/user_matrix", headers=auth).json()["links"]
    assert not any("nl1.example.com" in link for link in links), links

    returned = client.post(
        "/subscription/nodes/inbounds",
        data={"pair": ["1:1"], "node": ["1"], "column": ["1"]},
        follow_redirects=False,
    )
    assert returned.status_code == 303, returned.text

    links = client.get("/api/user/user_matrix", headers=auth).json()["links"]
    assert any("nl1.example.com" in link for link in links), links
    # Настройка строки никуда не делась.
    assert client.get("/subscription").text.count("Проверка") == hosts_before


def test_protocol_matrix_shows_every_pair(client, inbound):
    """Таблица «протокол × сервер» — одно место, где это видно целиком."""
    page = client.get("/subscription").text

    assert "Протоколы на серверах" in page
    assert 'name="pair" value="1:1"' in page
    # Отмеченная клетка — подключение действительно поднято на сервере.
    matrix = page.split('id="node-protocols"', 1)[1]
    assert 'value="1:1"' in matrix and "checked" in matrix


def test_open_form_does_not_stretch_the_table(client, inbound):
    """Форма в раскрытой строке уезжала за правый край экрана."""
    css = client.get("/static/css/app.css").text
    page = client.get("/subscription").text

    # Ячейка раскрытой строки берёт ширину у таблицы, а не наоборот.
    assert ".row-detail > td" in css and "max-width: 0" in css
    assert 'class="row-detail"' in page


def test_matrix_leaves_alone_what_was_not_on_the_page(client, auth, inbound):
    """Сохранение таблицы не должно задевать то, чего в ней не было.

    Браузер присылает только отмеченные клетки: если считать, что пришло
    всё, то сервер, добавленный после открытия страницы, лишится подключений
    от чужого сохранения.
    """
    client.post(
        "/nodes/create",
        data={"name": "FI-later", "address": "fi.example.com", "agent_host": "127.0.0.1",
              "agent_port": 9, "agent_token": "t", "country": "FI", "inbound_ids": [1]},
        follow_redirects=False,
    )
    page = client.get("/subscription").text
    later_id = re.search(r'name="node" value="(\d+)"[^>]*>\s*FI-later', page)
    assert later_id, "нового сервера нет в таблице"

    # Сохраняем таблицу так, будто на странице был только первый сервер.
    saved = client.post(
        "/subscription/nodes/inbounds",
        data={"pair": ["1:1"], "node": ["1"], "column": ["1"]},
        follow_redirects=False,
    )
    assert saved.status_code == 303

    after = client.get("/subscription").text
    row = after.split(f'name="node" value="{later_id.group(1)}"', 1)[1]
    assert "checked" in row.split("</tr>", 1)[0], "чужой сервер потерял подключение"


def test_whole_matrix_saves_on_a_panel_of_nine_servers(client, auth, inbound):
    """На боевом размере сохранение падало пятисоткой.

    Не из-за галочек: перечисление всех изменений не влезало в колонку
    журнала, Postgres отвечал «value too long», и пользователь видел
    Internal Server Error вместо сохранённых настроек.
    """
    for number in range(1, 9):
        client.post(
            "/nodes/create",
            data={"name": f"Сервер номер {number} — длинное название для журнала",
                  "address": f"node{number}.example.com", "agent_host": "127.0.0.1",
                  "agent_port": 9, "agent_token": f"t{number}", "country": "NL"},
            follow_redirects=False,
        )
    client.post(
        "/inbounds/quick",
        data={"preset": "vless_reality_xhttp", "port": 8443,
              "masking_domain": "www.samsung.com"},
        follow_redirects=False,
    )

    page = client.get("/subscription").text
    nodes = sorted(set(re.findall(r'name="node" value="(\d+)"', page)), key=int)
    columns = sorted(set(re.findall(r'name="column" value="(\d+)"', page)), key=int)
    assert len(nodes) >= 9 and len(columns) >= 2

    pairs = [f"{node}:{column}" for node in nodes for column in columns]
    off = client.post(
        "/subscription/nodes/inbounds",
        data={"pair": [], "node": nodes, "column": columns},
        follow_redirects=False,
    )
    assert off.status_code == 303, off.text
    on = client.post(
        "/subscription/nodes/inbounds",
        data={"pair": pairs, "node": nodes, "column": columns},
        follow_redirects=False,
    )
    assert on.status_code == 303, on.text

    # В журнале — итог, а не простыня, и он не оборван.
    assert "убрано" in client.get("/logs").text


def test_host_can_apply_to_every_server_without_picking_one(client, auth, inbound):
    """«Настроить» в строке молча привязывала настройку к её серверу.

    У переднего сервера и CDN адрес общий для всех, и выбирать сервер там
    незачем — но другого способа, кроме как открыть строку конкретного
    сервера, в разделе не было.
    """
    client.post(
        "/api/user",
        headers=auth,
        json={"username": "user_anynode", "proxies": {"vless": {}},
              "inbounds": {"vless": ["VLESS-REALITY"]}, "expire": 0},
    )

    def front_links() -> int:
        links = client.get("/api/user/user_anynode", headers=auth).json()["links"]
        return sum(1 for link in links if "158.160.201.58" in link)

    page = client.get("/subscription").text
    nodes = sorted(set(re.findall(r'name="node" value="(\d+)"', page)), key=int)
    assert len(nodes) >= 2, "для проверки нужно больше одного сервера"

    # Форма отдаёт пустой node_id — «всем серверам».
    created = client.post(
        "/subscription/hosts/create",
        data={"inbound_id": 1, "node_id": "", "remark": "{flag} Через фронт",
              "address": "158.160.201.58"},
        follow_redirects=False,
    )
    assert created.status_code == 303, created.text
    assert front_links() >= 2, "настройка осталась на одном сервере"

    # И обратно: настройку можно вернуть одному серверу. Наша — самая свежая,
    # то есть с наибольшим номером.
    page = client.get("/subscription").text
    host_id = max(int(item) for item in re.findall(r"/subscription/hosts/(\d+)/update", page))
    client.post(
        f"/subscription/hosts/{host_id}/update",
        data={"remark": "{flag} Через фронт", "address": "158.160.201.58",
              "node_id": nodes[0], "sort_order": 0},
        follow_redirects=False,
    )
    assert front_links() == 1


def test_masking_page_sets_a_domain_per_server(client, auth, inbound):
    """Свой маскировочный домен у сервера — и в ссылке, и в разделе."""
    page = client.get("/masking")
    assert page.status_code == 200
    assert "Подбор маскировки" in page.text and "www.lovelive-anime.jp" in page.text

    client.post(
        "/api/user",
        headers=auth,
        json={"username": "user_mask", "proxies": {"vless": {}},
              "inbounds": {"vless": ["VLESS-REALITY"]}, "expire": 0},
    )
    saved = client.post(
        "/masking/1/node-domain",
        data={"node_id": 1, "domain": "https://www.kone.com/"},
        follow_redirects=False,
    )
    assert saved.status_code == 303, saved.text

    links = client.get("/api/user/user_mask", headers=auth).json()["links"]
    assert any("nl1.example.com" in link and "sni=www.kone.com" in link for link in links), links
    # Остальные серверы остались на общем домене.
    assert any("sni=www.microsoft.com" in link for link in links), links

    # Мусор вместо домена — понятный отказ, а не сломанный конфиг.
    bad = client.post("/masking/1/node-domain", data={"node_id": 1, "domain": "не домен"},
                      follow_redirects=False)
    assert bad.status_code == 422

    # Без проверки с нод домены берутся из каталога — разные у всех серверов.
    assert client.post("/masking/1/auto", follow_redirects=False).status_code == 303
    plan = client.get("/masking").text.split('id="inbound-1"', 1)[1].split('id="inbound-', 1)[0]
    assert "стоит сразу на" not in plan, "после раздачи домены не должны совпадать"
    own = re.findall(r'name="domain" list="masking-domains" value="([^"]+)"', plan)
    assert len(own) >= 2 and len(own) == len(set(own)), own

    # Проверка с нод, которые не отвечают, не роняет страницу: ошибка видна.
    probed = client.post("/masking/probe", data={"extra": "www.example.jp", "only_extra": "true"},
                         follow_redirects=False)
    assert probed.status_code == 303
    assert "агент не отвечает" in client.get("/masking").text

    # Сброс — пустые поля у всех серверов: дальше проверки ждут общий домен.
    page = client.get("/subscription").text
    fields = set(re.findall(r'name="(domain_\d+)"', page))
    client.post("/masking/1/node-domains", data={key: "" for key in fields}, follow_redirects=False)
    links = client.get("/api/user/user_mask", headers=auth).json()["links"]
    assert not any("sni=www.kone.com" in link for link in links)


def test_subscription_survives_non_ascii_in_headers(client, auth, inbound):
    """Заголовки HTTP — только latin-1.

    Кириллица в имени пользователя роняла его подписку, а в ссылке поддержки —
    подписку у всех сразу: одна опечатка в «Настройках», и пятисотка вместо
    конфигов.
    """
    created = client.post(
        "/api/user",
        headers=auth,
        json={"username": "вася", "proxies": {"vless": {}},
              "inbounds": {"vless": ["VLESS-REALITY"]}, "expire": 0},
    )
    assert created.status_code == 200, created.text
    path = created.json()["subscription_url"].replace("https://vpn.example.com", "")

    client.post("/settings/subscription",
                data={"support_url": "https://t.me/поддержка", "announce_url": "https://сайт.рф/"},
                follow_redirects=False)

    response = client.get(path, headers={"User-Agent": "v2rayNG/1.8.5"})
    assert response.status_code == 200
    assert "filename*=UTF-8''%D0%B2" in response.headers["content-disposition"]
    assert response.headers["support-url"] == "https://t.me/%D0%BF%D0%BE%D0%B4%D0%B4%D0%B5%D1%80%D0%B6%D0%BA%D0%B0"

    # Возвращаем настройки, чтобы не мешать соседним проверкам.
    client.post("/settings/subscription", data={}, follow_redirects=False)


def test_nodes_page_shows_who_sits_on_which_server(client, auth, inbound):
    """Во «Серверах» видно, кто на каком сервере, — по трафику через него."""
    import asyncio

    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from app.core.config import settings
    from app.models.node import Node
    from app.models.user import User
    from app.services import node_manager

    client.post(
        "/api/user",
        headers=auth,
        json={"username": "user_onnode", "proxies": {"vless": {}},
              "inbounds": {"vless": ["VLESS-REALITY"]}, "expire": 0},
    )

    async def traffic() -> None:
        # Отдельный движок: пул приложения живёт в цикле TestClient.
        engine = create_async_engine(settings.DATABASE_URL)
        async with AsyncSession(engine, expire_on_commit=False) as session:
            node = await session.get(Node, 1)
            await node_manager._record_usage(
                session, node, {"user_onnode": {"uplink": 1000, "downlink": 5000}}, {}
            )
            await session.commit()
        await engine.dispose()

    asyncio.run(traffic())

    page = client.get("/nodes").text
    row = page.split('id="users-1"', 1)[1].split("</tr>\n      {% endif %}", 1)[0]
    assert "user_onnode" in row
    assert "в сети" in page
    # На другом сервере этого человека нет.
    other = page.split('id="users-2"', 1)
    assert len(other) == 1 or "user_onnode" not in other[1].split('id="more-2"', 1)[0]


def test_masking_domain_is_changed_right_from_the_subscription(client, auth, inbound):
    """Домен сервера виден в строке подписки и меняется там же."""
    page = client.get("/subscription").text
    assert 'class="domain-chip' in page
    assert "Маскировка «VLESS-REALITY» по серверам" in page

    user_id = re.search(r'<option value="(\d+)" selected>', page).group(1)
    back = f"/subscription?user_id={user_id}#entry-1-1-0"
    saved = client.post(
        "/masking/1/node-domain",
        data={"node_id": 1, "domain": "www.kone.com", "back": back},
        follow_redirects=False,
    )
    # Возвращает туда же, откуда пришли, — к раскрытой строке.
    assert saved.status_code == 303 and saved.headers["location"] == back
    assert "🎭 www.kone.com" in client.get(back.split("#")[0]).text
    assert 'name="domain_1" list="masking-domains"\n                             value="www.kone.com"' in client.get(back.split("#")[0]).text

    # Сброс — отдельной кнопкой, без двух полей с одним именем.
    client.post("/masking/1/node-domain",
                data={"node_id": 1, "domain": "www.kone.com", "reset": "true"},
                follow_redirects=False)
    assert "🎭 www.kone.com" not in client.get(back.split("#")[0]).text

    # Чужой адрес в back — не повод уводить администратора с панели.
    away = client.post("/masking/1/node-domain",
                       data={"node_id": 1, "domain": "", "back": "//evil.example/"},
                       follow_redirects=False)
    assert away.headers["location"].startswith("/masking")


def test_dashboard_lists_what_needs_attention(client, auth, inbound):
    """Поломки, которые раньше искались перебором команд, видны на обзоре."""
    page = client.get("/").text
    assert "Требует внимания" in page
    # Ноды в тестах не отвечают — это ошибка, и она идёт первой.
    assert "Серверы с ошибкой" in page
    # Один домен на нескольких серверах и домен из гайдов.
    assert "один домен www.microsoft.com" in page
    assert "домен из популярных гайдов" in page

    # Строка со своим SNI, которого REALITY не примет, — молча не работает.
    client.post("/subscription/hosts/create",
                data={"inbound_id": 1, "node_id": 1, "remark": "кривой SNI", "sni": "www.other.example"},
                follow_redirects=False)
    assert "SNI www.other.example не принимается сервером" in client.get("/").text

    # Общий порт двух подключений проверен на живом Xray: он не падает, а
    # делит порт, и половина соединений уходит не туда. Такого не собрать...
    refused = client.post("/inbounds/quick",
                          data={"preset": "vless_reality_xhttp", "port": 443,
                                "masking_domain": "www.kone.com", "node_ids": [1]},
                          follow_redirects=False)
    assert refused.status_code == 422 and "уже занят" in refused.text

    # ...а без явного порта шаблон сам берёт свободный, а не свой 443.
    client.post("/inbounds/quick",
                data={"preset": "vless_reality_xhttp", "masking_domain": "www.kone.com",
                      "node_ids": [1]},
                follow_redirects=False)
    tags = client.get("/inbounds").text
    xhttp_port = int(re.search(r"VLESS-REALITY-XHTTP[\s\S]{0,800}?(\d{4,5})", tags).group(1))
    assert xhttp_port != 443

    # Уже собранный конфликт (до этой версии панели) находится и чинится кнопкой.
    import asyncio

    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from app.core.config import settings
    from app.models.inbound import Inbound

    async def set_port(tag: str, port: int) -> int:
        engine = create_async_engine(settings.DATABASE_URL)
        async with AsyncSession(engine, expire_on_commit=False) as session:
            inbound = (await session.execute(select(Inbound).where(Inbound.tag == tag))).scalar_one()
            inbound.port = port
            await session.commit()
            inbound_id = inbound.id
        await engine.dispose()
        return inbound_id

    xhttp_id = asyncio.run(set_port("VLESS-REALITY-XHTTP", 443))
    page = client.get("/").text
    assert "делят порт 443" in page and "половина подключений" in page
    moved = client.post(f"/inbounds/{xhttp_id}/move-port", data={"back": "/"},
                        follow_redirects=False)
    assert moved.status_code == 303 and moved.headers["location"] == "/"
    assert "делят порт 443" not in client.get("/").text


def test_all_outdated_agents_update_with_one_button(client, inbound):
    page = client.get("/nodes").text
    response = client.post("/nodes/update-agents", follow_redirects=False)
    assert response.status_code == 303
    # Агенты в тестах недоступны — ошибка записана в журнал, а не пятисотка.
    assert "node.update_agent" in client.get("/logs").text
    assert "Обновить агентов" in page or "агент устарел" not in page


def test_every_server_gets_its_own_domain_from_one_form(client, auth, inbound):
    """В «Настроить» подписки — домены всех серверов подключения разом."""
    page = client.get("/subscription").text
    fields = sorted(set(re.findall(r'name="domain_(\d+)"', page)), key=int)
    assert len(fields) >= 2, "в блоке должны быть все серверы подключения"

    domains = {f"domain_{node_id}": f"www.test{node_id}.example" for node_id in fields}
    saved = client.post("/masking/1/node-domains",
                        data={**domains, "back": "/subscription#x"}, follow_redirects=False)
    assert saved.status_code == 303 and saved.headers["location"] == "/subscription#x"

    client.post("/api/user", headers=auth,
                json={"username": "user_bulk", "proxies": {"vless": {}},
                      "inbounds": {"vless": ["VLESS-REALITY"]}, "expire": 0})
    links = client.get("/api/user/user_bulk", headers=auth).json()["links"]
    for node_id in fields:
        assert any(f"sni=www.test{node_id}.example" in link for link in links), links

    # Одна опечатка — и ничего не сохраняется, а не половина.
    broken = {**domains, f"domain_{fields[0]}": "www.changed.example", f"domain_{fields[1]}": "не домен"}
    assert client.post("/masking/1/node-domains", data=broken,
                       follow_redirects=False).status_code == 422
    links = client.get("/api/user/user_bulk", headers=auth).json()["links"]
    assert not any("www.changed.example" in link for link in links)

    # Пустые поля — назад к общему домену.
    client.post("/masking/1/node-domains", data={key: "" for key in domains}, follow_redirects=False)
    links = client.get("/api/user/user_bulk", headers=auth).json()["links"]
    assert not any(".example&" in link or ".example#" in link for link in links if "test" in link)


def test_shared_port_cannot_be_built_through_other_doors(client, inbound):
    """Ни правкой подключения, ни таблицей протоколов общий порт не собрать."""
    page = client.get("/inbounds").text
    xhttp_id = re.search(r'/inbounds/(\d+)/update"[\s\S]{0,400}?VLESS-REALITY-XHTTP|VLESS-REALITY-XHTTP[\s\S]{0,4000}?/inbounds/(\d+)/update', page)
    inbound_id = next(group for group in xhttp_id.groups() if group)

    import json
    edit = client.post(f"/inbounds/{inbound_id}/update", data={
        "tag": "VLESS-REALITY-XHTTP", "protocol": "vless", "port": 443, "network": "xhttp",
        "security": "reality", "listen": "0.0.0.0", "settings": json.dumps({}), "node_ids": [1],
    }, follow_redirects=False)
    assert edit.status_code == 422 and "уже занят" in edit.text

    # Таблица: на новом сервере порт XHTTP уже занят другим подключением —
    # поставить туда XHTTP галочкой нельзя.
    sub = client.get("/subscription").text
    header = re.search(r'name="column" value="%s">\s*VLESS-REALITY-XHTTP\s*<div[^>]*>\s*vless:(\d+)' % inbound_id, sub)
    xhttp_port = int(header.group(1))
    client.post("/nodes/create", data={
        "name": "SE-ports", "address": "se.example.com", "agent_host": "127.0.0.1",
        "agent_port": 9, "agent_token": "t", "country": "SE", "inbound_ids": [],
    }, follow_redirects=False)
    sub = client.get("/subscription").text
    new_node = re.search(r'name="node" value="(\d+)">\s*SE-ports', sub).group(1)
    # Новый сервер «как все» получил XHTTP — снимаем его оттуда таблицей и
    # ставим на тот же порт другое подключение.
    client.post(f"/subscription/nodes/{new_node}/inbounds/{inbound_id}/detach", data={},
                follow_redirects=False)
    blocker = client.post("/inbounds/quick", data={
        "preset": "vless_reality", "port": xhttp_port, "masking_domain": "www.abb.com",
        "node_ids": [new_node],
    }, follow_redirects=False)
    assert blocker.status_code == 303, blocker.text

    sub = client.get("/subscription").text
    nodes = sorted(set(re.findall(r'name="node" value="(\d+)"', sub)), key=int)
    columns = sorted(set(re.findall(r'name="column" value="(\d+)"', sub)), key=int)
    current = re.findall(r'name="pair" value="(\d+:\d+)"\s*checked', sub)
    refused = client.post("/subscription/nodes/inbounds",
                          data={"pair": current + [f"{new_node}:{inbound_id}"], "node": nodes,
                                "column": columns},
                          follow_redirects=False)
    assert refused.status_code == 422 and "нельзя поднять" in refused.text



def test_new_server_does_not_take_two_inbounds_on_one_port(client, inbound):
    """Сервер «как все» не должен собирать общий порт из чужих подключений."""
    import asyncio

    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from app.core.config import settings
    from app.models.inbound import Inbound
    from app.models.node import Node

    client.post("/nodes/create", data={
        "name": "FI-clash", "address": "fi2.example.com", "agent_host": "127.0.0.1",
        "agent_port": 9, "agent_token": "t", "country": "FI",
    }, follow_redirects=False)

    async def ports_on_new_node():
        engine = create_async_engine(settings.DATABASE_URL)
        async with AsyncSession(engine) as session:
            node = (await session.execute(select(Node).where(Node.name == "FI-clash"))).scalar_one()
            taken = [(i.port, i.protocol.value == "hysteria2") for i in node.inbounds if i.is_enabled]
        await engine.dispose()
        return taken

    taken = asyncio.run(ports_on_new_node())
    assert taken and len(taken) == len(set(taken)), taken


def test_autumn_2026_masking_issues_are_shown_and_fixed(client, auth, inbound):
    """Старый профиль XHTTP и выделяемый ТСПУ отпечаток видны на обзоре и чинятся."""
    import asyncio

    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from app.core.config import settings
    from app.models.inbound import Inbound
    from app.services import xhttp

    async def make_old(tag: str) -> int:
        engine = create_async_engine(settings.DATABASE_URL)
        async with AsyncSession(engine, expire_on_commit=False) as session:
            item = (await session.execute(select(Inbound).where(Inbound.tag == tag))).scalar_one()
            old = dict(item.settings)
            old.pop("clientMode", None)
            old["mode"] = "packet-up"
            old["extra"] = xhttp.anti_freeze_settings()
            old["fingerprint"] = "chrome"
            item.settings = old
            await session.commit()
            inbound_id = item.id
        await engine.dispose()
        return inbound_id

    inbound_id = asyncio.run(make_old("VLESS-REALITY-XHTTP"))
    page = client.get("/").text
    assert "XHTTP на старом профиле «дробление»" in page
    assert "отпечаток TLS «chrome»" in page

    moved = client.post(f"/inbounds/{inbound_id}/xhttp-profile",
                        data={"profile": "low_handshake", "back": "/"}, follow_redirects=False)
    assert moved.status_code == 303 and moved.headers["location"] == "/"
    assert "старом профиле" not in client.get("/").text
    # Переключатель в подборе маскировки показывает новый профиль.
    assert 'value="low_handshake" selected' in client.get("/masking").text


def test_neighbours_and_core_update_survive_unreachable_agents(client, inbound):
    """Ноды в тестах не отвечают — страница и журнал говорят об этом, без пятисоток."""
    found = client.post("/masking/neighbors", follow_redirects=False)
    assert found.status_code == 303
    _wait_masking_background(client)
    page = client.get("/masking").text
    assert "Соседи по подсети" in page and "агент не отвечает" in page

    used = client.post("/masking/use-neighbor", data={"node_id": 1, "domain": "shop.neighbour.fi"},
                       follow_redirects=False)
    assert used.status_code == 303
    assert "shop.neighbour.fi" in client.get("/masking").text

    assert client.post("/nodes/update-xray", follow_redirects=False).status_code == 303


def test_nodes_page_shows_day_traffic_and_protocols(client, auth, inbound):
    """«Серверы»: трафик за сутки и протокол, которым человек пользуется."""
    import asyncio

    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from app.core.config import settings
    from app.models.node import Node
    from app.services import node_manager, stats_email

    client.post("/api/user", headers=auth,
                json={"username": "user_proto", "proxies": {"vless": {}},
                      "inbounds": {"vless": ["VLESS-REALITY"]}, "expire": 0})

    async def traffic() -> None:
        engine = create_async_engine(settings.DATABASE_URL)
        async with AsyncSession(engine, expire_on_commit=False) as session:
            node = await session.get(Node, 1)
            await node_manager._record_usage(
                session, node,
                # Метки, как их теперь присылает Xray: имя|номер подключения.
                {stats_email.make("user_proto", 1): {"uplink": 1_000_000, "downlink": 4_000_000}},
                {"uplink": 1_000_000, "downlink": 4_000_000},
            )
            await session.commit()
        await engine.dispose()

    asyncio.run(traffic())

    page = client.get("/nodes").text
    assert "с 00:00 CET/CEST" in page
    assert "Протоколы сегодня" in page
    row = page.split('id="users-1"', 1)[1].split('id="more-1"', 1)[0]
    assert "user_proto" in row
    # Протокол — по подключению, через которое шёл трафик.
    assert 'class="proto-chip"' in row and "VLESS-REALITY" in row
    assert "4.8 MB" in row or "4.77 MB" in row or "5.0 MB" in row


def test_server_access_mode_all_or_selected(client, auth, inbound):
    """Сервер «только выбранным»: в подписке только у тех, кому выдан."""
    import asyncio

    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from app.core.config import settings
    from app.models.user import User

    for name in ("vip_a", "vip_b"):
        created = client.post("/api/user", headers=auth,
                              json={"username": name, "proxies": {"vless": {}},
                                    "inbounds": {"vless": ["VLESS-REALITY"]}, "expire": 0})
        assert created.status_code == 200, created.text

    def ids() -> dict:
        async def load() -> dict:
            engine = create_async_engine(settings.DATABASE_URL)
            async with AsyncSession(engine) as session:
                rows = (await session.execute(select(User.username, User.id))).all()
            await engine.dispose()
            return dict(rows)
        return asyncio.run(load())

    def links(username: str) -> int:
        user = client.get(f"/api/user/{username}", headers=auth).json()
        path = user["subscription_url"].replace("https://vpn.example.com", "")
        body = client.get(path, headers={"User-Agent": "v2rayNG/1.8.5"}).text
        try:
            decoded = base64.b64decode(body).decode()
        except Exception:
            decoded = body
        # Считаем только ссылки на сервер 1: к этому месту модуля серверов
        # в базе уже с десяток, и подписка содержит их все.
        return sum(1 for line in decoded.splitlines()
                   if line.startswith("vless://") and "@nl1.example.com:" in line)

    user_ids = ids()
    # По умолчанию сервер у всех. Сколько на нём подключений, зависит от
    # предыдущих тестов модуля, поэтому сравниваем с исходным числом.
    base = {name: links(name) for name in ("vip_a", "vip_b", "user_proto")}
    assert all(count >= 1 for count in base.values()), base

    switched = client.post("/nodes/1/access-mode", data={"mode": "selected"},
                           follow_redirects=False)
    assert switched.status_code == 303
    assert "open=access-1" in switched.headers["location"]
    # Никому не выдан — пропал у всех, в том числе у user_proto, у которого
    # строка доступа появилась от учёта трафика.
    assert links("vip_a") == 0 and links("vip_b") == 0 and links("user_proto") == 0
    page = client.get("/nodes").text
    assert "только выбранным · 0" in page

    added = client.post("/nodes/1/access/add", data={"users": "@vip_a, nobody_here"},
                        follow_redirects=False)
    assert added.status_code == 303
    assert "missing=nobody_here" in added.headers["location"]
    page = client.get(added.headers["location"]).text
    assert "Не нашёл пользователей: nobody_here" in page
    access_row = page.split('id="access-1"', 1)[1].split("</tr>", 1)[0]
    assert "hidden" not in access_row.split(">", 1)[0]
    assert "vip_a" in access_row and "vip_b" not in access_row
    assert links("vip_a") == base["vip_a"] and links("vip_b") == 0

    # Со страницы пользователя: галочка «выдан».
    detail = client.get(f"/users/{user_ids['vip_b']}").text
    assert "только выбранным" in detail and "выдан" in detail
    saved = client.post(f"/users/{user_ids['vip_b']}/nodes",
                        data={"node_allowed_1": "on", "node_limit_1": ""},
                        follow_redirects=False)
    assert saved.status_code == 303
    assert links("vip_b") == base["vip_b"]

    removed = client.post(f"/nodes/1/access/{user_ids['vip_a']}/remove",
                          follow_redirects=False)
    assert removed.status_code == 303
    assert links("vip_a") == 0 and links("vip_b") == base["vip_b"]

    back = client.post("/nodes/1/access-mode", data={"mode": "all"}, follow_redirects=False)
    assert back.status_code == 303
    assert {name: links(name) for name in base} == base

    bad = client.post("/nodes/1/access-mode", data={"mode": "nobody"}, follow_redirects=False)
    assert bad.status_code == 422


def test_probe_panel_and_key_on_servers(client, inbound):
    """Зонд: отдельная страница проверки, ключ попадает в конфиг серверов."""
    page = client.get("/probes").text
    assert 'action="/probes/create"' in page and "Добавить зонд" in page
    # Пока зонда нет, служебного ключа в конфиге сервера нет.
    assert "__probe__" not in client.get("/nodes/1/config").text

    created = client.post(
        "/probes/create",
        data={"name": "Россия", "address": "https://ru.example.com/", "agent_port": 8443},
        follow_redirects=False,
    )
    assert created.status_code == 303, created.text

    page = client.get("/probes").text
    assert "ru.example.com:8443" in page
    assert "install_agent.sh" in page and "Проверить сейчас" in page
    assert "__probe__" in client.get("/nodes/1/config").text

    # Выключенный зонд — ключ с серверов уходит.
    assert client.post("/probes/1/toggle", follow_redirects=False).status_code == 303
    assert "__probe__" not in client.get("/nodes/1/config").text
    assert client.post("/probes/1/toggle", follow_redirects=False).status_code == 303

    assert client.post("/probes/1/delete", follow_redirects=False).status_code == 303
    assert "ru.example.com" not in client.get("/probes").text
    assert "probe.create" in client.get("/logs").text


def test_bridge_created_from_probe(client, auth, inbound, monkeypatch):
    """Мост: сервер в подписке, конфиг ведёт трафик на иностранные серверы."""
    import re

    from app.services.node_client import NodeClient

    async def fake_domains(self, domains):
        return {"results": [{"domain": "www.ozon.ru", "ok": True, "ms": 30},
                            {"domain": "vk.com", "ok": False}]}

    monkeypatch.setattr(NodeClient, "probe_domains", fake_domains)
    created = client.post("/probes/create", data={"name": "РФ", "address": "127.0.0.8"},
                          follow_redirects=False)
    assert created.status_code == 303
    page = client.get("/probes").text
    probe_id = int(re.search(r'action="/probes/(\d+)/bridge"', page).group(1))
    made = client.post(f"/probes/{probe_id}/bridge", follow_redirects=False)
    assert made.status_code == 303, made.text
    # Повторное нажатие второй мост не создаёт.
    client.post(f"/probes/{probe_id}/bridge", follow_redirects=False)

    page = client.get("/nodes").text
    assert page.count("РФ — мост") >= 1 and "Выбор по задержке" in page
    ids = sorted({int(x) for x in re.findall(r'/nodes/(\d+)/config', page)})
    configs = {i: client.get(f"/nodes/{i}/config").text for i in ids}
    bridges = [text for text in configs.values() if "UPSTREAM" in text]
    assert len(bridges) == 1
    assert "www.ozon.ru" in bridges[0] and "leastPing" in bridges[0]
    # Иностранный сервер принимает служебный ключ моста.
    assert any("__probe__" in text and "UPSTREAM" not in text for text in configs.values())

    # Мост — в подписке у пользователя.
    user = client.get("/api/user/user_12345", headers=auth).json()
    path = user["subscription_url"].replace("https://vpn.example.com", "")
    links = base64.b64decode(client.get(path, headers={"User-Agent": "v2rayNG/1.8.5"}).text).decode()
    assert "127.0.0.8:443" in links and "sni=www.ozon.ru" in links



def test_any_server_can_become_bridge_and_back(client, inbound, monkeypatch):
    """Сервер в Яндексе добавлен обычным — делаем мостом одной кнопкой."""
    import re

    from app.services.node_client import NodeClient

    async def fake_domains(self, domains):
        return {"results": [{"domain": "dzen.ru", "ok": True, "ms": 12}]}

    monkeypatch.setattr(NodeClient, "probe_domains", fake_domains)
    created = client.post("/nodes/create", data={
        "name": "Yandex-RU", "address": "51.250.0.1", "agent_host": "127.0.0.1",
        "agent_port": 10, "agent_token": "ya-token", "country": "RU"}, follow_redirects=False)
    assert created.status_code == 303
    page = client.get("/nodes").text
    node_id = int(re.search(r'action="/nodes/(\d+)/bridge"[^>]*\n[^\n]*Yandex-RU', page).group(1))

    assert client.post(f"/nodes/{node_id}/bridge", follow_redirects=False).status_code == 303
    config = client.get(f"/nodes/{node_id}/config").text
    assert "UPSTREAM" in config and "dzen.ru" in config
    # На мосту — только мостовое подключение.
    assert "VLESS-REALITY-RU-BRIDGE" in config and "&quot;tag&quot;: &quot;VLESS-REALITY&quot;" not in config
    assert "мост" in client.get("/nodes").text

    assert client.post(f"/nodes/{node_id}/unbridge", follow_redirects=False).status_code == 303
    config = client.get(f"/nodes/{node_id}/config").text
    assert "UPSTREAM" not in config and "VLESS-REALITY-RU-BRIDGE" not in config


def test_random_neighbors_from_masking_page(client, inbound):
    """«Раздать случайных соседей»: свой случайный сосед каждому серверу."""
    import re

    from app.web import masking as masking_web

    page = client.get("/nodes").text
    ids = sorted({int(x) for x in re.findall(r'/nodes/(\d+)/config', page)})
    configs = {i: client.get(f"/nodes/{i}/config").text for i in ids}
    plain = [i for i in ids if "UPSTREAM" not in configs[i] and "VLESS-REALITY" in configs[i]][:2]
    assert plain, "нужен хоть один обычный сервер с REALITY"
    pool = [f"n{i}.neighbor.example" for i in range(6)]
    for node_id in plain:
        masking_web._LAST_NEIGHBORS[node_id] = {"results": [
            {"domain": d, "ok": True, "same_subnet": True, "ms": 5} for d in pool]}
    try:
        assert "Раздать случайных соседей" in client.get("/masking").text
        done = client.post("/masking/neighbors/random", follow_redirects=False)
        assert done.status_code == 303, done.text
        got = []
        for node_id in plain:
            config = client.get(f"/nodes/{node_id}/config").text
            hits = [d for d in pool if d in config]
            assert len(hits) == 1, hits
            got.append(hits[0])
        assert len(set(got)) == len(got)
        assert "случайные соседи" in client.get("/logs").text
    finally:
        masking_web._LAST_NEIGHBORS.clear()


def test_same_server_name_is_not_a_500(client, inbound):
    """Живой случай: «France - Paris» добавили второй раз — была ошибка 500."""
    data = {"name": "France - Paris", "address": "fr.example.com", "agent_host": "127.0.0.1",
            "agent_port": 9, "agent_token": "fr-token", "country": "FR"}
    assert client.post("/nodes/create", data=data, follow_redirects=False).status_code == 303
    # Повторная отправка той же формы — просто назад к списку.
    assert client.post("/nodes/create", data=data, follow_redirects=False).status_code == 303
    other = dict(data, address="other.example.com")
    clash = client.post("/nodes/create", data=other, follow_redirects=False)
    assert clash.status_code == 409 and "уже есть" in clash.text
    page = client.get("/nodes").text
    assert page.count("France - Paris</div>") <= 1 or page.count(">France - Paris<") <= 1


def test_best_domain_button(client, inbound, monkeypatch):
    """«Подобрать лучший домен»: сосед из своей /24 побеждает каталог."""
    import re

    from app.services.node_client import NodeClient
    from app.web import masking as masking_web

    async def fake_neighbors(self, ip):
        return {"subnet": "x", "results": [{"domain": "best.neighbor.example", "ok": True,
                                            "same_subnet": True, "ms": 3, "neighbor_ip": "127.0.0.9"}]}

    async def fake_probe(self, domains):
        return {"results": [{"domain": d, "ok": True, "ms": 50} for d in domains]}

    async def fake_ip(address):
        return "127.0.0.1"

    monkeypatch.setattr(NodeClient, "neighbors", fake_neighbors)
    monkeypatch.setattr(NodeClient, "probe_domains", fake_probe)
    monkeypatch.setattr(masking_web, "_public_ipv4", fake_ip)
    page = client.get("/nodes").text
    ids = sorted({int(x) for x in re.findall(r'/nodes/(\d+)/config', page)})
    plain = [i for i in ids if "VLESS-REALITY" in client.get(f"/nodes/{i}/config").text
             and "UPSTREAM" not in client.get(f"/nodes/{i}/config").text]
    node_id = plain[0]
    assert "Подобрать лучший домен всем серверам" in client.get("/masking").text
    done = client.post("/masking/best", data={"node_id": node_id}, follow_redirects=False)
    assert done.status_code == 303, done.text
    _wait_masking_background(client)
    assert "best.neighbor.example" in client.get(f"/nodes/{node_id}/config").text
    assert "best.neighbor.example" in client.get("/masking").text
    masking_web._LAST_BEST.clear(); masking_web._LAST_NEIGHBORS.clear(); masking_web._LAST_PROBE.clear()


def _wait_masking_background(client, timeout=20):
    """Поиск соседей и подбор доменов идут в фоне — дождаться окончания."""
    import time as _time

    from app.web import masking as masking_web

    deadline = _time.time() + timeout
    while masking_web._RUNNING and _time.time() < deadline:
        client.get("/login")  # даём циклу TestClient поработать
        _time.sleep(0.05)
    assert not masking_web._RUNNING


def test_unconnected_server_can_become_bridge(client, inbound):
    """Живой случай: «Сделать мостом» у сервера без агента давало 502."""
    import re

    created = client.post("/nodes/create", data={
        "name": "RU-new", "address": "51.250.9.9", "agent_host": "127.0.0.1",
        "agent_port": 11, "agent_token": "new-token", "country": "RU"}, follow_redirects=False)
    assert created.status_code == 303
    page = client.get("/nodes").text
    node_id = int(re.search(r'action="/nodes/(\d+)/bridge"[^>]*\n[^\n]*RU-new', page).group(1))
    made = client.post(f"/nodes/{node_id}/bridge", follow_redirects=False)
    assert made.status_code == 303, made.text
    config = client.get(f"/nodes/{node_id}/config").text
    assert "VLESS-REALITY-RU-BRIDGE" in config and "UPSTREAM" in config
    assert "домен не проверен" in client.get("/logs").text
    assert "Подобрать маскировку моста" in client.get("/nodes").text
    client.post(f"/nodes/{node_id}/unbridge", follow_redirects=False)


def test_traffic_day_boundary(inbound):
    """Два соседних часа по разные стороны полуночи. Данные не удаляются."""
    import asyncio
    from datetime import datetime, timedelta

    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from app.core.config import settings
    from app.models.usage import NodeUsage, NodeUserInboundUsage, NodeUserUsage
    from app.models.user import User
    from app.services import node_stats
    from app.web.dashboard import _traffic_series

    async def check():
        engine = create_async_engine(settings.DATABASE_URL)
        try:
            async with AsyncSession(engine) as session:
                user = User(username="traffic_boundary")
                session.add(user)
                await session.flush()
                user_id = user.id
                midnight = datetime(2024, 10, 26, 22)  # 00:00 CEST
                for offset, size in [(-1, 1000), (0, 10), (2, 20), (3, 30)]:
                    bucket = dict(node_id=1, created_at=midnight + timedelta(hours=offset))
                    session.add(NodeUsage(**bucket, uplink=1, downlink=size - 1))
                    session.add(NodeUserUsage(**bucket, user_id=user_id, used_traffic=size))
                    session.add(NodeUserInboundUsage(
                        **bucket, user_id=user_id, inbound_id=1, used_traffic=size,
                    ))
                await session.flush()
                for offset, expected in [(-1, 1000), (0, 10), (3, 60), (25, 0)]:
                    now = midnight + timedelta(hours=offset)
                    day = await node_stats.day_stats(session, now)
                    assert day["node_total"].get(1, 0) == expected
                    assert day["user_day"].get((1, user_id), 0) == expected
                    assert sum(b for _, b in day["node_protocols"].get(1, [])) == expected
                    assert sum(b for _, b in day["user_protocols"].get((1, user_id), [])) == expected
                    series = await _traffic_series(session, now)
                    assert sum(p["value"] for p in series) == expected
                    if offset == 3:
                        assert [p["value"] for p in series if p["hour"] == "02:00"] == [20, 30]
        finally:
            await engine.dispose()

    asyncio.run(check())
