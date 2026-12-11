"""HTTP-клиент к агенту ноды."""

from typing import Any, Dict, Optional

import httpx

from app.core.config import settings
from app.models.node import Node


class NodeError(Exception):
    """Нода недоступна или вернула ошибку."""


class NodeUnauthorized(NodeError):
    """Агент вернул HTTP 401."""


class NodeClient:
    def __init__(self, node: Node, timeout: int | None = None) -> None:
        self.base_url = node.agent_base_url
        self.port = node.agent_port
        self.token = node.agent_token
        self.verify = not node.agent_insecure
        self.timeout = timeout or settings.NODE_TIMEOUT

    def _explain(self, exc: Exception) -> str:
        """Превращает сетевую ошибку в понятную причину и совет.

        «All connection attempts failed» ничего не говорит администратору:
        причин ровно три, и лечатся они по-разному.
        """
        host = self.base_url

        if isinstance(exc, httpx.ConnectError):
            return (
                f"агент не отвечает на {host}. Обычно это значит, что он ещё не "
                "установлен или не запущен: проверьте на сервере "
                "`systemctl status vpn-agent`. Если панель и сервер — одна "
                "машина, укажите в поле «Адрес агента» 127.0.0.1"
            )
        if isinstance(exc, (httpx.ConnectTimeout, httpx.ReadTimeout, httpx.TimeoutException)):
            return (
                f"таймаут при обращении к {host}. Обычно порт закрыт файрволом: "
                "разрешите его для адреса панели — "
                f"`ufw allow from <IP панели> to any port {self.port} proto tcp`"
            )
        message = str(exc) or exc.__class__.__name__
        if "certificate" in message.lower() or "ssl" in message.lower():
            return (
                f"ошибка TLS при обращении к {host}: {message}. Если у агента "
                "самоподписанный сертификат, включите «не проверять сертификат»"
            )
        return f"нет связи с агентом ({host}): {message}"

    async def _request(
        self, method: str, path: str, missing_hint: str | None = None, **kwargs
    ) -> Dict[str, Any]:
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, verify=self.verify
            ) as client:
                response = await client.request(
                    method, f"{self.base_url}{path}", headers=headers, **kwargs
                )
        except httpx.HTTPError as exc:
            raise NodeError(self._explain(exc)) from exc

        if response.status_code == 401:
            raise NodeUnauthorized(
                "агент отверг токен. Токен в панели и AGENT_TOKEN в "
                "/opt/vpn-agent/agent.env на сервере должны совпадать; "
                "после правки — `systemctl restart vpn-agent`"
            )
        if response.status_code == 404:
            raise NodeError(
                missing_hint
                or f"на {self.base_url} отвечает не агент панели, а что-то другое — "
                "проверьте порт"
            )
        if response.status_code >= 400:
            detail = response.text[:300]
            try:
                detail = response.json().get("detail", detail)
            except ValueError:
                pass
            raise NodeError(f"агент вернул {response.status_code}: {detail}")

        try:
            return response.json()
        except ValueError as exc:
            raise NodeError("агент вернул не JSON") from exc

    async def health(self) -> Dict[str, Any]:
        return await self._request("GET", "/health")

    async def apply_config(
        self,
        config: Dict[str, Any],
        config_hash: str,
        hysteria: Optional[Dict[str, Any]] = None,
        *, hot_users: bool = False,
    ) -> Dict[str, Any]:
        # Заливка конфига перезапускает Xray, это заметно дольше health-check.
        # А если на ноде нет Hysteria2, агент ещё и скачивает её (~20 МБ).
        # Поле hysteria отправляем всегда: None значит «останови, если
        # запущен», иначе выключённое подключение осталось бы работать.
        return await self._request(
            "POST",
            "/config",
            json={"config": config, "hash": config_hash, "hysteria": hysteria,
                  "hot_users": hot_users},
            timeout=max(self.timeout, 120 if hysteria else 30),
        )

    async def online(self, minutes: int = 5) -> Dict[str, Any]:
        """Адреса, с которых подключались пользователи — для счёта устройств."""
        return await self._request("GET", "/online", params={"minutes": minutes})

    async def stats(self, reset: bool = True) -> Dict[str, Any]:
        return await self._request("GET", "/stats", params={"reset": str(reset).lower()})

    async def restart(self) -> Dict[str, Any]:
        return await self._request("POST", "/restart", timeout=max(self.timeout, 30))

    async def update_agent(self, source: str, version: int) -> Dict[str, Any]:
        """Прислать агенту его новый код — он запишет его и перезапустится."""
        return await self._request(
            "POST",
            "/update",
            json={"source": source, "version": version},
            timeout=max(self.timeout, 30),
            # Агенты, поставленные до появления самообновления, этой ручки не
            # знают, и «проверьте порт» тут только запутает.
            missing_hint=(
                "агент на этой ноде слишком старый и не умеет обновляться сам. "
                "Обновите его один раз командой из блока «Установка», дальше "
                "будет работать кнопка"
            ),
        )

    async def probe_domains(self, domains: list) -> Dict[str, Any]:
        """Проверить маскировочные домены с этой ноды (TLS 1.3, h2, сертификат)."""
        return await self._request(
            "POST",
            "/probe",
            json={"domains": domains},
            # Десятки рукопожатий, часть упирается в таймаут — это не быстро.
            timeout=max(self.timeout, 60),
            missing_hint=(
                "агент на этой ноде старее версии 5 и не умеет проверять домены. "
                "Обновите его кнопкой «Обновить» в разделе «Серверы»"
            ),
        )

    async def neighbors(self, ip: str) -> Dict[str, Any]:
        """Найти маскировочные домены среди соседей ноды по /24."""
        return await self._request(
            "POST",
            "/neighbors",
            json={"ip": ip, "prefix": 22},
            # /22 на 443 и проверка найденных имён — до трёх-четырёх минут.
            timeout=max(self.timeout, 240),
            missing_hint=(
                "агент на этой ноде старее версии 6 и не умеет искать соседей. "
                "Обновите его кнопкой «Обновить агентов» в разделе «Серверы»"
            ),
        )

    async def start_preview(self, tag: str, domain: str) -> Dict[str, Any]:
        return await self._request("POST", "/domain-preview", json={"tag": tag, "domain": domain},
                                   missing_hint="Обновите агент проверяемого сервера до версии 11")

    async def stop_preview(self, lease: str) -> None:
        await self._request("POST", "/domain-preview/stop", json={"lease": lease})

    async def check(self, targets: list) -> Dict[str, Any]:
        """Зонд: подключиться через каждый сервер как пользователь."""
        return await self._request(
            "POST",
            "/check",
            json={"targets": targets},
            # Каждая цель — до полуминуты, параллельно по четыре.
            timeout=max(self.timeout, 60 + 15 * len(targets)),
            missing_hint=(
                "агент на зонде старее версии 8 и не умеет проверять серверы. "
                "Обновите его командой установки или кнопкой «Обновить агента»"
            ),
        )

    async def reach(self, targets: list) -> Dict[str, Any]:
        """Зонд: доходит ли TCP до портов серверов (open/closed/timeout)."""
        return await self._request(
            "POST",
            "/reach",
            json={"targets": targets},
            timeout=max(self.timeout, 30),
            missing_hint=(
                "агент на зонде старее версии 9 и не умеет проверять порты. "
                "Обновите его кнопкой «Обновить агента»"
            ),
        )

    async def update_xray(self, version: str) -> Dict[str, Any]:
        """Поставить на ноду другую версию ядра Xray — с проверкой и откатом."""
        return await self._request(
            "POST",
            "/update-xray",
            json={"version": version},
            timeout=max(self.timeout, 180),
            missing_hint=(
                "агент на этой ноде старее версии 6 и не умеет обновлять Xray. "
                "Сначала обновите агента кнопкой «Обновить агентов»"
            ),
        )
