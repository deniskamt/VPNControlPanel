"""Самолечение по результатам зонда.

Зонд видит из России, что не работает; здесь решается, что из этого панель
может исправить сама, и исправляется. Три вида поломок различаются так:

  порт режут   — до одного порта сервера из России не доходит даже TCP, а из
                 Европы доходит, и другие порты того же сервера из России
                 открыты. Лечится переносом подключения на другой порт.
  домен режут  — рукопожатие проходит, а данные нет (туннель не поднимается
                 или «замерзает»). Так ТСПУ режет по SNI. Лечится сменой
                 маскировочного домена у этого сервера.
  IP заблокирован — из России не доходит ничего, из Европы сервер жив.
                 Панель убирает сервер из подписок и пробует восстановить
                 доступ на скрытых серверах с REALITY.

Решение (plan) отделено от исполнения (apply): первое — чистая функция и
проверяется тестами, второе ходит в сеть и меняет базу.
"""

from __future__ import annotations

import asyncio
import socket
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from html import escape
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from loguru import logger

from app.models.enums import NodeStatus, ProxyType, SecurityType
from app.services import masking, ports
from app.services.node_client import NodeError

# Подтверждённая поломка — столько провалов подряд (как для уведомлений).
CONFIRM_AFTER = 2
# Не дёргать порт подключения чаще: каждая смена — обновление подписок.
PORT_COOLDOWN = timedelta(hours=6)
# Сколько кандидатов в домены проверять из России за раз.
DOMAIN_CHECK_BATCH = 10
# Сколько доменов можно применить на сервере за один подбор.
MAX_DOMAIN_TRIES = 5
# Сколько записей «что сделал зонд» хранить.
LOG_SIZE = 30
# Возврат скрытого сервера: столько удачных проверок подряд (15 мин каждая).
UNHIDE_AFTER = 3
# Сервер, который за сутки скрывали уже столько раз, «мигает»: блокировку
# то включают, то снимают. Ему — два часа стабильной работы.
FLAP_HIDES = 2
UNHIDE_AFTER_FLAPPING = 8
FLAP_WINDOW = timedelta(days=1)
# Перепроверка после исправления: дать серверам время принять конфиг.
RECHECK_DELAY = 180


@dataclass
class NodeView:
    node_id: int
    name: str
    entries: List[Dict[str, Any]]
    any_ok: bool = False          # хоть что-то на сервере доходит из России
    ip_blocked: bool = False      # из России не доходит ничего, из Европы жив
    # Ни одно подключение не работает, хотя сервер жив (рукопожатие проходит
    # или из Европы доступен): данные режут. Людям он бесполезен.
    unusable: bool = False
    dead: bool = False            # не доходит ни оттуда, ни отсюда


@dataclass
class Plan:
    hide: List[int] = field(default_factory=list)
    unhide: List[int] = field(default_factory=list)
    # (подключение, серверы, до которых из России вообще что-то доходит)
    move_ports: List[Tuple[int, List[int]]] = field(default_factory=list)
    rotate_domains: List[Tuple[int, str]] = field(default_factory=list)  # (сервер, домен)
    recover_hidden: Set[int] = field(default_factory=set)
    notes: Dict[str, str] = field(default_factory=dict)            # ключ → текст
    # Выставляет apply: поменялся конфиг серверов (порт или домен).
    config_changed: bool = False

    @property
    def empty(self) -> bool:
        return not (self.hide or self.unhide or self.move_ports or self.rotate_domains)


def _split(key: str) -> Tuple[int, int]:
    node_id, inbound_id, _ = (key.split(":") + ["0", "0"])[:3]
    return int(node_id), int(inbound_id)


def _confirmed(entry: Dict[str, Any]) -> bool:
    return entry.get("state") != "ok" and int(entry.get("fail_streak") or 0) >= CONFIRM_AFTER


def _tls(entry: Dict[str, Any]) -> Dict[str, Any]:
    return entry.get("tls") or {}


def _control_ok(entry: Dict[str, Any]) -> bool:
    return bool((entry.get("control") or {}).get("ok"))


def _reaches(entry: Dict[str, Any]) -> bool:
    """Из России до сервера что-то доходит по этой связке."""
    return entry.get("state") == "ok" or bool(_tls(entry).get("ok")) or bool(
        (entry.get("tunnel") or {}).get("ok")
    )


def node_views(merged: Dict[str, Any]) -> Dict[int, NodeView]:
    views: Dict[int, NodeView] = {}
    for key, entry in merged.items():
        node_id, inbound_id = _split(key)
        item = dict(entry, key=key, node_id=node_id, inbound_id=inbound_id)
        view = views.setdefault(node_id, NodeView(node_id, entry.get("node") or str(node_id), []))
        view.entries.append(item)
    for view in views.values():
        view.any_ok = any(_reaches(entry) for entry in view.entries)
        confirmed = all(_confirmed(entry) for entry in view.entries)
        if view.any_ok and confirmed and not any(e.get("state") == "ok" for e in view.entries):
            view.unusable = True
        if view.any_ok or not confirmed:
            continue
        with_control = [entry for entry in view.entries if entry.get("control")]
        if any(_control_ok(entry) for entry in with_control):
            view.ip_blocked = True
        elif with_control:
            view.dead = True
    return views


def recent_hides(history: Dict[str, Any], node_id: int, now: datetime) -> int:
    hidden = ((history.get("nodes") or {}).get(str(node_id)) or {}).get("hidden_at") or []
    return sum(1 for at in hidden if now - datetime.fromisoformat(at) < FLAP_WINDOW)


def plan(
    nodes: Sequence[Any],
    merged: Dict[str, Any],
    history: Dict[str, Any],
    *,
    auto_hide: bool = True,
    auto_port: bool = True,
    auto_domain: bool = True,
    now: Optional[datetime] = None,
) -> Plan:
    """Что исправлять по результатам последнего прогона."""
    now = now or datetime.utcnow()
    result = Plan()
    # Мост проверяется с той же машины, на которой стоит, — его результаты
    # говорят о цепочке за границу, а не о блокировках. Его не трогаем.
    bridges = {node.id for node in nodes if getattr(node, "bridge", False)}
    nodes = [node for node in nodes if node.id not in bridges]
    merged = {key: entry for key, entry in merged.items() if _split(key)[0] not in bridges}
    views = node_views(merged)
    by_id = {node.id: node for node in nodes}
    enabled = [node for node in nodes if node.is_enabled]

    # --- IP заблокирован: убрать из подписок, вернуть, когда оживёт ----------
    blocked = [
        view for view in views.values()
        if view.node_id in by_id and (
            view.ip_blocked
            # «Режут данные» — только у сервера, который принял конфиг: иначе
            # провал может значить, что на нём просто нет ключа проверки.
            or (view.unusable and by_id[view.node_id].status == NodeStatus.connected)
        )
    ]
    for view in views.values():
        node = by_id.get(view.node_id)
        if node is None:
            continue
        if view.ip_blocked:
            result.notes[f"ip:{node.id}"] = (
                f"{node.name}: IP заблокирован в России (из Европы сервер работает) — "
                "доступность по IP и порту не подтверждена"
            )
        elif view.unusable:
            result.notes[f"cut:{node.id}"] = (
                f"{node.name}: из России не работает ни одно подключение — рукопожатие "
                "проходит, а загрузка не удалась"
            )
        elif view.dead:
            result.notes[f"dead:{node.id}"] = (
                f"{node.name}: недоступен ни из России, ни из Европы — сервер лежит "
                "или закрыт файрволом"
            )
        if getattr(node, "probe_hidden", False):
            if not auto_hide or getattr(node, "probe_keep_visible", False):
                result.unhide.append(node.id)
                continue
            hides = recent_hides(history, node.id, now)
            need = UNHIDE_AFTER_FLAPPING if hides >= FLAP_HIDES else UNHIDE_AFTER
            streak = max((int(e.get("ok_streak") or 0) for e in view.entries
                          if e.get("state") == "ok"), default=0)
            if streak >= need:
                result.unhide.append(node.id)
            elif hides >= FLAP_HIDES and view.any_ok:
                result.notes[f"flap:{node.id}"] = (
                    f"{node.name}: из России то доступен, то нет — за сутки убирал из подписок "
                    f"{hides} раза. Верну, когда проработает стабильно "
                    f"{UNHIDE_AFTER_FLAPPING * 15 // 60} ч. Такому IP лучше замена"
                )
    # Сервер выключили руками или зонд выключили — скрытие снимаем.
    for node in nodes:
        if getattr(node, "probe_hidden", False) and node.id not in views and node.id not in result.unhide:
            result.unhide.append(node.id)

    if auto_hide and blocked:
        visible = {
            node.id for node in enabled
            if not getattr(node, "probe_hidden", False) or node.id in result.unhide
        }
        eligible = {
            node.id for node in enabled
            if node.id in visible and not getattr(node, "probe_keep_visible", False)
        }
        to_hide = [view.node_id for view in blocked if view.node_id in eligible]
        if len(to_hide) * 2 > len(eligible):
            # Считаем только серверы, которые действительно можно скрыть
            # в этом прогоне: закреплённые и уже скрытые сюда не входят.
            result.notes["hide:too-many"] = (
                f"из России недоступно большинство серверов с автоскрытием "
                f"({len(to_hide)} из {len(eligible)}) — оставлены в подписках: "
                "возможно, проблема у зонда"
            )
            if auto_domain:
                result.notes["hide:too-many"] += ". Автоподбор домена запускается только для скрытых серверов"
        else:
            for node_id in to_hide:
                if len(visible) <= 1:
                    break  # последний видимый сервер не прячем никогда
                result.hide.append(node_id)
                visible.remove(node_id)

    # --- Порт режут: перенести подключение на другой порт --------------------
    if auto_port:
        inbound_nodes: Dict[int, List[int]] = {}
        inbounds: Dict[int, Any] = {}
        for node in enabled:
            for inbound in node.inbounds:
                inbound_nodes.setdefault(inbound.id, []).append(node.id)
                inbounds[inbound.id] = inbound
        for inbound_id, node_ids in inbound_nodes.items():
            inbound = inbounds[inbound_id]
            if inbound.protocol == ProxyType.hysteria2 or not inbound.is_enabled:
                continue
            host_ports = any(host.port for host in inbound.hosts if not host.is_disabled)
            reachable: List[int] = []
            cut: List[int] = []
            for node_id in node_ids:
                view = views.get(node_id)
                if view is None or not view.any_ok:
                    continue
                reachable.append(node_id)
                own = [e for e in view.entries if e["inbound_id"] == inbound_id]
                if own and all(
                    _confirmed(e) and _tls(e) and not _tls(e).get("ok") and _control_ok(e)
                    for e in own
                ):
                    cut.append(node_id)
            if not cut or len(cut) * 2 < len(reachable):
                for node_id in cut:
                    result.notes[f"port:{inbound_id}:{node_id}"] = (
                        f"{by_id[node_id].name}: порт {inbound.port} ({inbound.tag}) режут из "
                        "России только на этом сервере — порт подключения общий, менять его "
                        "всем не стану. Поможет новый IP"
                    )
                continue
            if host_ports:
                # У хостов подключения свой порт в ссылке — менять порт на
                # серверах бесполезно, а порт хоста может вести через nginx.
                result.notes[f"port-hosts:{inbound_id}"] = (
                    f"{inbound.tag}: порт {inbound.port} режут из России, но у хостов этого "
                    "подключения свой порт в ссылке — поменяйте порт подключения и хостов вручную"
                )
                continue
            last = (history.get("inbounds") or {}).get(str(inbound_id), {}).get("at")
            if last and now - datetime.fromisoformat(last) < PORT_COOLDOWN:
                result.notes[f"port-wait:{inbound_id}"] = (
                    f"{inbound.tag}: порт {inbound.port} снова режут, но его недавно уже "
                    "меняли — жду, чтобы не дёргать подписки"
                )
                continue
            result.move_ports.append((inbound_id, reachable))

    for node in enabled:
        hidden = getattr(node, "probe_hidden", False) or node.id in result.hide
        if not hidden or node.id in result.unhide or getattr(node, "probe_keep_visible", False):
            continue
        view = views.get(node.id)
        if view is None or any(entry.get("state") == "ok" for entry in view.entries):
            continue
        sni = next((
            entry["sni"] for entry in view.entries
            if entry.get("security") == SecurityType.reality.value and entry.get("sni")
        ), None)
        reason = None
        if not auto_domain:
            reason = "автоподбор домена выключен"
        elif not sni:
            reason = "зонд не видит подключения REALITY с SNI"
        elif node.status != NodeStatus.connected:
            reason = "агент сервера ещё не принял конфигурацию"
        elif not all(_confirmed(entry) for entry in view.entries):
            reason = "нужны два неудачных прогона подряд по всем подключениям"
        if reason:
            result.notes[f"domain-skip:{node.id}"] = f"{node.name}: {reason}"
            continue
        result.rotate_domains.append((node.id, sni))
        result.recover_hidden.add(node.id)

    return result


# --- Исполнение ---------------------------------------------------------------

def _log(history: Dict[str, Any], text: str, now: datetime) -> None:
    log = list(history.get("log") or [])
    log.insert(0, {"at": now.replace(microsecond=0).isoformat(), "text": text})
    history["log"] = log[:LOG_SIZE]


async def _panel_reach(host: str, port: int) -> str:
    from app.services.probe import reach

    answer = await reach(host, port)
    if answer.get("ok"):
        return "open"
    return "closed" if answer.get("error") == "порт закрыт" else "timeout"


async def _pick_port(client, inbound, nodes: Sequence[Any], from_russia_ids: Sequence[int]) -> Optional[int]:
    """Свободный порт, до которого и из России, и из Европы доходит TCP.

    На свободном порту никто не слушает, поэтому хороший ответ — «закрыт»
    (сервер отказал сразу), а «таймаут» — значит глушат по дороге или
    файрвол хостинга. «Открыт» из Европы — порт занят чем-то вне панели.
    """
    current = inbound.port
    for port in ports.CANDIDATES:
        if port == current:
            continue
        if ports.clashes(port, inbound.protocol, inbound.listen, nodes, exclude_id=inbound.id):
            continue
        logger.info(f"Зонд: пробую порт {port} для {inbound.tag}")
        hosts = [masking_address(node) for node in nodes]
        # Из России проверяем только серверы, до которых оттуда вообще
        # доходит: заблокированный IP не даст пройти ни одному порту.
        russian = [masking_address(node) for node in nodes if node.id in from_russia_ids]
        try:
            answer = await client.reach([{"host": host, "port": port} for host in russian])
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Зонд: проверка порта {port} не удалась: {exc}")
            return None
        from_russia = {item["host"]: item.get("state") for item in answer.get("results", [])}
        if any(from_russia.get(host) != "closed" for host in russian):
            logger.info(f"Зонд: порт {port} из России не проходит: {from_russia}")
            continue
        from_europe = dict(zip(hosts, await asyncio.gather(*(_panel_reach(host, port) for host in hosts))))
        # Занят порт чем-то вне панели — не годится нигде. «Таймаут» из
        # Европы (файрвол хостинга глушит порт) важен только у работающих
        # серверов: заблокированный в России сервер всё равно не работает
        # и не должен мешать починить остальные.
        if all(
            state == "closed" or (state == "timeout" and host not in russian)
            for host, state in from_europe.items()
        ):
            return port
        logger.info(f"Зонд: порт {port} из Европы не годится: {dict(zip(hosts, from_europe))}")
    return None


def masking_address(node) -> str:
    return (node.address or "").split(",")[0].strip()


async def _public_ipv4(address: str) -> str:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(address, 443, family=socket.AF_INET)
    except OSError:
        return ""
    return infos[0][4][0] if infos else ""


def _taken_domains(nodes: Sequence[Any], except_node: int) -> Set[str]:
    taken: Set[str] = set()
    seen: Set[int] = set()
    for node in nodes:
        for inbound in node.inbounds:
            if inbound.security != SecurityType.reality or inbound.id in seen:
                continue
            seen.add(inbound.id)
            for other in nodes:
                if other.id == except_node or inbound not in other.inbounds:
                    continue
                domain = masking.domain_for(inbound.settings, other.id)
                if domain:
                    taken.add(domain)
    return taken


async def _pick_domain(client, node, nodes: Sequence[Any], avoid: Set[str]) -> Optional[str]:
    try:
        found = await _pick_domains(client, node, nodes, avoid)
    except NodeError as exc:
        logger.warning(f"Зонд: подбор домена для {node.name} прерван: {exc}")
        return None
    return found[0] if found else None


async def _pick_domains(client, node, nodes: Sequence[Any], avoid: Set[str]) -> List[str]:
    """Новый домен для сервера: годный от него самого (TLS 1.3, h2) и
    открывающийся из России. Сначала соседи по подсети, потом каталог."""
    from app.services.node_client import NodeClient

    taken = _taken_domains(nodes, node.id) | avoid | set(masking.DISCOURAGED)
    agent = NodeClient(node)
    ip = await _public_ipv4(masking_address(node))
    neighbors: List[Dict[str, Any]] = []
    probed: List[Dict[str, Any]] = []
    if ip:
        try:
            neighbors = (await agent.neighbors(ip)).get("results", [])
        except NodeError as exc:
            logger.info(f"Зонд: соседи {node.name} не найдены: {exc}")
    try:
        probed = (await agent.probe_domains(list(masking.RECOMMENDED))).get("results", [])
    except NodeError as exc:
        if not neighbors:
            raise
        logger.info(f"Зонд: домены с {node.name} не проверены: {exc}")
    # Тот же порядок, что у кнопки «Подобрать лучший домен»: соседи из своей
    # /24, остальные соседи, нишевые домены своей страны, остальной каталог.
    candidates = [item["domain"] for item in masking.rank_for_node(
        ip, getattr(node, "country", None), neighbors, probed, taken)]
    candidates = [domain for domain in dict.fromkeys(candidates) if domain not in taken]
    found: List[str] = []
    for offset in range(0, len(candidates), DOMAIN_CHECK_BATCH):
        batch = candidates[offset:offset + DOMAIN_CHECK_BATCH]
        try:
            answer = await client.probe_domains(batch)
        except NodeError as exc:
            logger.warning(f"Зонд: домены из России не проверены: {exc}")
            if found:
                break
            raise
        opens = {item["domain"] for item in answer.get("results", []) if item.get("ok")}
        found.extend(domain for domain in batch if domain in opens)
        if len(found) >= MAX_DOMAIN_TRIES:
            break
    return found[:MAX_DOMAIN_TRIES]


def _set_node_domain(inbound, node_id: int, domain: Optional[str]) -> None:
    settings = dict(inbound.settings or {})
    domains = dict(masking.node_domains(settings))
    if domain is None:
        domains.pop(str(node_id), None)
    else:
        domains[str(node_id)] = domain
    if domains:
        settings[masking.NODE_DOMAINS_KEY] = domains
    else:
        settings.pop(masking.NODE_DOMAINS_KEY, None)
    inbound.settings = settings  # новый словарь — иначе JSON-колонка не сохранится


async def apply(
    client, probe, nodes: Sequence[Any], todo: Plan, now: Optional[datetime] = None,
    try_domain=None, *, session=None,
) -> Tuple[List[str], List[str]]:
    """Выполнить план. Возвращает (что сделано, о чём сообщить впервые).

    try_domain(node, sni) применяет конфигурацию и проверяет подключение
    из России. С sni=None только применяет конфигурацию при восстановлении."""
    now = now or datetime.utcnow()
    history: Dict[str, Any] = {key: (dict(value) if isinstance(value, dict) else value)
                               for key, value in (probe.fixes or {}).items()}
    history.setdefault("inbounds", {})
    history.setdefault("nodes", {})
    done: List[str] = []
    by_id = {node.id: node for node in nodes}

    for node_id in todo.unhide:
        node = by_id[node_id]
        node.probe_hidden = False
        text = f"{node.name}: снова в подписке — из России работает"
        if not probe.auto_hide:
            text = f"{node.name}: снова в подписке — автоскрытие выключено"
        done.append(text)

    hidden_ids = todo.hide
    if session is not None and hidden_ids:
        from sqlalchemy import update

        from app.models.node import Node

        # Ручной возврат может произойти во время сетевых проверок зонда.
        changed = await session.scalars(
            update(Node)
            .where(
                Node.id.in_(hidden_ids), Node.probe_keep_visible.is_(False),
                Node.is_enabled.is_(True), Node.bridge.is_(False),
            )
            .values(probe_hidden=True)
            .returning(Node.id)
        )
        hidden_ids = list(changed)

    for node_id in hidden_ids:
        node = by_id[node_id]
        if getattr(node, "probe_keep_visible", False):
            continue
        node.probe_hidden = True
        state = dict(history["nodes"].get(str(node_id)) or {})
        state["hidden_at"] = [
            at for at in state.get("hidden_at", [])
            if now - datetime.fromisoformat(at) < FLAP_WINDOW
        ] + [now.isoformat()]
        history["nodes"][str(node_id)] = state
        done.append(f"{node.name}: убран из подписок — ни одно подключение не работает")
    if session is not None and (todo.unhide or hidden_ids):
        await session.commit()

    for inbound_id, russian_ids in todo.move_ports:
        inbound = next(i for n in nodes for i in n.inbounds if i.id == inbound_id)
        on = [node for node in nodes if node.is_enabled and inbound in node.inbounds]
        port = await _pick_port(client, inbound, on, russian_ids)
        if port is None:
            todo.notes[f"port-none:{inbound_id}"] = (
                f"{inbound.tag}: порт {inbound.port} режут из России, но свободного "
                "порта, который проходит, не нашлось — откройте порты 2053–2096 у хостинга"
            )
            continue
        old = inbound.port
        inbound.port = port
        history["inbounds"][str(inbound_id)] = {"at": now.isoformat(), "from": old, "to": port}
        todo.config_changed = True
        done.append(f"{inbound.tag}: порт {old} → {port} (порт {old} режут из России). "
                    "Ссылки у людей обновятся вместе с подпиской")

    domain_results = dict(history.get("domain_results") or {})
    for node_id, sni in todo.rotate_domains:
        node = by_id[node_id]
        state = dict(history["nodes"].get(str(node_id)) or {})
        bad = list(dict.fromkeys((state.get("bad_domains") or []) + [sni]))[-50:]
        if try_domain is not None:
            try:
                text = await _search_domain(client, node, nodes, sni, bad, try_domain, todo, session)
            except NodeError as exc:
                logger.warning(f"Зонд: подбор домена для {node.name} прерван: {exc}")
                todo.notes[f"domain-search:{node_id}"] = (
                    f"{node.name}: подбор прерван на предварительной проверке — {exc}"
                )
                text = None
            outcome = text or todo.notes.get(f"domain-search:{node_id}")
            if outcome:
                domain_results[str(node_id)] = {"at": now.isoformat(), "text": outcome}
            state["bad_domains"] = bad[-50:]
            state["domain_changes"] = [
                at for at in state.get("domain_changes", [])
                if now - datetime.fromisoformat(at) < timedelta(days=1)
            ] + [now.isoformat()]
            history["nodes"][str(node_id)] = state
            if text:
                done.append(text)
                if node_id in todo.recover_hidden:
                    node.probe_hidden = False
                    todo.notes.pop(f"ip:{node_id}", None)
                    todo.notes.pop(f"cut:{node_id}", None)
                    todo.notes.pop(f"dead:{node_id}", None)
                    done.append(f"{node.name}: возвращён в подписки после успешной проверки")
            continue
        domain = await _pick_domain(client, node, nodes, set(bad))
        state["bad_domains"] = bad
        if domain is None:
            todo.notes[f"domain-none:{node_id}"] = (
                f"{node.name}: домен {sni} режут, а замены, которая открывается из России, "
                "не нашлось — подберите домен на странице «Маскировка»"
            )
            history["nodes"][str(node_id)] = state
            continue
        changed = []
        for inbound in node.inbounds:
            if inbound.security == SecurityType.reality and masking.domain_for(inbound.settings, node.id) == sni:
                _set_node_domain(inbound, node.id, domain)
                changed.append(inbound.tag)
        state["domain_changes"] = [
            at for at in state.get("domain_changes", [])
            if now - datetime.fromisoformat(at) < timedelta(days=1)
        ] + [now.isoformat()]
        history["nodes"][str(node_id)] = state
        todo.config_changed = True
        done.append(f"{node.name}: маскировка {sni} → {domain} ({', '.join(changed)}) — "
                    "по старому домену соединение резали")

    # Сообщаем о неисправимом один раз, пока проблема не уйдёт.
    noted = dict(history.get("noted") or {})
    fresh = [text for key, text in todo.notes.items() if key not in noted]
    history["noted"] = {key: now.isoformat() for key in todo.notes} | {
        key: noted[key] for key in todo.notes if key in noted
    }
    for text in done:
        _log(history, text, now)
    history["domain_results"] = {
        str(node_id): domain_results[str(node_id)]
        for node_id in by_id if str(node_id) in domain_results
    }
    history["open"] = list(todo.notes.values())
    probe.fixes = history
    return done, fresh


async def _search_domain(
    client, node, nodes, sni: str, bad: List[str], try_domain, todo: Plan, session=None,
) -> Optional[str]:
    """Перебирать домены, пока сервер не заработает из России.

    Каждый кандидат ставится серверу по-настоящему, конфиг заливается, и
    зонд подключается через сервер: туннель и загрузка. Заработало — домен
    остаётся. Ни один не помог — возвращаем прежний (людям лишняя смена ни к
    чему) и сообщаем: похоже, режут сам IP."""
    automatic = node.id in todo.recover_hidden
    if automatic and session is not None:
        await session.refresh(node, ["probe_hidden", "probe_keep_visible", "is_enabled"])
        if not node.is_enabled or not node.probe_hidden or node.probe_keep_visible:
            return None

    inbounds = [
        inbound for inbound in node.inbounds
        if inbound.is_enabled and inbound.security == SecurityType.reality
        and (automatic or masking.domain_for(inbound.settings, node.id) == sni)
    ]
    if not inbounds:
        return None

    originals = [(inbound, masking.node_domains(inbound.settings or {}).get(str(node.id)))
                 for inbound in inbounds]
    avoid = set(bad)
    avoid.update(masking.domain_for(inbound.settings, node.id) for inbound in inbounds)
    candidates = list(dict.fromkeys(await _pick_domains(client, node, nodes, avoid)))[:MAX_DOMAIN_TRIES]
    if not candidates:
        todo.notes[f"domain-search:{node.id}"] = (
            f"{node.name}: ни один новый домен не прошёл предварительную проверку. "
            f"Текущий домен {sni} сохранён"
        )
        return None
    tried: List[str] = []
    check_error = None
    for domain in candidates:
        if automatic and session is not None:
            await session.refresh(node, ["probe_hidden", "probe_keep_visible", "is_enabled"])
            if not node.is_enabled or not node.probe_hidden or node.probe_keep_visible:
                check_error = "изменился статус сервера в подписке"
                break
        for inbound in inbounds:
            _set_node_domain(inbound, node.id, domain)
        tried.append(domain)
        logger.info(f"Зонд: {node.name} — пробую домен {domain} ({len(tried)}/{len(candidates)})")
        try:
            works = await try_domain(node, domain)
        except Exception as exc:  # noqa: BLE001 — прерываем подбор и восстанавливаем настройки
            logger.warning(f"Зонд: проверка {node.name} с {domain} не удалась: {exc}")
            check_error = str(exc) if isinstance(exc, NodeError) else "ошибка проверки подключения"
            break
        if works:
            todo.config_changed = True
            return (f"{node.name}: подобран рабочий домен {domain} вместо {sni} "
                    f"(попыток: {len(tried)}) — проверено подключением из России")
        bad.append(domain)
    if not tried:
        return None
    for inbound, original in originals:
        _set_node_domain(inbound, node.id, original)
    try:
        restored = await try_domain(node, None)
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"Зонд: восстановление домена {node.name} не подтверждено: {exc}")
        restored = False
    restoration = (
        "Восстановлен прежний домен" if restored else
        "Прежний домен сохранён в панели, применение на сервере не подтверждено"
    )
    outcome = (
        f"проверка прервана — {check_error}" if check_error else
        "ни один домен не заработал из России"
    )
    todo.notes[f"domain-search:{node.id}"] = (
        f"{node.name}: {outcome} ({', '.join(tried)}). {restoration}"
    )
    return None


def report(probe_name: str, done: List[str], fresh: List[str]) -> str:
    lines: List[str] = []
    if done:
        lines.append(f"🛠 <b>Зонд «{escape(probe_name)}» исправил сам</b>")
        lines += [f"• {escape(text)}" for text in done]
    if fresh:
        if lines:
            lines.append("")
        lines.append("⚠️ <b>Сам не исправить</b>")
        lines += [f"• {escape(text)}" for text in fresh]
    return "\n".join(lines)
