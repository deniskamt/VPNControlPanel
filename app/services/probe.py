"""Проверка серверов из страны пользователей — «зонд».

Сервер в Германии сам не знает, проходит ли до него соединение из России:
блокирует не он, а ТСПУ по дороге. Поэтому проверять нужно оттуда, где
живут пользователи. Зонд — сервер в России с тем же агентом: панель
присылает ему исходящие соединения Xray ровно такие, как в подписке, и он
подключается через каждый сервер (см. /check в agent/agent.py).

Результат по каждой связке «сервер × подключение × хост»:
  ok   — туннель поднялся и через него скачался ~1 МБ;
  slow — туннель поднялся, но загрузка не прошла: соединение «замерзает»
         после первых килобайт (так в 2026 году режут подозрительный TLS);
  fail — туннель не поднялся.
Два провала подряд — сообщение в Telegram, восстановление — тоже.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from loguru import logger
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enums import ProxyType, SecurityType
from app.models.inbound import Host, Inbound
from app.models.node import Node
from app.models.probe import Probe
from app.models.user import User
from app.services import client_config, masking, notifier, probe_fix, probe_identity
from app.services.links import _effective_security
from app.services.node_client import NodeClient, NodeError, NodeUnauthorized

# Агент, который умеет /check.
PROBE_AGENT_VERSION = 8
# Агент, который умеет /reach — нужен для подбора нового порта.
REACH_AGENT_VERSION = 9
HEALTH_RETRY_DELAY = 8
# Сколько провалов подряд, прежде чем писать в Telegram: одиночный сбой
# бывает и у здорового сервера (перезапуск ядра, моргнула сеть).
ALERT_AFTER = 2

# Зонды, которые проверяют прямо сейчас (для страницы: «идёт проверка»).
running: set = set()
# Зонды, которые сейчас исправляют найденное (для страницы: «исправляет…»).
healing: set = set()
_locks: Dict[int, asyncio.Lock] = {}


def _first(value: Optional[str]) -> str:
    """Адрес и SNI в хосте могут быть списком через запятую — клиент берёт
    один из них; проверяем первый."""
    return (value or "").split(",")[0].strip()


def _set_address(outbound: Dict[str, Any], address: str) -> None:
    settings = outbound.get("settings") or {}
    for group in ("vnext", "servers"):
        for server in settings.get(group) or []:
            server["address"] = address


def iter_connections(nodes: Sequence[Node]) -> Iterator[Tuple[Node, Inbound, Optional[Host]]]:
    """Включённые Xray-подключения и строки подписки для проверки."""
    for node in sorted(nodes, key=lambda item: (item.sort_order, item.id)):
        if not node.is_enabled:
            continue
        for inbound in sorted(node.inbounds, key=lambda item: item.id):
            if not inbound.is_enabled or inbound.protocol == ProxyType.hysteria2:
                continue
            hosts: List[Optional[Host]] = [
                host for host in inbound.hosts
                if not host.is_disabled and host.node_id in (None, node.id)
            ] or [None]
            for host in hosts:
                yield node, inbound, host


def build_targets(nodes: Sequence[Node], probe_user: User) -> List[Dict[str, Any]]:
    """Проверяем подключения с теми же адресом, портом и SNI, что в подписке."""
    targets: List[Dict[str, Any]] = []
    for node, inbound, host in iter_connections(nodes):
        target = _target(node, inbound, host, probe_user)
        if target:
            targets.append(target)
    return targets


def _target(node: Node, inbound: Inbound, host: Optional[Host], probe_user: User) -> Optional[Dict[str, Any]]:
    outbound = client_config.build_outbound(probe_user, inbound, node, host)
    if outbound is None:
        return None
    address = _first((host.address if host and host.address else None) or node.address)
    port = (host.port if host and host.port else None) or inbound.port
    _set_address(outbound, address)

    security = _effective_security(inbound, host)
    stream = outbound.get("streamSettings") or {}
    sni = ""
    if security == SecurityType.reality:
        sni = _first((stream.get("realitySettings") or {}).get("serverName"))
    elif security == SecurityType.tls:
        sni = _first((stream.get("tlsSettings") or {}).get("serverName") or address)

    return {
        "key": f"{node.id}:{inbound.id}:{host.id if host else 0}",
        "outbound": outbound,
        # Рукопожатие проверяем только там, где есть TLS.
        "host": address if security != SecurityType.none else None,
        "port": port if security != SecurityType.none else None,
        "sni": sni,
        "label": {
            "node_id": node.id,
            "bridge": bool(getattr(node, "bridge", False)),
            "node": node.name,
            "country": node.country,
            "inbound": inbound.tag,
            "transport": f"{inbound.protocol.value} · {inbound.network.value} · {security.value}",
            "security": security.value,
            "sni": sni,
            "address": f"{address}:{port}",
            "host": (host.remark if host else None),
        },
    }


def classify(result: Dict[str, Any]) -> str:
    tunnel = (result.get("tunnel") or {}).get("ok")
    download = (result.get("download") or {}).get("ok")
    if tunnel and download:
        return "ok"
    if tunnel:
        return "slow"
    return "fail"


def reason(entry: Dict[str, Any]) -> str:
    """Короткое объяснение провала — для таблицы и для Telegram."""
    if entry.get("state") == "slow":
        download = entry.get("download") or {}
        return "туннель есть, но загрузка обрывается: " + (download.get("error") or "соединение замерзает")
    tls = entry.get("tls") or {}
    tunnel = entry.get("tunnel") or {}
    control = entry.get("control") or {}
    where = entry.get("address") or "сервер"
    if tls and not tls.get("ok"):
        if control.get("ok"):
            return (f"из России {where} недоступен, а из Европы доступен — "
                    "IP или порт заблокирован в России")
        if control and not control.get("ok"):
            return (f"{where} недоступен и из Европы ({control.get('error') or 'нет ответа'}) — "
                    "подключение не слушает этот порт, закрыт файрвол или сервер лежит")
        return f"не проходит даже TLS до сервера: {tls.get('error') or 'нет ответа'}"
    if tls.get("ok"):
        if entry.get("bridge"):
            return "TLS до моста проходит, но запрос через мост не завершился"
        return ("TLS проходит, но туннель не поднимается: сервер не принял ключ проверки "
                "(обновите агента и дождитесь синхронизации) или соединение режут после "
                "рукопожатия")
    return tunnel.get("error") or "туннель не поднялся"


def merge(
    previous: Dict[str, Any], targets: Iterable[Dict[str, Any]],
    results: Iterable[Dict[str, Any]], now: str,
) -> Tuple[Dict[str, Any], List[Tuple[str, Dict[str, Any]]]]:
    """Свести новый прогон с прошлым: серии провалов, «последний раз
    работало» и события для уведомлений (down/up)."""
    by_key = {item.get("key"): item for item in results}
    merged: Dict[str, Any] = {}
    events: List[Tuple[str, Dict[str, Any]]] = []
    for target in targets:
        key = target["key"]
        result = by_key.get(key) or {"tunnel": {"ok": False, "error": "зонд не вернул результат"}}
        before = previous.get(key) or {}
        state = classify(result)
        entry = dict(target["label"])
        entry.update({
            "state": state,
            "tls": result.get("tls"),
            "tunnel": result.get("tunnel"),
            "download": result.get("download"),
            "control": result.get("control"),
            "checked_at": now,
            "last_download_at": now if (result.get("download") or {}).get("ok")
            and result["download"].get("bytes", 0) > 0 else before.get("last_download_at"),
            "last_ok_at": now if state == "ok" else before.get("last_ok_at"),
            "fail_streak": 0 if state == "ok" else int(before.get("fail_streak") or 0) + 1,
            # Сколько проверок подряд работает: по нему скрытый сервер
            # возвращается в подписку не с первой удачи (probe_fix).
            "ok_streak": int(before.get("ok_streak") or 0) + 1 if state == "ok" else 0,
            "alerted": bool(before.get("alerted")),
        })
        entry["reason"] = "" if state == "ok" else reason(entry)
        if state != "ok" and entry["fail_streak"] >= ALERT_AFTER and not entry["alerted"]:
            entry["alerted"] = True
            events.append(("down", entry))
        elif state == "ok" and entry["alerted"]:
            entry["alerted"] = False
            events.append(("up", entry))
        merged[key] = entry
    return merged, events


def alert_text(probe_name: str, events: List[Tuple[str, Dict[str, Any]]]) -> str:
    lines = []
    down = [entry for kind, entry in events if kind == "down"]
    up = [entry for kind, entry in events if kind == "up"]
    if down:
        lines.append(f"🔴 <b>Из «{probe_name}» не работает</b>")
        for entry in down:
            sni = f" · SNI {entry['sni']}" if entry.get("sni") else ""
            lines.append(f"• {entry['node']} · {entry['inbound']}{sni}\n  {entry.get('reason') or ''}")
    if up:
        if lines:
            lines.append("")
        lines.append(f"🟢 <b>Из «{probe_name}» снова работает</b>")
        for entry in up:
            lines.append(f"• {entry['node']} · {entry['inbound']}")
    return "\n".join(lines)


async def run(session: AsyncSession, probe: Probe) -> None:
    """Один прогон зонда. Ошибки самого зонда записываются в его статус."""
    from app.services.node_manager import load_nodes

    lock = _locks.setdefault(probe.id, asyncio.Lock())
    if lock.locked():
        return
    async with lock:
        running.add(probe.id)
        try:
            await _run(session, probe, load_nodes)
        finally:
            running.discard(probe.id)


async def _agent_health(
    session: AsyncSession, probe: Probe, client: NodeClient,
) -> Dict[str, Any]:
    try:
        return await client.health()
    except NodeUnauthorized as rejected:
        # Нода и зонд могут использовать один и тот же экземпляр агента.
        host = func.coalesce(func.nullif(Node.agent_host, ""), Node.address)
        tokens = (await session.scalars(
            select(Node.agent_token).where(
                func.lower(host) == probe.address.lower(),
                Node.agent_port == probe.agent_port,
                Node.agent_tls == probe.agent_tls,
                Node.agent_token != probe.agent_token,
                Node.agent_token != "",
            ).distinct().limit(2)
        )).all()
        if len(tokens) != 1:
            raise

        previous = client.token
        client.token = tokens[0]
        try:
            health = await client.health()
        except NodeError as exc:
            client.token = previous
            raise rejected from exc
        probe.agent_token = client.token
        logger.info(f"Зонд {probe.name}: использован токен существующего сервера на том же адресе")
        return health


async def _run(session: AsyncSession, probe: Probe, load_nodes) -> None:
    # Связь «Европа — Россия» бывает рваной: таймаут побольше, а ошибкой
    # считаем только два прогона подряд без ответа (см. _unreachable).
    client = NodeClient(probe, timeout=PROBE_TIMEOUT)
    try:
        health = await _agent_health(session, probe, client)
    except NodeUnauthorized as exc:
        await _unreachable(session, probe, str(exc))
        return
    except NodeError:
        # Агент мог как раз перезапускаться (обновление) — это пара секунд.
        await asyncio.sleep(HEALTH_RETRY_DELAY)
        try:
            health = await _agent_health(session, probe, client)
        except NodeError as exc:
            await _unreachable(session, probe, str(exc))
            return
    _reachable(probe)

    probe.agent_version = health.get("agent_version")
    probe.xray_version = health.get("xray_version") or probe.xray_version
    probe.last_seen_at = datetime.utcnow()
    if (probe.agent_version or 0) < PROBE_AGENT_VERSION:
        probe.status = "error"
        probe.message = (
            f"агент версии {probe.agent_version or '?'} не умеет проверять серверы — "
            f"нужна {PROBE_AGENT_VERSION}. Обновите его кнопкой «Обновить агента» или "
            "командой установки"
        )
        await session.commit()
        return

    identity = await probe_identity.load(session, create=True)
    nodes = await load_nodes(session)
    targets = build_targets(nodes, identity)
    now = datetime.utcnow().replace(microsecond=0).isoformat()
    try:
        answer = await client.check([
            {key: target[key] for key in ("key", "outbound", "host", "port", "sni")}
            for target in targets
        ]) if targets else {"results": []}
    except NodeError as exc:
        await _unreachable(session, probe, str(exc))
        return

    # Сам маскировочный домен из этой страны: заблокированный сайт под SNI —
    # верная примета, и такой домен надо менять.
    domains = sorted({t["sni"] for t in targets if t["sni"] and t["label"]["security"] == "reality"})
    domain_results: Dict[str, Any] = {}
    if domains:
        try:
            answer_domains = await client.probe_domains(domains)
            domain_results = {
                item["domain"]: {"ok": item.get("ok"), "ms": item.get("ms"), "note": item.get("note")}
                for item in answer_domains.get("results", [])
            }
        except NodeError as exc:
            logger.warning(f"Зонд {probe.name}: проверка доменов не удалась: {exc}")

    results = answer.get("results") or []
    await _add_control(targets, results)
    merged, events = merge(probe.results or {}, targets, results, now)
    # Новые словари, а не правка на месте: иначе SQLAlchemy не заметит
    # изменений в JSON-колонках.
    from app.core.config import settings
    from app.services import bridge
    if settings.BRIDGE_PREFER_THROUGHPUT and any(
        n.bridge and bridge.agent_endpoint(n) == (probe.address.lower(), probe.agent_port)
        for n in nodes
    ):
        eligible = {t["key"] for t in build_targets(bridge.upstream_nodes(nodes), identity)[:bridge.MAX_UPSTREAMS]}
        prior = probe.results or {}
        if not probe.last_run_at or (datetime.utcnow() - probe.last_run_at).total_seconds() > max(180, 3 * settings.PROBE_INTERVAL):
            prior = {}
        fixes = dict(probe.fixes or {})
        incumbent = fixes.get("preferred_exit")
        choice = bridge.measured_exit(prior, merged, eligible, incumbent)
        # При рабочем выходе не перезаливаем конфиг чаще раза в час из-за шума
        # коротких измерений. Отказавший выход этого ограничения не ждёт.
        changed_at = fixes.get("preferred_exit_at")
        if (choice and incumbent in eligible and merged.get(incumbent, {}).get("state") == "ok"
                and changed_at and (datetime.utcnow() - datetime.fromisoformat(changed_at)).total_seconds() < 3600):
            choice = incumbent
        if choice != incumbent:
            fixes.update(preferred_exit=choice, preferred_exit_at=now)
            probe.fixes = fixes
    probe.results = merged
    probe.domains = domain_results
    probe.last_run_at = datetime.utcnow()
    probe.status, probe.message = "connected", None
    await session.commit()

    bad = sum(1 for entry in merged.values() if entry["state"] != "ok")
    logger.info(f"Зонд {probe.name}: проверено {len(merged)}, не работает {bad}")
    if events:
        notifier.notify_background(alert_text(probe.name, events))
    healing.add(probe.id)
    try:
        await heal(session, probe, client, nodes, merged)
    finally:
        healing.discard(probe.id)


async def heal(session: AsyncSession, probe: Probe, client: NodeClient, nodes, merged) -> None:
    """Исправить то, что можно исправить без человека (см. probe_fix)."""
    reverted = await probe_fix.confirm_domains(session, probe, nodes, merged)
    todo = probe_fix.plan(
        nodes, merged, probe.fixes or {},
        auto_hide=probe.auto_hide, auto_port=probe.auto_port, auto_domain=probe.auto_domain,
    )
    if reverted:
        todo.rotate_domains = [(n, d) for n, d in todo.rotate_domains if n not in reverted]
        from app.services.worker import trigger_sync
        trigger_sync()
    if todo.move_ports and (probe.agent_version or 0) < REACH_AGENT_VERSION:
        for inbound_id, _ in todo.move_ports:
            todo.notes[f"port-agent:{inbound_id}"] = (
                "порт подключения режут из России, но агент зонда не умеет подбирать "
                f"новый порт — обновите его до версии {REACH_AGENT_VERSION} кнопкой «Обновить агента»"
            )
        todo.move_ports = []
    if not todo.empty:
        logger.info(
            f"Зонд {probe.name}: исправляю — скрыть {todo.hide}, вернуть {todo.unhide}, "
            f"порт у подключений {[i for i, _ in todo.move_ports]}, "
            f"домен у серверов {[n for n, _ in todo.rotate_domains]}"
        )
    try:
        done, fresh = await probe_fix.apply(
            client, probe, nodes, todo, try_domain=domain_tester(session, client), session=session,
        )
    except Exception as exc:  # noqa: BLE001 — самолечение не должно ронять проверку
        logger.exception(f"Зонд {probe.name}: самолечение упало: {exc}")
        await session.rollback()
        return
    await session.commit()
    if done or fresh:
        notifier.notify_background(probe_fix.report(probe.name, done, fresh))
    if done:
        from app.services.worker import trigger_sync

        logger.info(f"Зонд {probe.name}: исправлено сам — {len(done)}")
        trigger_sync()
        if todo.config_changed:
            # Проверить, помогло ли, когда серверы примут новый конфиг.
            run_in_background(probe.id, delay=probe_fix.RECHECK_DELAY)


CONTROL_TIMEOUT = 5


async def reach(host: str, port: int, timeout: float = CONTROL_TIMEOUT) -> Dict[str, Any]:
    """Открывается ли TCP-порт отсюда, из панели (то есть из Европы)."""
    started = asyncio.get_running_loop().time()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except asyncio.TimeoutError:
        return {"ok": False, "error": "таймаут"}
    except ConnectionRefusedError:
        return {"ok": False, "error": "порт закрыт"}
    except OSError as exc:
        return {"ok": False, "error": exc.strerror or str(exc)}
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return {"ok": True, "ms": int((asyncio.get_running_loop().time() - started) * 1000)}


async def _add_control(targets: Sequence[Dict[str, Any]], results: List[Dict[str, Any]]) -> None:
    """Контроль из панели для того, до чего зонд не достучался: так видно,
    блокируют ли сервер именно в России или он недоступен вообще."""
    by_key = {item.get("key"): item for item in results}
    wanted: Dict[Tuple[str, int], List[Dict[str, Any]]] = {}
    for target in targets:
        result = by_key.get(target["key"])
        tls = (result or {}).get("tls") or {}
        if result is None or not target.get("host") or not target.get("port") or tls.get("ok"):
            continue
        wanted.setdefault((target["host"], int(target["port"])), []).append(result)
    if not wanted:
        return
    answers = await asyncio.gather(*(reach(host, port) for host, port in wanted))
    for (place, items), answer in zip(wanted.items(), answers):
        for item in items:
            item["control"] = answer


PROBE_TIMEOUT = 25
# Столько прогонов подряд без ответа — и зонд помечается ошибкой.
UNREACHABLE_AFTER = 2


async def _unreachable(session: AsyncSession, probe: Probe, error: str) -> None:
    """Зонд не ответил. Один раз — бывает (рваная связь с Россией): прошлые
    результаты остаются, статус не меняется. Два раза подряд — ошибка."""
    fixes = dict(probe.fixes or {})
    misses = int(fixes.get("misses") or 0) + 1
    fixes["misses"] = misses
    probe.fixes = fixes
    logger.warning(f"Зонд {probe.name}: проверка не завершилась ({misses} подряд): {error}")
    if misses >= UNREACHABLE_AFTER:
        probe.status, probe.message = "error", f"не отвечает {misses} проверки подряд: {error}"
    else:
        probe.message = "прошлая проверка не дозвонилась до зонда — повторю в следующий раз"
    await session.commit()


def _reachable(probe: Probe) -> None:
    if (probe.fixes or {}).get("misses"):
        fixes = dict(probe.fixes)
        fixes["misses"] = 0
        probe.fixes = fixes


def domain_tester(session: AsyncSession, client: NodeClient):
    """Проверить копию подключения с новым SNI на временном порту ноды."""
    async def works(node: Node, sni: str, inbound_ids: set[int]) -> set[int]:
        identity = await probe_identity.load(session, create=True)
        agent = NodeClient(node)
        working = set()
        for inbound in node.inbounds:
            if inbound.id not in inbound_ids:
                continue
            targets = []
            for _, item, host in iter_connections([node]):
                if item.id != inbound.id or (host and host.sni):
                    continue
                target = _target(node, item, host, identity)
                if target and target["label"]["security"] == "reality":
                    targets.append(target)
            if not targets:
                continue
            preview = await agent.start_preview(inbound.tag, sni)
            try:
                for target in targets:
                    target["port"] = preview["port"]
                    target["sni"] = sni
                    outbound = target["outbound"]
                    outbound["streamSettings"]["realitySettings"]["serverName"] = sni
                    for group in ("vnext", "servers"):
                        for endpoint in outbound["settings"].get(group, []):
                            endpoint["port"] = preview["port"]
                answer = await client.check(targets)
                results = {r.get("key"): r for r in answer.get("results", [])}
                if all(classify(results.get(t["key"], {})) == "ok" for t in targets):
                    working.add(inbound.id)
                elif not any((results.get(t["key"], {}).get("tls") or {}).get("ok") for t in targets):
                    reach = await client.reach([{"host": t["host"], "port": t["port"]} for t in targets])
                    if not any(item.get("state") == "open" for item in reach.get("results", [])):
                        raise NodeError(f"зонд не видит проверочный TCP-порт {preview['port']}. "
                                        "Проверьте доступ с адреса зонда")
            finally:
                await agent.stop_preview(preview["lease"])
        return working

    return works


def find_domain_in_background(probe_id: int, node_id: int) -> None:
    """Кнопка «Подобрать рабочий домен»: перебор для одного сервера, сразу,
    без лимитов автоматики. Идёт в фоне — до нескольких минут."""
    from app.core.database import session_scope
    from app.services.node_manager import load_nodes

    async def go() -> None:
        lock = _locks.setdefault(probe_id, asyncio.Lock())
        async with lock:
            healing.add(probe_id)
            try:
                async with session_scope() as session:
                    probe = await session.get(Probe, probe_id)
                    nodes = await load_nodes(session)
                    node = next((n for n in nodes if n.id == node_id), None)
                    if probe is None or node is None or node.bridge:
                        return
                    sni = next((
                        masking.domain_for(inbound.settings, node.id)
                        for inbound in node.inbounds
                        if inbound.security == SecurityType.reality
                        and masking.domain_for(inbound.settings, node.id)
                    ), None)
                    if not sni:
                        return
                    client = NodeClient(probe, timeout=PROBE_TIMEOUT)
                    todo = probe_fix.Plan(rotate_domains=[(node.id, sni)])
                    done, fresh = await probe_fix.apply(
                        client, probe, nodes, todo, try_domain=domain_tester(session, client), session=session
                    )
                    await session.commit()
                    if todo.config_changed:
                        from app.services.worker import trigger_sync
                        trigger_sync()
                    if done or fresh:
                        notifier.notify_background(probe_fix.report(probe.name, done, fresh))
            except Exception as exc:  # noqa: BLE001
                logger.exception(f"Зонд {probe_id}: подбор домена для {node_id} упал: {exc}")
            finally:
                healing.discard(probe_id)
        # Обновить таблицу свежей проверкой.
        run_in_background(probe_id, delay=5)

    task = asyncio.get_running_loop().create_task(go())
    _pending.add(task)
    task.add_done_callback(_pending.discard)


async def run_all(session: AsyncSession) -> None:
    probes = (await session.execute(select(Probe).where(Probe.is_enabled.is_(True)))).scalars().all()
    for probe in probes:
        await run(session, probe)


def run_in_background(probe_id: int, delay: float = 0) -> None:
    """«Проверить сейчас»: прогон занимает до пары минут, страницу не ждём."""
    from app.core.database import session_scope

    async def go() -> None:
        if delay:
            await asyncio.sleep(delay)
        try:
            async with session_scope() as session:
                probe = await session.get(Probe, probe_id)
                if probe is not None:
                    await run(session, probe)
        except Exception as exc:  # noqa: BLE001 — фоновая задача не должна падать молча
            logger.exception(f"Зонд {probe_id}: {exc}")

    task = asyncio.get_running_loop().create_task(go())
    _pending.add(task)
    task.add_done_callback(_pending.discard)


_pending: set = set()


def summary(probe: Probe) -> Dict[str, int]:
    states = [entry.get("state") for entry in (probe.results or {}).values()]
    return {
        "total": len(states),
        "ok": states.count("ok"),
        "slow": states.count("slow"),
        "fail": states.count("fail"),
    }
