"""Синхронизация нод: заливка конфигов, опрос состояния, учёт трафика.

Схема работы:
  * панель раз в NODE_POLL_INTERVAL опрашивает каждую ноду;
  * если пересчитанный конфиг отличается по хешу от применённого — заливает
    новый (перезапуск Xray происходит только при реальном изменении);
  * забирает счётчики трафика с обнулением и прибавляет дельту пользователям;
  * при смене статуса ноды пишет в журнал и шлёт уведомление в Telegram.
"""

from datetime import datetime, timedelta
from typing import Dict, List, Optional, Sequence, Tuple

from loguru import logger
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.clock import now_ts
from app.core.config import settings
from app.models.access import UserNodeAccess
from app.models.enums import DataLimitResetStrategy, NodeStatus, ProxyType, UserStatus
from app.models.node import Node
from app.models.probe import Probe
from app.models.usage import NodeUsage, NodeUserInboundUsage, NodeUserUsage, SystemUsage
from app.models.user import User
from app.services import hysteria, notifier, probe_identity, stats_email
from app.services.audit import log_action
from app.services.node_client import NodeClient, NodeError
from app.services.xray_config import (
    allowed_users_by_inbound,
    build_node_config,
    config_hash,
)
from app.services.xray_errors import explain


async def load_users(session: AsyncSession) -> List[User]:
    # Порядок обязателен. Без него Postgres отдаёт строки в физическом
    # порядке, а он меняется при каждой записи трафика — и конфиг ноды
    # получается каждый раз новый, хотя по сути тот же. Панель видит другой
    # отпечаток, перезаливает конфиг, агент перезапускает Xray, и у людей
    # рвётся соединение раз в NODE_POLL_INTERVAL секунд.
    result = await session.execute(select(User).order_by(User.id))
    return list(result.scalars().all())


async def load_nodes(session: AsyncSession, only_enabled: bool = True) -> List[Node]:
    query = select(Node)
    if only_enabled:
        query = query.where(Node.is_enabled.is_(True))
    result = await session.execute(query.order_by(Node.sort_order, Node.id))
    return list(result.scalars().all())


async def _set_status(
    session: AsyncSession,
    node: Node,
    status: NodeStatus,
    message: Optional[str] = None,
) -> None:
    if node.status == status and node.message == message:
        return

    previous = node.status
    node.status = status
    node.message = message
    node.last_status_change = datetime.utcnow()

    await log_action(
        session,
        action="node.status",
        target=node.name,
        target_type="node",
        level="error" if status == NodeStatus.error else "info",
        message=f"{previous.value} → {status.value}" + (f": {message}" if message else ""),
    )

    if settings.NOTIFY_NODE_STATUS and previous != status:
        if status == NodeStatus.error:
            notifier.notify_background(
                f"🔴 Нода <b>{node.name}</b> ({node.address}) недоступна\n"
                f"<code>{(message or '')[:300]}</code>"
            )
        elif status == NodeStatus.connected and previous == NodeStatus.error:
            notifier.notify_background(
                f"🟢 Нода <b>{node.name}</b> ({node.address}) снова на связи"
            )


async def node_config(session: AsyncSession, node: Node, users: List[User]) -> dict:
    """Конфиг Xray для сервера — один для синхронизации и для страницы
    «Конфиг»: служебный ключ на всех, выходы за границу — у моста."""
    key = await probe_identity.for_servers(session)
    upstreams = None
    if node.bridge:
        from app.services import bridge

        upstreams = bridge.upstream_outbounds(await load_nodes(session), key)
    config = build_node_config(node, users, key, upstreams)
    if upstreams and settings.BRIDGE_PREFER_THROUGHPUT:
        address, port = bridge.agent_endpoint(node)
        cutoff = datetime.utcnow() - timedelta(seconds=max(180, 3 * settings.PROBE_INTERVAL))
        probe = await session.scalar(select(Probe).where(
            Probe.is_enabled.is_(True), func.lower(Probe.address) == address,
            Probe.agent_port == port, Probe.last_run_at >= cutoff, Probe.status == "connected",
        ).order_by(Probe.last_run_at.desc(), Probe.id).limit(1))
        choice = (probe.fixes or {}).get("preferred_exit") if probe else None
        if choice:
            bridge.prefer_exit(config, choice)
    return config


async def sync_node(
    session: AsyncSession,
    node: Node,
    users: Optional[Sequence[User]] = None,
    force: bool = False,
) -> bool:
    """Залить конфиг на ноду, если он изменился. True — если залили."""
    if users is None:
        users = await load_users(session)

    config = await node_config(session, node, users)
    # Hysteria2 живёт отдельным процессом, поэтому уезжает своим полем. В
    # отпечаток берём оба конфига: иначе правка одного только hysteria не
    # доехала бы до ноды — отпечаток Xray-части не изменился бы.
    hysteria_config = hysteria.build_config(
        node, node.inbounds, allowed_users_by_inbound(node, users)
    )
    new_hash = config_hash({"xray": config, "hysteria": hysteria_config})
    if node.config_hash == new_hash and not force:
        return False

    client = NodeClient(node)
    try:
        result = await client.apply_config(config, new_hash, hysteria_config)
    except NodeError as exc:
        await _set_status(session, node, NodeStatus.error, explain(str(exc)))
        await session.commit()
        logger.error(f"Не удалось применить конфиг на ноде {node.name}: {exc}")
        return False

    # Агент до версии 4 про Hysteria2 не знает и молча пропускает её конфиг:
    # подключение в панели есть, ссылка выдаётся, а на ноде никто не слушает.
    # Молчание тут хуже ошибки, поэтому говорим прямо.
    if hysteria_config and not result.get("hysteria_running"):
        problem = (
            "Hysteria2 не поднялась: агент на этой ноде её не умеет. "
            "Обновите агента — кнопка «Обновить» в строке сервера."
        )
        await _set_status(session, node, NodeStatus.error, problem)
        await session.commit()
        logger.error(f"{node.name}: {problem}")
        return False

    node.config_hash = new_hash
    node.xray_version = result.get("xray_version") or node.xray_version
    # Отпечаток нужен ссылкам: по нему клиент проверяет самоподписанный
    # сертификат Hysteria2.
    node.hysteria_cert_sha256 = (
        result.get("hysteria_cert_sha256") or node.hysteria_cert_sha256
    )
    node.last_seen_at = datetime.utcnow()
    await _set_status(session, node, NodeStatus.connected)
    await session.commit()
    logger.info(f"Конфиг применён на ноде {node.name} ({len(config['inbounds'])} inbound)")
    return True


async def sync_all_nodes(session: AsyncSession, force: bool = False) -> int:
    users = await load_users(session)
    nodes = await load_nodes(session)
    synced = 0
    for node in nodes:
        if await sync_node(session, node, users=users, force=force):
            synced += 1
    return synced


async def _get_or_create_access(
    session: AsyncSession, user_id: int, node_id: int
) -> UserNodeAccess:
    existing = await session.execute(
        select(UserNodeAccess).where(
            UserNodeAccess.user_id == user_id, UserNodeAccess.node_id == node_id
        )
    )
    access = existing.scalar_one_or_none()
    if access is None:
        access = UserNodeAccess(user_id=user_id, node_id=node_id)
        session.add(access)
        await session.flush()
    return access


async def refresh_devices(session: AsyncSession, nodes: Sequence[Node]) -> int:
    """Собрать с нод адреса подключений и обновить счётчик устройств.

    Адреса складываются по всем нодам: одно устройство, гуляющее между
    серверами, не должно считаться дважды.
    """
    seen: Dict[str, set] = {}
    reachable = False

    for node in nodes:
        if node.status != NodeStatus.connected:
            continue
        try:
            payload = await NodeClient(node).online(settings.DEVICE_WINDOW_MINUTES)
        except NodeError as exc:
            logger.debug(f"Нода {node.name}: не удалось получить список устройств — {exc}")
            continue
        if not payload.get("available"):
            continue
        reachable = True
        for email, addresses in (payload.get("users") or {}).items():
            # Метки «имя|подключение» — одному человеку принадлежат все.
            username, _ = stats_email.parse(email)
            seen.setdefault(username, set()).update(addresses)

    if not reachable:
        return 0

    result = await session.execute(select(User))
    changed = 0
    now = datetime.utcnow()

    for user in result.scalars().all():
        count = len(seen.get(user.username, ()))
        if user.device_count != count:
            user.device_count = count
            changed += 1
        if count:
            user.devices_seen_at = now

        if user.device_limit and count > user.device_limit:
            await log_action(
                session,
                action="user.device_limit",
                target=user.username,
                target_type="user",
                level="warning",
                message=f"устройств {count} при лимите {user.device_limit}",
                details={"addresses": sorted(seen.get(user.username, ()))[:20]},
            )
            notifier.notify_background(
                f"⚠️ <b>{user.username}</b>: устройств {count} "
                f"при лимите {user.device_limit}"
            )
            if settings.DEVICE_LIMIT_ACTION == "disable" and user.status == UserStatus.active:
                user.status = UserStatus.disabled
                user.last_status_change = now
                await log_action(
                    session,
                    action="user.auto_status",
                    target=user.username,
                    target_type="user",
                    level="warning",
                    message="отключён из-за превышения лимита устройств",
                )

    if changed:
        await session.commit()
    return changed


def _hour_bucket(moment: Optional[datetime] = None) -> datetime:
    moment = moment or datetime.utcnow()
    return moment.replace(minute=0, second=0, microsecond=0)


async def _record_usage(
    session: AsyncSession,
    node: Node,
    per_user: Dict[str, Dict[str, int]],
    total: Dict[str, int],
) -> None:
    """Разложить дельту трафика по пользователям и часовым бакетам."""
    bucket = _hour_bucket()
    coefficient = node.usage_coefficient or 1.0

    # Счётчики приходят по меткам «имя|подключение» (services/stats_email.py).
    # Пользователю нужна сумма, а разбивка по подключениям — для «Серверов».
    # Hysteria2 считает по одному имени: её трафик относим к подключению
    # Hysteria2 этого сервера.
    hysteria_ids = [
        inbound.id for inbound in node.inbounds
        if inbound.protocol == ProxyType.hysteria2 and inbound.is_enabled
    ]
    known_inbounds = {inbound.id for inbound in node.inbounds}
    by_inbound: Dict[Tuple[str, int], int] = {}
    folded: Dict[str, Dict[str, int]] = {}
    for email, counters in per_user.items():
        username, inbound_id = stats_email.parse(email)
        into = folded.setdefault(username, {"uplink": 0, "downlink": 0})
        into["uplink"] += int(counters.get("uplink", 0))
        into["downlink"] += int(counters.get("downlink", 0))
        if inbound_id is None and len(hysteria_ids) == 1:
            inbound_id = hysteria_ids[0]
        if inbound_id in known_inbounds:
            amount = int(counters.get("uplink", 0)) + int(counters.get("downlink", 0))
            key = (username, inbound_id)
            by_inbound[key] = by_inbound.get(key, 0) + amount
    per_user = folded

    usernames = [name for name, value in per_user.items() if value]
    if usernames:
        result = await session.execute(select(User).where(User.username.in_(usernames)))
        users_by_name = {user.username: user for user in result.scalars().all()}
    else:
        users_by_name = {}

    now = datetime.utcnow()
    for username, counters in per_user.items():
        delta = int((counters.get("uplink", 0) + counters.get("downlink", 0)) * coefficient)
        if delta <= 0:
            continue
        user = users_by_name.get(username)
        if user is None:
            # Пользователь удалён из панели, но ещё живёт в конфиге ноды —
            # конфиг доедет на следующей синхронизации.
            continue

        user.used_traffic += delta
        user.lifetime_used_traffic += delta
        user.online_at = now

        # Трафик по каждому серверу отдельно: из него считается лимит на ноду
        # и видно, куда именно ходит пользователь.
        access = await _get_or_create_access(session, user.id, node.id)
        access.used_traffic += delta
        access.online_at = now

        existing = await session.execute(
            select(NodeUserUsage).where(
                NodeUserUsage.created_at == bucket,
                NodeUserUsage.user_id == user.id,
                NodeUserUsage.node_id == node.id,
            )
        )
        row = existing.scalar_one_or_none()
        if row:
            row.used_traffic += delta
        else:
            session.add(
                NodeUserUsage(
                    created_at=bucket,
                    user_id=user.id,
                    node_id=node.id,
                    used_traffic=delta,
                )
            )

    for (username, inbound_id), amount in by_inbound.items():
        user = users_by_name.get(username)
        delta = int(amount * coefficient)
        if user is None or delta <= 0:
            continue
        existing = await session.execute(
            select(NodeUserInboundUsage).where(
                NodeUserInboundUsage.created_at == bucket,
                NodeUserInboundUsage.user_id == user.id,
                NodeUserInboundUsage.node_id == node.id,
                NodeUserInboundUsage.inbound_id == inbound_id,
            )
        )
        row = existing.scalar_one_or_none()
        if row:
            row.used_traffic += delta
        else:
            session.add(
                NodeUserInboundUsage(
                    created_at=bucket,
                    user_id=user.id,
                    node_id=node.id,
                    inbound_id=inbound_id,
                    used_traffic=delta,
                )
            )

    uplink = int(total.get("uplink", 0))
    downlink = int(total.get("downlink", 0))
    if uplink or downlink:
        node.uplink += uplink
        node.downlink += downlink

        existing = await session.execute(
            select(NodeUsage).where(
                NodeUsage.created_at == bucket, NodeUsage.node_id == node.id
            )
        )
        row = existing.scalar_one_or_none()
        if row:
            row.uplink += uplink
            row.downlink += downlink
        else:
            session.add(
                NodeUsage(
                    created_at=bucket,
                    node_id=node.id,
                    uplink=uplink,
                    downlink=downlink,
                )
            )

        system = await session.get(SystemUsage, 1)
        if system is None:
            system = SystemUsage(id=1, uplink=0, downlink=0)
            session.add(system)
        system.uplink += uplink
        system.downlink += downlink


async def poll_node(session: AsyncSession, node: Node) -> None:
    """Один цикл опроса ноды: здоровье, конфиг, статистика."""
    client = NodeClient(node)

    try:
        health = await client.health()
    except NodeError as exc:
        await _set_status(session, node, NodeStatus.error, str(exc))
        await session.commit()
        return

    node.last_seen_at = datetime.utcnow()
    node.xray_version = health.get("xray_version") or node.xray_version
    # Агенты до появления самообновления версию не сообщают — тогда 0,
    # и панель покажет, что агента надо обновить.
    node.agent_version = int(health.get("agent_version") or 0)
    node.cpu_percent = health.get("cpu_percent")
    node.mem_percent = health.get("mem_percent")
    node.uptime_seconds = health.get("uptime")

    if not health.get("xray_running"):
        await _set_status(
            session,
            node,
            NodeStatus.error,
            explain(health.get("error") or health.get("output")) or "Xray не запущен",
        )
    else:
        await _set_status(session, node, NodeStatus.connected)

    # Агент мог быть переустановлен и потерять конфиг — тогда хеши разойдутся
    # и конфиг зальётся заново.
    remote_hash = health.get("config_hash") or ""
    if remote_hash != (node.config_hash or ""):
        node.config_hash = None

    await session.commit()

    try:
        stats = await client.stats(reset=True)
    except NodeError as exc:
        logger.warning(f"Нода {node.name}: не удалось снять статистику — {exc}")
        return

    await _record_usage(
        session, node, stats.get("users") or {}, stats.get("total") or {}
    )
    await session.commit()


# Сколько длится период сброса трафика. Как в Marzban: срок считается от
# прошлого сброса, а если его не было — от создания пользователя.
_RESET_PERIODS = {
    DataLimitResetStrategy.day: timedelta(days=1),
    DataLimitResetStrategy.week: timedelta(days=7),
    DataLimitResetStrategy.month: timedelta(days=30),
    DataLimitResetStrategy.year: timedelta(days=365),
}


async def apply_traffic_resets(session: AsyncSession) -> int:
    """Обнулить трафик тем, у кого подошёл срок по стратегии сброса.

    Без этого счётчик копится вечно, и пользователь с лимитом рано или поздно
    упирается в него навсегда: продление срока подписки трафик не возвращает,
    и человек остаётся без связи на всех серверах. Именно так ведёт себя
    Marzban, откуда пришли и стратегии, и лимиты.
    """
    now = datetime.utcnow()
    changed = 0

    result = await session.execute(
        select(User).where(
            User.data_limit_reset_strategy != DataLimitResetStrategy.no_reset
        )
    )
    for user in result.scalars().all():
        period = _RESET_PERIODS.get(user.data_limit_reset_strategy)
        if not period:
            continue

        since = user.traffic_reset_at or user.created_at or now
        if now - since < period:
            continue

        if user.used_traffic:
            # Накопленное не теряем: оно уходит в пожизненный счётчик, как
            # это делает Marzban.
            user.lifetime_used_traffic = (user.lifetime_used_traffic or 0) + user.used_traffic
            user.used_traffic = 0
        user.traffic_reset_at = now
        changed += 1
        await log_action(
            session,
            action="user.traffic_reset",
            target=user.username,
            target_type="user",
            message=f"сброс трафика ({user.data_limit_reset_strategy.value})",
        )

    if changed:
        await session.commit()
    return changed


async def enforce_limits(session: AsyncSession) -> int:
    """Перевести истёкших и превысивших лимит в неактивные статусы."""
    now = now_ts()
    changed = 0

    result = await session.execute(
        select(User).where(User.status == UserStatus.active)
    )
    for user in result.scalars().all():
        new_status: Optional[UserStatus] = None
        if user.expire and user.expire <= now:
            new_status = UserStatus.expired
        elif user.data_limit and user.used_traffic >= user.data_limit:
            new_status = UserStatus.limited

        if new_status:
            user.status = new_status
            user.last_status_change = datetime.utcnow()
            changed += 1
            await log_action(
                session,
                action="user.auto_status",
                target=user.username,
                target_type="user",
                message=f"статус → {new_status.value}",
            )

    # Пользователь, которому продлили подписку, должен вернуться в active.
    result = await session.execute(
        select(User).where(User.status.in_([UserStatus.expired, UserStatus.limited]))
    )
    for user in result.scalars().all():
        expired = bool(user.expire) and user.expire <= now
        limited = bool(user.data_limit) and user.used_traffic >= user.data_limit
        if not expired and not limited:
            user.status = UserStatus.active
            user.last_status_change = datetime.utcnow()
            changed += 1
            await log_action(
                session,
                action="user.auto_status",
                target=user.username,
                target_type="user",
                message="статус → active",
            )

    if changed:
        await session.commit()
    return changed


async def reset_users_traffic(session: AsyncSession, user_ids: Sequence[int]) -> None:
    if not user_ids:
        return
    await session.execute(
        update(User).where(User.id.in_(user_ids)).values(used_traffic=0)
    )
    await session.commit()
