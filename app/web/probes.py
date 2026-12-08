"""Зонд — сервер в стране пользователей, который проверяет остальные серверы.

Страница «Проверка из России» и управление зондами.
"""

from datetime import datetime
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import web_admin
from app.core.config import settings
from app.core.database import get_session
from app.models.admin import Admin
from app.models.enums import SecurityType
from app.models.node import Node
from app.models.probe import Probe
from app.services import probe as probe_service
from app.services import probe_identity
from app.services.agent_source import bundled_version, read_source
from app.services import bridge as bridge_service
from app.services.audit import log_action
from app.services.keys import generate_agent_token
from app.services.links import _effective_security, reality_sni
from app.services.node_client import NodeClient, NodeError, NodeUnauthorized
from app.services.node_manager import load_nodes
from app.services.worker import trigger_sync
from app.web.templates import templates

router = APIRouter(prefix="/probes")


def _back(probe_id: Optional[int] = None) -> RedirectResponse:
    target = "/probes" if probe_id is None else f"/probes#probe-{probe_id}"
    return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)


async def _get(session: AsyncSession, probe_id: int) -> Probe:
    probe = await session.get(Probe, probe_id)
    if probe is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Зонд не найден")
    return probe


def _clean_address(value: str) -> str:
    address = value.strip().removeprefix("http://").removeprefix("https://").strip("/")
    if not address or " " in address:
        raise HTTPException(422, "Укажите адрес зонда: IP или домен")
    return address


@router.get("", response_class=HTMLResponse)
async def list_probes(
    request: Request,
    session: AsyncSession = Depends(get_session),
    admin: Admin = Depends(web_admin),
):
    nodes = await load_nodes(session, only_enabled=False)
    bridges = [node for node in nodes if node.bridge]
    by_endpoint: Dict[tuple[str, int], List[str]] = {}
    for node in nodes:
        if node.is_enabled:
            by_endpoint.setdefault(bridge_service.agent_endpoint(node), []).append(node.name)
    return templates.TemplateResponse(
        request,
        "probes.html",
        {
            "admin": admin,
            "page": "probes",
            "panel_url": settings.PANEL_URL,
            "probe_interval": settings.PROBE_INTERVAL,
            "prefer_throughput": settings.BRIDGE_PREFER_THROUGHPUT,
            "probes": await _probe_panels(session, nodes),
            "hidden_nodes": [node for node in nodes if node.probe_hidden],
            "pinned_nodes": [node for node in nodes if node.probe_keep_visible],
            "bridges": bridges,
            "shared_bridge_agents": {
                node.id: [name for name in by_endpoint.get(bridge_service.agent_endpoint(node), [])
                          if name != node.name]
                for node in bridges if node.is_enabled
            },
            "upstreams": [node.name for node in bridge_service.upstream_nodes(nodes)],
        },
    )


def _parse_time(value: Optional[str]) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(value) if value else None
    except ValueError:
        return None


async def _probe_panels(session: AsyncSession, nodes: List[Node]) -> List[Dict]:
    """Зонды и их последние результаты — для панели «Проверка из России»."""
    order = {node.id: index for index, node in enumerate(nodes)}
    hidden = {node.id for node in nodes if node.probe_hidden}
    bridges = {node.id: node for node in nodes if node.bridge}
    upstream_ids = {node.id for node in bridge_service.upstream_nodes(nodes)}
    current_snis = {}
    for node, inbound, host in probe_service.iter_connections(nodes):
        if _effective_security(inbound, host) == SecurityType.reality:
            key = f"{node.id}:{inbound.id}:{host.id if host else 0}"
            current_snis[key] = reality_sni(inbound, node, host).split(",")[0].strip()
    latest = max(bundled_version(), probe_service.PROBE_AGENT_VERSION)
    panels = []
    for probe in (await session.execute(select(Probe).order_by(Probe.id))).scalars().all():
        rows = []
        entries = probe.results or {}
        exit_checks = [entry for entry in entries.values() if entry.get("node_id") in upstream_ids]
        exit_summary = (sum(entry.get("state") == "ok" for entry in exit_checks), len(exit_checks))
        for key, entry in entries.items():
            row = dict(entry, key=key)
            bridge = bridges.get(entry.get("node_id"))
            row["bridge"] = bridge is not None
            if bridge is not None and row["state"] != "ok":
                row["reason"] = probe_service.reason(row)
                if bridge_service.agent_endpoint(bridge) == (probe.address.lower(), probe.agent_port):
                    row["exit_summary"] = exit_summary
            row["current_sni"] = current_snis.get(key)
            row["checked"] = _parse_time(entry.get("checked_at"))
            row["last_ok"] = _parse_time(entry.get("last_ok_at"))
            row["domain"] = (probe.domains or {}).get(entry.get("sni") or "")
            row["hidden"] = entry.get("node_id") in hidden
            rows.append(row)
        rows.sort(key=lambda row: (order.get(row.get("node_id"), 10**6), row["key"]))
        fixes = probe.fixes or {}
        outcomes = sorted(
            (fixes.get("domain_results") or {}).values(),
            key=lambda item: item.get("at") or "", reverse=True,
        )
        outcome_texts = [item["text"] for item in outcomes]
        panels.append({
            "probe": probe,
            "rows": rows,
            "summary": probe_service.summary(probe),
            "running": probe.id in probe_service.running,
            "healing": probe.id in probe_service.healing,
            "outdated": bool(probe.last_seen_at) and (probe.agent_version or 0) < latest,
            "log": [
                dict(item, at=_parse_time(item.get("at")))
                for item in fixes.get("log", [])[:10]
            ],
            "open": [
                text for text in fixes.get("open", [])
                if not any(text in outcome for outcome in outcome_texts)
            ],
            "domain_results": [dict(item, at=_parse_time(item.get("at"))) for item in outcomes],
            "bridge": next(
                (n for n in nodes if n.bridge and n.agent_token == probe.agent_token), None
            ),
        })
    return panels


@router.post("/create")
async def create_probe(
    request: Request,
    name: str = Form(default="Россия"),
    address: str = Form(...),
    agent_port: int = Form(default=8443),
    session: AsyncSession = Depends(get_session),
    admin: Admin = Depends(web_admin),
):
    probe = Probe(
        name=name.strip() or "Россия",
        address=_clean_address(address),
        agent_port=agent_port or 8443,
        agent_token=generate_agent_token(),
        results={},
        domains={},
    )
    session.add(probe)
    # Ключ зонда заводим сразу: синхронизация разольёт его по серверам, и к
    # первой проверке серверы уже будут его принимать.
    await probe_identity.load(session, create=True)
    await log_action(
        session, action="probe.create", actor=admin.username, target=probe.name,
        target_type="probe", message=probe.address,
        ip=request.client.host if request.client else None,
    )
    await session.commit()
    trigger_sync()
    return _back()


@router.post("/{probe_id}/update")
async def update_probe(
    probe_id: int,
    name: str = Form(...),
    address: str = Form(...),
    agent_port: int = Form(default=8443),
    agent_tls: bool = Form(default=False),
    agent_insecure: bool = Form(default=True),
    agent_token: str = Form(default="", max_length=128),
    session: AsyncSession = Depends(get_session),
    admin: Admin = Depends(web_admin),
):
    probe = await _get(session, probe_id)
    address = _clean_address(address)
    agent_port = agent_port or 8443
    token = agent_token.strip()
    if token:
        candidate = Probe(
            address=address, agent_port=agent_port, agent_tls=agent_tls,
            agent_insecure=agent_insecure, agent_token=token,
        )
        try:
            await NodeClient(candidate).health()
        except NodeUnauthorized:
            probe.message = (
                "Токен не сохранён: агент отклонил его. Возьмите AGENT_TOKEN "
                "из /opt/vpn-agent/agent.env на сервере зонда."
            )
            await session.commit()
            return _back(probe_id)
        except NodeError:
            probe.message = (
                "Токен не сохранён: не удалось проверить агента. "
                "Проверьте адрес, порт и настройку HTTPS."
            )
            await session.commit()
            return _back(probe_id)
        probe.agent_token = token
        probe.status = "connecting"
        probe.message = "Агент принял токен"
        probe.fixes = {**(probe.fixes or {}), "misses": 0}
    probe.name = name.strip() or probe.name
    probe.address = address
    probe.agent_port = agent_port
    probe.agent_tls = agent_tls
    probe.agent_insecure = agent_insecure
    await log_action(session, action="probe.update", actor=admin.username,
                     target=probe.name, target_type="probe")
    await session.commit()
    if token and probe.is_enabled:
        probe_service.run_in_background(probe_id)
    return _back(probe_id)


@router.post("/{probe_id}/run")
async def run_probe(
    probe_id: int,
    session: AsyncSession = Depends(get_session),
    admin: Admin = Depends(web_admin),
):
    probe = await _get(session, probe_id)
    probe_service.run_in_background(probe.id)
    return _back(probe_id)


@router.post("/{probe_id}/toggle")
async def toggle_probe(
    probe_id: int,
    session: AsyncSession = Depends(get_session),
    admin: Admin = Depends(web_admin),
):
    probe = await _get(session, probe_id)
    probe.is_enabled = not probe.is_enabled
    if not probe.is_enabled:
        await _unhide_all(session)
    await log_action(session, action="probe.toggle", actor=admin.username, target=probe.name,
                     target_type="probe", message="включён" if probe.is_enabled else "выключен")
    await session.commit()
    # Без включённого зонда его ключ уходит с серверов, и наоборот.
    trigger_sync()
    return _back(probe_id)


@router.post("/{probe_id}/delete")
async def delete_probe(
    probe_id: int,
    session: AsyncSession = Depends(get_session),
    admin: Admin = Depends(web_admin),
):
    probe = await _get(session, probe_id)
    await log_action(session, action="probe.delete", actor=admin.username,
                     target=probe.name, target_type="probe")
    await session.delete(probe)
    await _unhide_all(session)
    await session.commit()
    trigger_sync()
    return _back()


@router.post("/{probe_id}/update-agent")
async def update_probe_agent(
    probe_id: int,
    session: AsyncSession = Depends(get_session),
    admin: Admin = Depends(web_admin),
):
    probe = await _get(session, probe_id)
    source = read_source()
    version = bundled_version(source)
    try:
        await NodeClient(probe).update_agent(source, version)
        probe.message = f"агент обновляется до версии {version} — проверка запустится сама"
        # Агент перезапускается пару секунд; потом проверка обновит версию и статус.
        probe_service.run_in_background(probe.id, delay=15)
    except NodeError as exc:
        probe.status, probe.message = "error", str(exc)
    await log_action(session, action="probe.update_agent", actor=admin.username,
                     target=probe.name, target_type="probe", message=probe.message)
    await session.commit()
    return _back(probe_id)


async def _unhide_all(session: AsyncSession) -> None:
    for node in (await session.execute(select(Node).where(Node.probe_hidden.is_(True)))).scalars():
        node.probe_hidden = False


@router.post("/{probe_id}/autofix")
async def autofix_probe(
    probe_id: int,
    auto_hide: bool = Form(default=False),
    auto_port: bool = Form(default=False),
    auto_domain: bool = Form(default=False),
    session: AsyncSession = Depends(get_session),
    admin: Admin = Depends(web_admin),
):
    """Что зонд исправляет сам."""
    probe = await _get(session, probe_id)
    probe.auto_hide, probe.auto_port, probe.auto_domain = auto_hide, auto_port, auto_domain
    if not auto_hide:
        # Выключили автоскрытие — всё скрытое возвращаем в подписки сразу.
        await _unhide_all(session)
    flags = [name for name, on in (("скрывать", auto_hide), ("порт", auto_port),
                                   ("домен", auto_domain)) if on]
    await log_action(session, action="probe.autofix", actor=admin.username, target=probe.name,
                     target_type="probe", message=", ".join(flags) or "всё выключено")
    await session.commit()
    return _back(probe_id)


@router.post("/unhide/{node_id}")
async def unhide_node(
    node_id: int,
    keep_visible: bool = Form(default=True),
    session: AsyncSession = Depends(get_session),
    admin: Admin = Depends(web_admin),
):
    """Вернуть сервер вручную или снова разрешить его автоскрытие."""
    node = await session.get(Node, node_id, with_for_update=True)
    if node is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Сервер не найден")
    node.probe_keep_visible = keep_visible
    if keep_visible:
        node.probe_hidden = False
    await log_action(
        session, action="probe.unhide" if keep_visible else "probe.allow_hide",
        actor=admin.username, target=node.name, target_type="node",
        message=("возвращён в подписки, автоскрытие запрещено" if keep_visible
                 else "автоскрытие снова разрешено"),
    )
    await session.commit()
    trigger_sync()
    return _back()


@router.post("/{probe_id}/bridge")
async def create_bridge(
    probe_id: int,
    request: Request,
    session: AsyncSession = Depends(get_session),
    admin: Admin = Depends(web_admin),
):
    """Сделать из российского сервера проверки ещё и мост: отдельный сервер в
    подписке, трафик которого уходит на рабочие иностранные серверы."""
    from app.services.node_manager import load_users, sync_node

    probe = await _get(session, probe_id)
    existing = (await session.execute(
        select(Node).where(Node.bridge.is_(True), Node.agent_token == probe.agent_token)
    )).scalars().first()
    if existing is not None:
        return _back(probe_id)
    try:
        domain = await bridge_service.pick_russian_domain(probe)
    except bridge_service.BridgeError as exc:
        raise HTTPException(409, f"Сервер не отвечает: {exc}")

    name = f"{probe.name} — мост"
    taken = set((await session.execute(select(Node.name))).scalars().all())
    if name in taken:
        name = f"{name} {probe.id}"
    node = Node(
        name=name,
        address=probe.address,
        agent_host=probe.address,
        agent_port=probe.agent_port,
        agent_token=probe.agent_token,
        agent_tls=probe.agent_tls,
        agent_insecure=probe.agent_insecure,
        country="RU",
        inbounds=[],
    )
    result = await bridge_service.make_bridge(session, node, domain)
    await log_action(
        session, action="bridge.create", actor=admin.username, target=node.name,
        target_type="node",
        message=f"маскировка {domain}, порт {result['inbound'].port}, выдано: {result['granted']}",
        ip=request.client.host if request.client else None,
    )
    await session.commit()
    await session.refresh(node)
    trigger_sync()
    await sync_node(session, node, users=await load_users(session), force=True)
    return _back(probe_id)


@router.post("/{probe_id}/find-domain/{node_id}")
async def find_domain(
    probe_id: int,
    node_id: int,
    session: AsyncSession = Depends(get_session),
    admin: Admin = Depends(web_admin),
):
    """Перебирать домены для сервера, пока он не заработает из России."""
    probe = await _get(session, probe_id)
    node = await session.get(Node, node_id)
    if node is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Сервер не найден")
    if node.bridge:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Для моста используйте «Подобрать маскировку моста» в разделе «Серверы».",
        )
    await log_action(session, action="probe.find_domain", actor=admin.username,
                     target=node.name, target_type="node", message="подбор рабочего домена", commit=True)
    probe_service.find_domain_in_background(probe.id, node.id)
    return _back(probe_id)
