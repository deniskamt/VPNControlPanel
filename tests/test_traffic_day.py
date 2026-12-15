"""Дневной трафик хранится по часам UTC, а показывается по CET/CEST."""

import asyncio
from datetime import datetime
from unittest.mock import AsyncMock, Mock

import pytest

from app.services.node_stats import day_start
from app.web.dashboard import _traffic_series


@pytest.mark.parametrize("now, midnight", [
    ("2026-01-01 22:59:59", "2025-12-31 23:00"),
    ("2026-01-01 23:00:00", "2026-01-01 23:00"),
    ("2026-07-01 21:59:59", "2026-06-30 22:00"),
    ("2026-07-01 22:00:00", "2026-07-01 22:00"),
    ("2026-03-29 21:59:59", "2026-03-28 23:00"),
    ("2026-10-25 22:59:59", "2026-10-24 22:00"),
])
def test_local_midnight_in_utc(now, midnight):
    assert day_start(datetime.fromisoformat(now)) == datetime.fromisoformat(midnight)


@pytest.mark.parametrize("now, hours, zones_at_two", [
    ("2026-03-29 21:59:59", 23, []),
    ("2026-10-25 22:59:59", 25, ["CEST", "CET"]),
    ("2026-12-15 22:59:59", 24, ["CET"]),
    ("2026-12-15 23:00:00", 1, []),
])
def test_traffic_series_uses_local_hours(now, hours, zones_at_two):
    rows = Mock()
    rows.all.return_value = []
    session = Mock(execute=AsyncMock(return_value=rows))
    series = asyncio.run(_traffic_series(session, datetime.fromisoformat(now)))
    assert len(series) == hours
    assert series[0]["hour"] == "00:00"
    assert [p["zone"] for p in series if p["hour"] == "02:00"] == zones_at_two
    assert sum(p["value"] for p in series) == 0
