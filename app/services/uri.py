"""Адрес узла в URI подписки."""

from ipaddress import IPv6Address


def uri_host(address: str) -> str:
    try:
        IPv6Address(address)
    except ValueError:
        return address
    return f"[{address}]"
