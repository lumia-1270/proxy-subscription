"""Security filtering for untrusted upstream node configs."""
from __future__ import annotations

import ipaddress
import re

HOST_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9_-]+\.)*[a-zA-Z0-9_-]+$")
BAD_SUFFIXES = (".local", ".internal", ".lan", ".home", ".corp")


def ip_is_public(text: str) -> bool | None:
    """True/False if text is an IP, None if it is a hostname."""
    try:
        ip = ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None
    return ip.is_global and not (
        ip.is_private or ip.is_loopback or ip.is_reserved
        or ip.is_link_local or ip.is_multicast or ip.is_unspecified)


def basic_ok(node: dict) -> bool:
    server, port = node["server"], node["port"]
    if not (1 <= port <= 65535) or not node["credential"]:
        return False
    public = ip_is_public(server)
    if public is not None:
        return public
    host = server.lower()
    if host in ("localhost",) or host.endswith(BAD_SUFFIXES):
        return False
    return bool(HOST_RE.match(host)) and "." in host


