"""Parse share links and Clash YAML into normalized node dicts.

Node dict: protocol, name, server, port, credential, params (query dict),
extra (vmess json / ss cipher etc.), raw (original URI or ''), source.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from urllib.parse import parse_qsl, unquote, urlsplit

SUPPORTED = {"vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic"}
COUNTRY_HINTS = [
    ("JP", ["🇯🇵", "japan", "tokyo", "osaka", "日本", "[jp]", " jp ", "-jp"]),
    ("SG", ["🇸🇬", "singapore", "新加坡", "[sg]"]),
    ("HK", ["🇭🇰", "hong kong", "hongkong", "香港", "[hk]"]),
    ("TW", ["🇹🇼", "taiwan", "台湾", "台灣", "[tw]"]),
    ("US", ["🇺🇸", "united states", "america", "[us]"]),
    ("KR", ["🇰🇷", "korea", "韩国", "[kr]"]),
    ("DE", ["🇩🇪", "germany", "德国", "[de]"]),
    ("NL", ["🇳🇱", "netherlands", "荷兰", "[nl]"]),
    ("GB", ["🇬🇧", "united kingdom", "london", "[gb]", "[uk]"]),
    ("FR", ["🇫🇷", "france", "法国", "[fr]"]),
]


def b64decode_loose(text: str) -> bytes:
    text = text.strip().replace("-", "+").replace("_", "/")
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text, validate=False)


def guess_country(name: str) -> str:
    low = f" {name.lower()} "
    for code, hints in COUNTRY_HINTS:
        if any(h in low for h in hints):
            return code
    m = re.search(r"\b(JP|SG|HK|TW|US|KR|DE|NL|GB|FR|CA|AU)\b", name)
    return m.group(1) if m else ""


def _node(protocol, name, server, port, credential, params, extra, raw, source):
    name = (name or f"{protocol}-{server}").strip()[:80]
    return {
        "protocol": "hysteria2" if protocol == "hy2" else protocol,
        "name": name, "server": (server or "").strip(), "port": int(port or 0),
        "credential": credential or "", "params": params or {},
        "extra": extra or {}, "raw": raw, "source": source,
        "country": guess_country(name),
    }


def parse_link(uri: str, source: str = "") -> dict | None:
    uri = uri.strip()
    if not uri or "://" not in uri:
        return None
    scheme = uri.split("://", 1)[0].lower()
    if scheme not in SUPPORTED:
        return None
    try:
        if scheme == "vmess":
            payload = uri[len("vmess://"):].split("#", 1)[0]
            data = json.loads(b64decode_loose(payload).decode("utf-8", "ignore"))
            params = {k: str(data.get(k, "")) for k in
                      ("net", "type", "host", "path", "tls", "sni", "alpn", "fp", "scy")}
            return _node("vmess", data.get("ps", ""), data.get("add", ""),
                         data.get("port", 0), data.get("id", ""), params,
                         {"aid": int(data.get("aid") or 0)}, uri, source)
        if scheme == "ss":
            return _parse_ss(uri, source)
        parts = urlsplit(uri)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        credential = unquote(parts.username or "")
        if parts.password:
            credential = f"{credential}:{unquote(parts.password)}"
        return _node(scheme, unquote(parts.fragment), parts.hostname or "",
                     parts.port or 0, credential, params, {}, uri, source)
    except (ValueError, binascii.Error, json.JSONDecodeError, UnicodeDecodeError):
        return None


def _parse_ss(uri: str, source: str) -> dict | None:
    body, _, frag = uri[len("ss://"):].partition("#")
    name = unquote(frag)
    body = body.split("?", 1)[0].rstrip("/")
    if "@" in body:  # SIP002: base64(method:password)@host:port
        userinfo, _, hostport = body.rpartition("@")
        try:
            decoded = b64decode_loose(unquote(userinfo)).decode("utf-8", "ignore")
        except binascii.Error:
            decoded = unquote(userinfo)
        method, _, password = decoded.partition(":")
        host, _, port = hostport.rpartition(":")
        host = host.strip("[]")
    else:  # legacy: base64(method:password@host:port)
        decoded = b64decode_loose(body).decode("utf-8", "ignore")
        cred, _, hostport = decoded.rpartition("@")
        method, _, password = cred.partition(":")
        host, _, port = hostport.rpartition(":")
        host = host.strip("[]")
    if not method or not password:
        return None
    return _node("ss", name, host, int(port or 0), password, {},
                 {"method": method}, uri, source)


def parse_feed(text: str, fmt: str, source: str) -> list[dict]:
    """fmt: base64-links | plain-links | clash-yaml (auto-detected fallback)."""
    text = text.strip()
    if fmt == "base64-links" or (fmt == "auto" and "://" not in text[:200]):
        try:
            text = b64decode_loose(text).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            return []
    if fmt == "clash-yaml":
        return parse_clash_yaml(text, source)
    nodes = []
    for line in text.splitlines():
        node = parse_link(line, source)
        if node:
            nodes.append(node)
    return nodes


def parse_clash_yaml(text: str, source: str) -> list[dict]:
    try:
        import yaml
    except ImportError:
        return []
    try:
        doc = yaml.safe_load(text) or {}
    except Exception:
        return []
    nodes = []
    for proxy in doc.get("proxies") or []:
        if not isinstance(proxy, dict):
            continue
        proto = str(proxy.get("type", "")).lower()
        proto = {"hysteria2": "hysteria2"}.get(proto, proto)
        if proto not in SUPPORTED:
            continue
        cred = str(proxy.get("uuid") or proxy.get("password") or "")
        node = _node(proto, str(proxy.get("name", "")), str(proxy.get("server", "")),
                     proxy.get("port", 0), cred, {}, {"clash": proxy}, "", source)
        nodes.append(node)
    return nodes


def semantic_key(node: dict) -> tuple:
    p = node["params"]
    keep = tuple(sorted((k, v) for k, v in p.items()
                        if k not in ("remarks", "name")))
    return (node["protocol"], node["server"].lower(), node["port"],
            node["credential"], keep,
            node["extra"].get("method", ""))


def dedupe(nodes: list[dict]) -> list[dict]:
    seen, out = set(), []
    for node in nodes:
        key = semantic_key(node)
        if key in seen:
            continue
        seen.add(key)
        out.append(node)
    return out
