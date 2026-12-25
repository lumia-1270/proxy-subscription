"""Convert normalized nodes to Clash/mihomo proxies."""
from __future__ import annotations


def _truthy(v) -> bool:
    return str(v).lower() in ("1", "true", "yes", "tls")


def _transport_clash(p: dict, proxy: dict) -> None:
    net = (p.get("type") or p.get("net") or "tcp").lower()
    if net in ("ws", "websocket"):
        proxy["network"] = "ws"
        opts = {"path": p.get("path") or "/"}
        if p.get("host"):
            opts["headers"] = {"Host": p["host"]}
        proxy["ws-opts"] = opts
    elif net == "grpc":
        proxy["network"] = "grpc"
        proxy["grpc-opts"] = {"grpc-service-name": p.get("serviceName") or p.get("path") or ""}
    elif net in ("h2", "http"):
        proxy["network"] = "h2"
        proxy["h2-opts"] = {"path": p.get("path") or "/",
                            "host": [p["host"]] if p.get("host") else []}
    elif net == "httpupgrade":
        proxy["network"] = "ws"
        proxy["ws-opts"] = {"path": p.get("path") or "/",
                            "headers": {"Host": p.get("host", "")},
                            "v2ray-http-upgrade": True}


def to_clash(node: dict) -> dict | None:
    if node["extra"].get("clash"):
        proxy = dict(node["extra"]["clash"])
        proxy["name"] = node["name"]
        return proxy
    p, proto = node["params"], node["protocol"]
    proxy = {"name": node["name"], "type": proto, "server": node["server"],
             "port": node["port"], "udp": True}
    security = (p.get("security") or "").lower()
    tls = security in ("tls", "reality") or _truthy(p.get("tls"))
    sni = p.get("sni") or p.get("peer") or p.get("host") or ""
    if proto == "vless":
        if (p.get("encryption") or "none") not in ("none", ""):
            return None  # exotic encryption, mihomo support varies
        proxy.update(uuid=node["credential"], tls=tls)
        if sni:
            proxy["servername"] = sni
        if p.get("flow"):
            proxy["flow"] = p["flow"]
        if p.get("fp") in ("chrome", "firefox", "safari", "edge", "ios",
                           "android", "random", "randomized"):
            proxy["client-fingerprint"] = p["fp"]
        if security == "reality":
            proxy["reality-opts"] = {"public-key": p.get("pbk", ""),
                                     "short-id": p.get("sid", "")}
        _transport_clash(p, proxy)
    elif proto == "vmess":
        proxy.update(uuid=node["credential"], alterId=node["extra"].get("aid", 0),
                     cipher=p.get("scy") or "auto", tls=tls)
        if sni:
            proxy["servername"] = sni
        _transport_clash(p, proxy)
    elif proto == "trojan":
        proxy.update(password=node["credential"], sni=sni or node["server"])
        proxy["skip-cert-verify"] = _truthy(p.get("allowInsecure") or p.get("insecure"))
        _transport_clash(p, proxy)
    elif proto == "ss":
        proxy.update(cipher=node["extra"].get("method", ""), password=node["credential"])
        if not proxy["cipher"]:
            return None
    elif proto == "hysteria2":
        proxy.update(password=node["credential"], sni=sni or node["server"])
        proxy["skip-cert-verify"] = _truthy(p.get("insecure"))
        if p.get("obfs"):
            proxy["obfs"] = p["obfs"]
            proxy["obfs-password"] = p.get("obfs-password", "")
    elif proto == "tuic":
        uuid, _, password = node["credential"].partition(":")
        proxy.update(uuid=uuid, password=password, sni=sni or node["server"],
                     alpn=[a for a in (p.get("alpn") or "h3").split(",") if a])
        proxy["skip-cert-verify"] = _truthy(p.get("allow_insecure") or p.get("insecure"))
    else:
        return None
    return proxy


