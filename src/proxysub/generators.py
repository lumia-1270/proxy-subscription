"""Generate Clash YAML, V2Ray base64 subscription, and status report."""
from __future__ import annotations

import base64
import json
from collections import Counter

from .convert import to_clash

HEADER = """# proxy-subscription — public nodes aggregated from upstream sources.
# Nodes are NOT individually tested from the maintainer machine; upstream
# projects do their own filtering. Use the AUTO url-test group so your
# client measures and picks a working node. Public proxies are
# untrusted: never use them for banking, logins, or sensitive traffic.
"""


def unique_names(nodes: list[dict]) -> list[dict]:
    seen = Counter()
    out = []
    for node in nodes:
        node = dict(node)
        base = node["name"] or f"{node['protocol']}-{node['server']}"
        seen[base] += 1
        if seen[base] > 1:
            node["name"] = f"{base} #{seen[base]}"
        out.append(node)
    return out


def clash_yaml(nodes: list[dict]) -> str:
    import yaml

    proxies, names = [], []
    for node in nodes:
        proxy = to_clash(node)
        if proxy:
            proxies.append(proxy)
            names.append(proxy["name"])
    if not proxies:
        return ""
    countries = {}
    for node, proxy in zip([n for n in nodes if to_clash(n)], proxies):
        if node.get("country"):
            countries.setdefault(node["country"], []).append(proxy["name"])
    groups = [
        {"name": "AUTO", "type": "url-test", "proxies": names,
         "url": "https://www.gstatic.com/generate_204", "interval": 300,
         "tolerance": 50},
        {"name": "FALLBACK", "type": "fallback", "proxies": names,
         "url": "https://www.gstatic.com/generate_204", "interval": 300},
        {"name": "SELECT", "type": "select",
         "proxies": ["AUTO", "FALLBACK"] + names},
    ]
    for code in sorted(countries):
        groups.append({"name": f"REGION-{code}", "type": "url-test",
                       "proxies": countries[code],
                       "url": "https://www.gstatic.com/generate_204",
                       "interval": 300})
    doc = {"mixed-port": 7890, "allow-lan": False, "mode": "rule",
           "log-level": "info", "ipv6": True,
           "proxies": proxies, "proxy-groups": groups,
           "rules": ["MATCH,SELECT"]}
    return HEADER + yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)


def v2ray_base64(nodes: list[dict]) -> str:
    links = [n["raw"] for n in nodes if n.get("raw")]
    if not links:
        return ""
    return base64.b64encode("\n".join(links).encode()).decode() + "\n"


def status_json(meta: dict, nodes: list[dict]) -> str:
    report = dict(meta)
    report["published_nodes"] = [
        {"name": n["name"], "protocol": n["protocol"],
         "country": n.get("country", ""), "source": n["source"]}
        for i, n in enumerate(nodes)]
    return json.dumps(report, ensure_ascii=False, indent=2) + "\n"

