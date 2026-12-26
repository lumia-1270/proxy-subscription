"""Generate Clash YAML, V2Ray base64 subscription, and status report."""
from __future__ import annotations

import base64
import json
from collections import Counter

from .convert import to_clash

HEADER = """# proxy-subscription — public nodes aggregated from upstream sources.
# Nodes are NOT individually tested; upstream projects do their own
# filtering. Use the AUTO url-test group so your client measures and
# picks a working node. Public proxies are untrusted: never use them
# for banking, logins, or sensitive traffic.
"""
HEADER_TESTED = """# proxy-subscription — public nodes aggregated from upstream sources,
# then tested in GitHub Actions (general HTTPS, YouTube, GPT) and ranked
# by measured download speed. Tests run from GitHub runners (mostly
# US/EU), so results may differ on your local network; the AUTO
# url-test group still lets your client pick locally. Public proxies
# are untrusted: never use them for banking, logins, or sensitive
# traffic.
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


def clash_yaml(nodes: list[dict], tested: bool = False) -> str:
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
    header = HEADER_TESTED if tested else HEADER
    return header + yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)


def v2ray_base64(nodes: list[dict]) -> str:
    from urllib.parse import quote
    links = []
    for n in nodes:
        if not n.get("raw"):
            continue
        raw = n["raw"]
        if n.get("test") and not raw.startswith("vmess://"):
            raw = raw.split("#", 1)[0] + "#" + quote(n["name"])
        links.append(raw)
    if not links:
        return ""
    return base64.b64encode("\n".join(links).encode()).decode() + "\n"


def status_json(meta: dict, nodes: list[dict]) -> str:
    report = dict(meta)
    published = []
    for n in nodes:
        entry = {"name": n["name"], "protocol": n["protocol"],
                 "country": n.get("country", ""), "source": n["source"]}
        if n.get("original_name"):
            entry["original_name"] = n["original_name"]
        if n.get("test"):
            entry["test"] = n["test"]
        published.append(entry)
    report["published_nodes"] = published
    tested = [n for n in nodes if (n.get("test") or {}).get("mbps")]
    if tested:
        report["top_nodes"] = [
            {"rank": n["test"].get("rank"), "name": n["name"],
             "country": n.get("country", ""), "protocol": n["protocol"],
             "mbps": n["test"]["mbps"],
             "latency_ms": n["test"].get("latency_ms"),
             "youtube_ok": n["test"].get("youtube_ok"),
             "gpt_ok": n["test"].get("gpt_ok")}
            for n in tested[:10]]
    return json.dumps(report, ensure_ascii=False, indent=2) + "\n"

