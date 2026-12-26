import base64
import json
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from proxysub import tester
from proxysub.generators import clash_yaml, status_json, v2ray_base64
from proxysub.parsers import parse_link
from proxysub.tester import (build_config, format_name, rank_nodes,
                             select_published, tier_of, to_singbox_outbound)

UUID = "11111111-2222-3333-4444-555555555555"
LINKS = {
    "vless": f"vless://{UUID}@jp.example.com:443?security=reality"
             "&pbk=PUBKEY&sid=ab&fp=chrome&sni=www.example.com"
             "&flow=xtls-rprx-vision#JP",
    "vmess": "vmess://" + base64.b64encode(json.dumps({
        "v": "2", "ps": "VM", "add": "example.com", "port": "443",
        "id": UUID, "aid": "0", "net": "ws", "host": "cdn.example.com",
        "path": "/ws", "tls": "tls", "sni": "example.com"}).encode()).decode(),
    "ss": "ss://" + base64.b64encode(b"aes-256-gcm:secret").decode()
          + "@sg.example.com:8388#SG",
    "trojan": "trojan://pw123@de.example.com:443?sni=de.example.com#DE",
    "hysteria2": "hysteria2://pw123@nl.example.com:8443"
                 "?sni=nl.example.com&insecure=1#NL",
    "tuic": f"tuic://{UUID}:pw123@fr.example.com:443?sni=fr.example.com&alpn=h3#FR",
}


def test_outbound_conversion():
    for proto, uri in LINKS.items():
        node = parse_link(uri, "t")
        out, reason = to_singbox_outbound(node, "node-0")
        assert out and out["type"] in (proto, "shadowsocks"), (proto, reason)
        assert out["server"] == node["server"]
        assert out["server_port"] == node["port"]
    vless, _ = to_singbox_outbound(parse_link(LINKS["vless"]), "x")
    assert vless["tls"]["reality"]["public_key"] == "PUBKEY"
    assert vless["flow"] == "xtls-rprx-vision"
    vmess, _ = to_singbox_outbound(parse_link(LINKS["vmess"]), "x")
    assert vmess["transport"]["type"] == "ws"
    assert vmess["tls"]["server_name"] == "example.com"
    hy2, _ = to_singbox_outbound(parse_link(LINKS["hysteria2"]), "x")
    assert hy2["tls"]["insecure"] is True
    bad = parse_link(LINKS["ss"])
    bad["extra"]["method"] = ""
    out, reason = to_singbox_outbound(bad, "x")
    assert out is None and "cipher" in reason


def test_build_config_routing():
    entries = []
    for i, uri in enumerate(LINKS.values()):
        out, _ = to_singbox_outbound(parse_link(uri), f"node-{i}")
        entries.append((21000 + i, out))
    cfg = build_config(entries)
    assert len(cfg["inbounds"]) == len(entries)
    assert cfg["route"]["final"] == "direct"
    assert {r["outbound"] for r in cfg["route"]["rules"]} == \
        {f"node-{i}" for i in range(len(entries))}


def _node(name, country, test):
    node = parse_link(LINKS["trojan"].replace("#DE", f"#{name}"), "t")
    node["name"] = name
    node["country"] = country
    node["test"] = test
    return node


def test_tiering_ranking_names():
    fast_all = _node("A", "JP", {"general_ok": True, "youtube_ok": True,
                                 "gpt_ok": True, "mbps": 50.0, "latency_ms": 100})
    slow_all = _node("B", "US", {"general_ok": True, "youtube_ok": True,
                                 "gpt_ok": True, "mbps": 10.0, "latency_ms": 50})
    yt_only = _node("C", "DE", {"general_ok": True, "youtube_ok": True,
                                "gpt_ok": False, "mbps": 999.0, "latency_ms": 10})
    dead = _node("D", "FR", {"general_ok": False})
    assert [tier_of(n["test"]) for n in (fast_all, yt_only, dead)] == [0, 1, 3]
    ranked = rank_nodes([yt_only, dead, slow_all, fast_all])
    assert [n["name"] for n in ranked] == ["A", "B", "C", "D"]
    published = select_published([yt_only, dead, slow_all, fast_all], cap=2)
    assert [n["name"] for n in published] == [
        "01 | JP | 50.0Mbps | YT✓ GPT✓ | trojan",
        "02 | US | 10.0Mbps | YT✓ GPT✓ | trojan"]
    assert published[0]["original_name"] == "A"
    assert format_name(3, yt_only) == "03 | DE | 999.0Mbps | YT✓ GPT✗ | trojan"
    assert select_published([dead]) == []


def test_status_and_outputs_with_metrics():
    nodes = select_published([
        _node("A", "JP", {"general_ok": True, "youtube_ok": True,
                          "gpt_ok": True, "mbps": 50.0, "latency_ms": 100}),
        _node("B", "US", {"general_ok": True, "youtube_ok": True,
                          "gpt_ok": True, "mbps": 10.0, "latency_ms": 50})])
    report = json.loads(status_json(
        {"tested": True, "tested_from": "github-actions"}, nodes))
    assert report["tested"] is True
    assert report["top_nodes"][0]["mbps"] == 50.0
    assert report["published_nodes"][0]["test"]["rank"] == 1
    assert "GitHub Actions" in clash_yaml(nodes, tested=True)
    decoded = base64.b64decode(v2ray_base64(nodes)).decode()
    assert "01%20%7C%20JP" in decoded  # renamed fragment


class FakePool:
    """Stand-in for SingBoxPool: assigns ports, connects to nothing."""

    def __init__(self, binary, nodes):
        self.skipped = []
        self.ports = {id(n): 21000 + i for i, n in enumerate(nodes)}

    def close(self):
        pass


def test_test_nodes_mocked():
    nodes = [parse_link(LINKS["trojan"].replace("#DE", f"#N{i}"), "t")
             for i in range(3)]
    for n in nodes:
        n["country"] = "JP"

    def fake_probe(port, url, timeout):
        idx = port - 21000
        if url == tester.GENERAL_URL:
            return {"ok": idx < 2, "status": 204 if idx < 2 else 0,
                    "latency_ms": 100 + idx, "bytes": 0, "seconds": 0.1}
        if "youtube" in url:
            return {"ok": True, "status": 204, "latency_ms": 120,
                    "bytes": 0, "seconds": 0.12}
        if url == tester.GPT_URL:
            return {"ok": True, "status": 403 if idx == 1 else 200,
                    "latency_ms": 130, "bytes": 0, "seconds": 0.13}
        if url == tester.GPT_API_URL:
            return {"ok": True, "status": 401, "latency_ms": 110,
                    "bytes": 0, "seconds": 0.11}
        # speed: node 0 downloads 5MB in 1s (40Mbps), node 1 in 2s (20Mbps)
        secs = 1.0 if idx == 0 else 2.0
        return {"ok": True, "status": 200, "latency_ms": 1000,
                "bytes": 5_000_000, "seconds": secs}

    with patch.object(tester, "SingBoxPool", FakePool):
        stats = tester.test_nodes(nodes, "sing-box", probe=fake_probe)
    assert stats["stage1_general_ok"] == 2
    assert stats["stage2_both_ok"] == 2  # 403 chatgpt + 401 api = reachable
    assert nodes[1]["test"]["gpt_cloudflare_flagged"] is False
    assert nodes[0]["test"]["mbps"] == 40.0
    assert nodes[1]["test"]["mbps"] == 20.0
    published = select_published(nodes)
    assert published[0]["name"].startswith("01 | JP | 40.0Mbps")
