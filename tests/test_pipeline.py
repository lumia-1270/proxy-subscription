import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from proxysub.convert import to_clash
from proxysub.filters import basic_ok
from proxysub.generators import clash_yaml, unique_names, v2ray_base64
from proxysub.parsers import dedupe, parse_feed, parse_link

VMESS = "vmess://" + base64.b64encode(json.dumps({
    "v": "2", "ps": "🇯🇵 Japan 01", "add": "example.com", "port": "443",
    "id": "11111111-2222-3333-4444-555555555555", "aid": "0", "net": "ws",
    "host": "cdn.example.com", "path": "/ws", "tls": "tls",
    "sni": "example.com"}).encode()).decode()
VLESS = ("vless://11111111-2222-3333-4444-555555555555@jp.example.com:443"
         "?security=reality&pbk=PUBKEY&sid=ab&fp=chrome&sni=www.example.com"
         "&flow=xtls-rprx-vision#JP%20Tokyo")
SS = "ss://" + base64.b64encode(b"aes-256-gcm:secret").decode() + "@sg.example.com:8388#SG"
TROJAN = "trojan://pw123@de.example.com:443?sni=de.example.com#DE"
HY2 = "hysteria2://pw123@nl.example.com:8443?sni=nl.example.com&insecure=1#NL"


def test_parse_links():
    for uri, proto in [(VMESS, "vmess"), (VLESS, "vless"), (SS, "ss"),
                       (TROJAN, "trojan"), (HY2, "hysteria2")]:
        node = parse_link(uri, "test")
        assert node and node["protocol"] == proto, uri
        assert node["server"] and node["port"] and node["credential"]
    assert parse_link(VMESS)["country"] == "JP"
    assert parse_link("http://example.com") is None
    assert parse_link("garbage") is None


def test_parse_feeds():
    plain = "\n".join([VLESS, SS, "not-a-link"])
    assert len(parse_feed(plain, "plain-links", "t")) == 2
    encoded = base64.b64encode(plain.encode()).decode()
    assert len(parse_feed(encoded, "base64-links", "t")) == 2
    clash = ("proxies:\n  - name: JP One\n    type: trojan\n"
             "    server: jp.example.com\n    port: 443\n    password: pw\n")
    nodes = parse_feed(clash, "clash-yaml", "t")
    assert len(nodes) == 1 and nodes[0]["protocol"] == "trojan"


def test_security_filter():
    bad = [parse_link("vless://u@127.0.0.1:443#x"),
           parse_link("vless://u@192.168.1.1:443#x"),
           parse_link("vless://u@10.0.0.5:443#x"),
           parse_link("vless://u@localhost:443#x"),
           parse_link("vless://u@host.local:443#x"),
           parse_link("vless://u@example.com:99999#x")]
    good = parse_link(VLESS)
    assert all(not basic_ok(n) for n in bad if n)
    assert basic_ok(good)
    kept = [n for n in bad if n and basic_ok(n)] + [good]
    assert kept == [good]


def test_dedupe_semantic():
    a = parse_link(VLESS.replace("JP%20Tokyo", "NameA"))
    b = parse_link(VLESS.replace("JP%20Tokyo", "NameB"))
    assert len(dedupe([a, b])) == 1


def test_converters_and_generators():
    nodes = unique_names([parse_link(u, "t") for u in (VMESS, VLESS, SS, TROJAN, HY2)])
    for node in nodes:
        assert to_clash(node), node
    import yaml
    doc = yaml.safe_load(clash_yaml(nodes))
    assert len(doc["proxies"]) == 5
    group_names = [g["name"] for g in doc["proxy-groups"]]
    assert "AUTO" in group_names and "SELECT" in group_names
    decoded = base64.b64decode(v2ray_base64(nodes)).decode()
    assert decoded.count("://") == 5


def test_empty_generation():
    assert clash_yaml([]) == ""
    assert v2ray_base64([]) == ""
