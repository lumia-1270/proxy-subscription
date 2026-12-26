"""Real node testing, designed to run in GitHub Actions (not locally).

Batches candidates into sing-box processes (one local mixed inbound per
node, routed to that node's outbound), then probes through each proxy
with curl over SOCKS5:

  stage 1  general HTTPS  https://www.gstatic.com/generate_204
  stage 2  YouTube        https://www.youtube.com/generate_204
           GPT            https://chatgpt.com/ (403 = Cloudflare-flagged)
                          https://api.openai.com/v1/models (401 = reachable)
  stage 3  speed          download fixed payload, compute Mbps

Ranking is tier-first (pass general+YT+GPT > general+YT > general),
then measured speed descending, then latency. Pure helpers
(to_singbox_outbound, tier_of, rank_nodes, format_name) are unit-tested
with fixtures; the network runner is injectable for mocking.
"""
from __future__ import annotations

import json
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

GENERAL_URL = "https://www.gstatic.com/generate_204"
YOUTUBE_URL = "https://www.youtube.com/generate_204"
YOUTUBE_FALLBACK = "https://www.youtube.com/"
GPT_URL = "https://chatgpt.com/"
GPT_API_URL = "https://api.openai.com/v1/models"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=5000000"

BATCH_SIZE = 50
BASE_PORT = 21000
PROBE_TIMEOUT = 6
SPEED_TIMEOUT = 12
PROBE_CONCURRENCY = 30
SPEED_CONCURRENCY = 8
MIN_SPEED_POOL = 30


def _truthy(v) -> bool:
    return str(v).lower() in ("1", "true", "yes", "tls")


def _tls_block(node: dict, *, always: bool = False) -> dict | None:
    p = node["params"]
    clash = node["extra"].get("clash") or {}
    security = (p.get("security") or "").lower()
    enabled = always or security in ("tls", "reality") or _truthy(p.get("tls")) \
        or bool(clash.get("tls"))
    if not enabled:
        return None
    sni = (p.get("sni") or p.get("peer") or clash.get("servername")
           or clash.get("sni") or p.get("host") or node["server"])
    tls: dict = {"enabled": True, "server_name": sni}
    if _truthy(p.get("allowInsecure") or p.get("insecure")
               or p.get("allow_insecure")) or clash.get("skip-cert-verify"):
        tls["insecure"] = True
    alpn = p.get("alpn") or (",".join(clash.get("alpn") or []))
    if alpn:
        tls["alpn"] = [a for a in alpn.split(",") if a]
    fp = p.get("fp") or clash.get("client-fingerprint")
    if fp in ("chrome", "firefox", "safari", "edge", "ios", "android",
              "random", "randomized"):
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    if security == "reality" or clash.get("reality-opts"):
        opts = clash.get("reality-opts") or {}
        tls["reality"] = {
            "enabled": True,
            "public_key": p.get("pbk") or opts.get("public-key", ""),
            "short_id": p.get("sid") or opts.get("short-id", ""),
        }
        tls.setdefault("utls", {"enabled": True, "fingerprint": fp or "chrome"})
    return tls


def _transport_block(node: dict) -> dict | None:
    p = node["params"]
    clash = node["extra"].get("clash") or {}
    net = (p.get("type") or p.get("net") or clash.get("network")
           or "tcp").lower()
    if net in ("ws", "websocket"):
        opts = clash.get("ws-opts") or {}
        transport: dict = {"type": "ws",
                           "path": p.get("path") or opts.get("path") or "/"}
        host = p.get("host") or (opts.get("headers") or {}).get("Host")
        if host:
            transport["headers"] = {"Host": host}
        return transport
    if net == "grpc":
        opts = clash.get("grpc-opts") or {}
        return {"type": "grpc",
                "service_name": (p.get("serviceName") or p.get("path")
                                 or opts.get("grpc-service-name") or "")}
    if net in ("h2", "http"):
        opts = clash.get("h2-opts") or {}
        transport = {"type": "http",
                     "path": p.get("path") or opts.get("path") or "/"}
        host = p.get("host") or (opts.get("host") or [None])[0]
        if host:
            transport["host"] = [host]
        return transport
    if net == "httpupgrade":
        return {"type": "httpupgrade", "path": p.get("path") or "/",
                "host": p.get("host") or ""}
    return None


def to_singbox_outbound(node: dict, tag: str) -> tuple[dict | None, str]:
    """Convert a normalized node to a sing-box outbound. (None, reason) if
    unsupported."""
    proto, p = node["protocol"], node["params"]
    clash = node["extra"].get("clash") or {}
    base = {"tag": tag, "server": node["server"], "server_port": node["port"]}
    if proto == "ss":
        method = node["extra"].get("method") or clash.get("cipher", "")
        if not method:
            return None, "ss: missing cipher"
        if clash.get("plugin"):
            return None, "ss: plugin unsupported"
        return {**base, "type": "shadowsocks", "method": method,
                "password": node["credential"]}, ""
    if proto in ("vless", "vmess"):
        if proto == "vless" and (p.get("encryption") or "none") not in ("none", ""):
            return None, "vless: exotic encryption"
        out = {**base, "type": proto, "uuid": node["credential"]}
        if proto == "vless" and (p.get("flow") or clash.get("flow")):
            out["flow"] = p.get("flow") or clash["flow"]
        if proto == "vmess":
            out["alter_id"] = int(node["extra"].get("aid")
                                  or clash.get("alterId") or 0)
            out["security"] = p.get("scy") or clash.get("cipher") or "auto"
        tls = _tls_block(node)
        if tls:
            out["tls"] = tls
        transport = _transport_block(node)
        if transport:
            out["transport"] = transport
        return out, ""
    if proto == "trojan":
        out = {**base, "type": "trojan", "password": node["credential"],
               "tls": _tls_block(node, always=True)}
        transport = _transport_block(node)
        if transport:
            out["transport"] = transport
        return out, ""
    if proto == "hysteria2":
        out = {**base, "type": "hysteria2", "password": node["credential"],
               "tls": _tls_block(node, always=True)}
        obfs = p.get("obfs") or clash.get("obfs")
        if obfs:
            out["obfs"] = {"type": obfs,
                           "password": (p.get("obfs-password")
                                        or clash.get("obfs-password", ""))}
        return out, ""
    if proto == "tuic":
        uuid, _, password = node["credential"].partition(":")
        if not uuid:
            uuid = str(clash.get("uuid") or "")
            password = str(clash.get("password") or "")
        if not uuid:
            return None, "tuic: missing uuid"
        tls = _tls_block(node, always=True)
        tls.setdefault("alpn", ["h3"])
        return {**base, "type": "tuic", "uuid": uuid, "password": password,
                "congestion_control": (p.get("congestion_control")
                                       or p.get("congestion-controller")
                                       or "bbr"),
                "tls": tls}, ""
    return None, f"unsupported protocol {proto}"


def build_config(entries: list[tuple[int, dict]]) -> dict:
    """entries: (local_port, outbound). One mixed inbound per outbound."""
    inbounds, outbounds, rules = [], [{"type": "direct", "tag": "direct"}], []
    for port, outbound in entries:
        in_tag = f"in-{port}"
        inbounds.append({"type": "mixed", "tag": in_tag,
                         "listen": "127.0.0.1", "listen_port": port})
        outbounds.append(outbound)
        rules.append({"inbound": [in_tag], "outbound": outbound["tag"]})
    return {"log": {"level": "error"}, "inbounds": inbounds,
            "outbounds": outbounds,
            "route": {"rules": rules, "final": "direct"}}


# ---------------------------------------------------------------- probing

def curl_probe(port: int, url: str, timeout: int) -> dict:
    """HTTPS GET through socks5://127.0.0.1:port via curl. Never raises."""
    cmd = ["curl", "-s", "-o", "/dev/null",
           "-w", "%{http_code} %{time_total} %{size_download}",
           "--socks5-hostname", f"127.0.0.1:{port}",
           "--max-time", str(timeout), "-A", "Mozilla/5.0", url]
    started = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout + 5)
        parts = proc.stdout.strip().split()
        code = int(parts[0]) if parts else 0
        elapsed = float(parts[1]) if len(parts) > 1 else time.monotonic() - started
        size = int(float(parts[2])) if len(parts) > 2 else 0
        return {"ok": code > 0, "status": code,
                "latency_ms": round(elapsed * 1000), "bytes": size,
                "seconds": round(elapsed, 3)}
    except Exception as exc:  # timeout / curl missing / bad output
        return {"ok": False, "status": 0, "latency_ms": None, "bytes": 0,
                "seconds": round(time.monotonic() - started, 3),
                "error": str(exc)[:120]}


def _parallel(items, fn, workers):
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(fn, items))


def _wait_port(port: int, deadline: float = 10.0) -> bool:
    end = time.monotonic() + deadline
    while time.monotonic() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


class SingBoxPool:
    """Runs batched sing-box processes; drops outbounds that fail
    `sing-box check` (bisecting batches) instead of dying on one bad node."""

    def __init__(self, binary: str, nodes: list[dict]):
        self.binary = binary
        self.procs: list[subprocess.Popen] = []
        self.tmp = tempfile.TemporaryDirectory(prefix="proxysub-test-")
        self.ports: dict[int, int] = {}   # id(node) -> local port
        self.skipped: list[dict] = []
        entries = []
        for i, node in enumerate(nodes):
            outbound, reason = to_singbox_outbound(node, f"node-{i}")
            if outbound is None:
                self.skipped.append({"name": node["name"], "reason": reason})
                node["test"] = {"skipped": reason}
            else:
                entries.append((node, outbound))
        port = BASE_PORT
        for start in range(0, len(entries), BATCH_SIZE):
            batch = entries[start:start + BATCH_SIZE]
            good = self._valid_entries(batch)
            if not good:
                continue
            with_ports = []
            for node, outbound in good:
                with_ports.append((port, outbound))
                self.ports[id(node)] = port
                port += 1
            cfg = Path(self.tmp.name) / f"batch-{start}.json"
            cfg.write_text(json.dumps(build_config(with_ports)))
            proc = subprocess.Popen(
                [binary, "run", "-c", str(cfg)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.procs.append(proc)
        ready = [p for p in self.ports.values() if _wait_port(p)]
        print(f"sing-box: {len(self.procs)} processes, "
              f"{len(ready)}/{len(self.ports)} inbounds ready, "
              f"{len(self.skipped)} skipped")

    def _check(self, batch: list[tuple[dict, dict]]) -> bool:
        entries = [(BASE_PORT + i, out) for i, (_, out) in enumerate(batch)]
        cfg = Path(self.tmp.name) / "check.json"
        cfg.write_text(json.dumps(build_config(entries)))
        proc = subprocess.run([self.binary, "check", "-c", str(cfg)],
                              capture_output=True, text=True, timeout=30)
        return proc.returncode == 0

    def _valid_entries(self, batch):
        if not batch:
            return []
        if self._check(batch):
            return batch
        if len(batch) == 1:
            node = batch[0][0]
            node["test"] = {"skipped": "sing-box check failed"}
            self.skipped.append({"name": node["name"],
                                 "reason": "sing-box check failed"})
            return []
        mid = len(batch) // 2
        return self._valid_entries(batch[:mid]) + self._valid_entries(batch[mid:])

    def close(self):
        for proc in self.procs:
            proc.terminate()
        for proc in self.procs:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        self.tmp.cleanup()


# ---------------------------------------------------------------- ranking

def tier_of(test: dict) -> int:
    """0 = general+YT+GPT, 1 = general+YT, 2 = general only, 3 = failed."""
    if not test.get("general_ok"):
        return 3
    if test.get("youtube_ok") and test.get("gpt_ok"):
        return 0
    if test.get("youtube_ok"):
        return 1
    return 2


def rank_nodes(nodes: list[dict]) -> list[dict]:
    def key(node):
        t = node.get("test") or {}
        return (tier_of(t), -(t.get("mbps") or 0),
                t.get("latency_ms") if t.get("latency_ms") is not None else 10**9)
    return sorted(nodes, key=key)


def format_name(rank: int, node: dict) -> str:
    t = node.get("test") or {}
    country = node.get("country") or "XX"
    speed = f"{t['mbps']:.1f}Mbps" if t.get("mbps") else "untested-speed"
    yt = "YT✓" if t.get("youtube_ok") else "YT✗"
    gpt = "GPT✓" if t.get("gpt_ok") else "GPT✗"
    return f"{rank:02d} | {country} | {speed} | {yt} {gpt} | {node['protocol']}"


def test_nodes(nodes: list[dict], binary: str, probe=curl_probe) -> dict:
    """Run all stages in-place (node['test']); return stage statistics."""
    pool = SingBoxPool(binary, nodes)
    stats = {"candidates": len(nodes), "skipped": len(pool.skipped),
             "skipped_reasons": pool.skipped[:20]}
    try:
        live = [n for n in nodes if id(n) in pool.ports]
        # Stage 1: general probe
        results = _parallel(
            live, lambda n: probe(pool.ports[id(n)], GENERAL_URL,
                                  PROBE_TIMEOUT), PROBE_CONCURRENCY)
        for node, res in zip(live, results):
            node["test"] = {"general_ok": bool(res["ok"] and res["status"] in (200, 204)),
                            "general_status": res["status"],
                            "latency_ms": res["latency_ms"]}
        survivors = [n for n in live if n["test"]["general_ok"]]
        stats["stage1_general_ok"] = len(survivors)
        print(f"stage1 general: {len(survivors)}/{len(live)} ok")
        if not survivors:
            return stats
        # Stage 2: YouTube + GPT
        def stage2(node):
            port = pool.ports[id(node)]
            yt = probe(port, YOUTUBE_URL, PROBE_TIMEOUT)
            if not (yt["ok"] and yt["status"] in (200, 204, 301, 302)):
                yt = probe(port, YOUTUBE_FALLBACK, PROBE_TIMEOUT)
            gpt = probe(port, GPT_URL, PROBE_TIMEOUT)
            gpt_ok = bool(gpt["ok"] and gpt["status"] in (200, 301, 302, 307, 308))
            gpt_flagged = bool(gpt["ok"] and gpt["status"] == 403)
            api = probe(port, GPT_API_URL, PROBE_TIMEOUT)
            api_ok = bool(api["ok"] and api["status"] in (200, 401))
            return {"youtube_ok": bool(yt["ok"] and yt["status"] in (200, 204, 301, 302)),
                    "youtube_status": yt["status"],
                    "youtube_latency_ms": yt["latency_ms"],
                    "gpt_ok": gpt_ok or api_ok,
                    "gpt_status": gpt["status"], "gpt_api_status": api["status"],
                    "gpt_cloudflare_flagged": gpt_flagged and not api_ok}
        for node, res in zip(survivors,
                             _parallel(survivors, stage2, PROBE_CONCURRENCY)):
            node["test"].update(res)
        stats["stage2_youtube_ok"] = sum(n["test"]["youtube_ok"] for n in survivors)
        stats["stage2_gpt_ok"] = sum(n["test"]["gpt_ok"] for n in survivors)
        stats["stage2_both_ok"] = sum(tier_of(n["test"]) == 0 for n in survivors)
        print(f"stage2 youtube={stats['stage2_youtube_ok']} "
              f"gpt={stats['stage2_gpt_ok']} both={stats['stage2_both_ok']}")
        # Stage 3: speed, expanding tiers if the top pool is too small
        ranked = rank_nodes(survivors)
        pool_nodes = [n for n in ranked if tier_of(n["test"]) == 0]
        for tier in (1, 2):
            if len(pool_nodes) >= MIN_SPEED_POOL:
                break
            pool_nodes += [n for n in ranked if tier_of(n["test"]) == tier]
        stats["stage3_speed_tested"] = len(pool_nodes)

        def stage3(node):
            res = probe(pool.ports[id(node)], SPEED_URL, SPEED_TIMEOUT)
            mbps = None
            if res["ok"] and res["bytes"] > 0 and res["seconds"] > 0:
                mbps = round(res["bytes"] * 8 / res["seconds"] / 1e6, 2)
            return {"mbps": mbps, "speed_bytes": res["bytes"],
                    "speed_seconds": res["seconds"]}
        for node, res in zip(pool_nodes,
                             _parallel(pool_nodes, stage3, SPEED_CONCURRENCY)):
            node["test"].update(res)
        stats["stage3_speed_ok"] = sum(1 for n in pool_nodes
                                       if n["test"].get("mbps"))
        print(f"stage3 speed: {stats['stage3_speed_ok']}/{len(pool_nodes)} measured")
        return stats
    finally:
        pool.close()


def select_published(nodes: list[dict], cap: int = 300) -> list[dict]:
    """Ranked, renamed nodes that at least passed the general probe."""
    alive = [n for n in nodes if (n.get("test") or {}).get("general_ok")]
    ranked = rank_nodes(alive)[:cap]
    out = []
    for i, node in enumerate(ranked, 1):
        node = dict(node)
        node["original_name"] = node["name"]
        node["name"] = format_name(i, node)
        node["test"] = {**node["test"], "rank": i, "tier": tier_of(node["test"])}
        out.append(node)
    return out
