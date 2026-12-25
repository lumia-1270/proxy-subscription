#!/usr/bin/env python3
"""Fetch public proxy subscriptions, aggregate, publish. No node testing.

Pipeline: fetch upstream feeds -> parse -> structural security filter
(literal IP/hostname patterns only; never connects to node servers, no
DNS resolution of node hosts) -> dedupe -> select up to --limit nodes
(round-robin across sources, Japan-labelled first within each source)
-> generate dist/clash.yaml, dist/clash-jp.yaml, dist/v2ray.txt,
dist/status.json. The Clash profile ships url-test groups so the
client measures and picks nodes itself. Outputs are only replaced when
non-empty (last-known-good is preserved).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from proxysub.convert import to_clash                    # noqa: E402
from proxysub.filters import basic_ok                    # noqa: E402
from proxysub.generators import (clash_yaml, status_json,  # noqa: E402
                                 unique_names, v2ray_base64)
from proxysub.parsers import dedupe, parse_feed          # noqa: E402

MAX_FEED_BYTES = 8 * 1024 * 1024


def fetch(url: str, timeout: int = 30, attempts: int = 3) -> str:
    last = None
    for attempt in range(attempts):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "proxy-subscription/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(MAX_FEED_BYTES + 1)
            if len(data) > MAX_FEED_BYTES:
                raise ValueError(f"feed exceeds {MAX_FEED_BYTES} bytes: {url}")
            return data.decode("utf-8", "ignore")
        except Exception as exc:
            last = exc
            if attempt + 1 < attempts:
                time.sleep(2 * (attempt + 1))
    raise last


def select_nodes(by_source: dict[str, list[dict]], limit: int) -> list[dict]:
    """Round-robin across sources for diversity; JP-labelled first."""
    queues = {sid: sorted(nodes, key=lambda n: n.get("country") != "JP")
              for sid, nodes in by_source.items()}
    selected, idx = [], 0
    while len(selected) < limit:
        progressed = False
        for sid in queues:
            if idx < len(queues[sid]) and len(selected) < limit:
                selected.append(queues[sid][idx])
                progressed = True
        if not progressed:
            break
        idx += 1
    return selected


def write_if_nonempty(path: Path, content: str) -> bool:
    if not content.strip():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", default=str(ROOT / "config" / "sources.json"))
    ap.add_argument("--dist", default=str(ROOT / "dist"))
    ap.add_argument("--limit", type=int, default=300,
                    help="max published nodes (default 300)")
    ap.add_argument("--publish", action="store_true",
                    help="after generating, commit+push dist/ via scripts/publish.sh")
    args = ap.parse_args()
    started = time.monotonic()

    config = json.loads(Path(args.config).read_text())
    stats = {"generated_at": datetime.now(timezone.utc).isoformat(),
             "tested": False,
             "note": ("Nodes aggregated from upstream public sources and "
                      "NOT individually tested from this machine. "
                      "Use the Clash url-test group to measure locally."),
             "sources": {}, "limit": args.limit}
    by_source: dict[str, list[dict]] = {}
    for source in config["sources"]:
        sid = source["id"]
        try:
            text = fetch(source["url"])
            nodes = parse_feed(text, source.get("format", "auto"), sid)
            stats["sources"][sid] = {"repo": source.get("repo"),
                                     "url": source["url"],
                                     "fetched_bytes": len(text),
                                     "parsed": len(nodes), "ok": True}
        except Exception as exc:  # one bad source must not kill the run
            nodes = []
            stats["sources"][sid] = {"repo": source.get("repo"),
                                     "url": source["url"], "ok": False,
                                     "error": str(exc)[:200], "parsed": 0}
        by_source[sid] = nodes
        print(f"source {sid}: ok={stats['sources'][sid]['ok']} "
              f"parsed={stats['sources'][sid]['parsed']}")
    if not any(s["ok"] for s in stats["sources"].values()):
        print("ERROR: all sources failed", file=sys.stderr)
        return 1

    all_nodes = [n for nodes in by_source.values() for n in nodes]
    # Structural filter only: no connections, no DNS lookups of node hosts.
    filtered = [n for n in all_nodes if basic_ok(n)]
    deduped = dedupe(filtered)
    # Only keep nodes we can actually emit as Clash proxies.
    emit_by_source = {
        sid: [n for n in deduped if n["source"] == sid and to_clash(n)]
        for sid in by_source}
    selected = unique_names(select_nodes(emit_by_source, args.limit))
    stats.update({
        "parsed_total": len(all_nodes),
        "after_structural_filter": len(filtered),
        "after_dedupe": len(deduped),
        "published": len(selected),
        "by_protocol": dict(Counter(n["protocol"] for n in selected)),
        "by_country": dict(Counter(n.get("country") or "XX"
                                   for n in selected).most_common()),
        "by_source": dict(Counter(n["source"] for n in selected)),
    })
    print(f"parsed={len(all_nodes)} filtered={len(filtered)} "
          f"deduped={len(deduped)} published={len(selected)}")
    if not selected:
        print("ERROR: nothing to publish; keeping last-known-good",
              file=sys.stderr)
        return 1

    dist = Path(args.dist)
    clash = clash_yaml(selected)
    import yaml
    doc = yaml.safe_load(clash)
    assert doc and doc.get("proxies"), "generated clash.yaml has no proxies"
    jp_nodes = [n for n in selected if n.get("country") == "JP"]
    written = {
        "clash.yaml": write_if_nonempty(dist / "clash.yaml", clash),
        "v2ray.txt": write_if_nonempty(dist / "v2ray.txt",
                                       v2ray_base64(selected)),
        "clash-jp.yaml": (write_if_nonempty(dist / "clash-jp.yaml",
                                            clash_yaml(jp_nodes))
                          if jp_nodes else False),
    }
    stats["jp_published"] = len(jp_nodes)
    stats["outputs_written"] = written
    stats["runtime_seconds"] = round(time.monotonic() - started, 1)
    write_if_nonempty(dist / "status.json", status_json(stats, selected))
    print(f"published files: {written} jp={len(jp_nodes)} "
          f"runtime={stats['runtime_seconds']}s")
    print("by_protocol:", stats["by_protocol"])
    print("by_country:", stats["by_country"])
    if args.publish:
        import subprocess
        return subprocess.run(["bash", str(ROOT / "scripts" / "publish.sh")],
                              cwd=ROOT).returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
