# proxy-subscription

Aggregates **public** proxy node subscriptions from multiple upstream
projects into stable GitHub-hosted subscription files. The maintainer
machine fetches, parses, deduplicates, and republishes; GitHub only
hosts the files (no GitHub Actions).

> ⚠️ **Not individually tested.** Nodes are aggregated from upstream
> sources (which do their own filtering) and are **not** re-tested from
> the maintainer machine. Many will be dead or slow — use the Clash
> `AUTO` url-test group so your client measures and picks a working
> node. Public proxies are operated by unknown third parties and may
> log or inspect traffic: **never** use them for banking, account
> logins, or anything sensitive. This project does not operate any
> proxy server and makes no availability guarantee.
>
> 安全提示：节点由上游公共订阅聚合，未在本机逐个实测，请用客户端
> url-test 自行测速选节点。公共节点运营者未知，可能记录流量，
> 切勿用于银行、登录等敏感用途。

## Subscribe

| Client | URL |
|---|---|
| Clash / mihomo / Clash Verge | `https://raw.githubusercontent.com/lumia-1270/proxy-subscription/main/dist/clash.yaml` |
| Clash (Japan-labelled only) | `https://raw.githubusercontent.com/lumia-1270/proxy-subscription/main/dist/clash-jp.yaml` |
| v2rayN / v2rayNG / Shadowrocket | `https://raw.githubusercontent.com/lumia-1270/proxy-subscription/main/dist/v2ray.txt` |
| Status report | `https://raw.githubusercontent.com/lumia-1270/proxy-subscription/main/dist/status.json` |

The Clash profile contains `AUTO` (url-test), `FALLBACK`, `SELECT`, and
per-region groups. Up to 300 nodes are published, selected round-robin
across sources (Japan-labelled first within each source) for diversity.
If a run finds nothing to publish, the last-known-good files are kept.

## How it works

```
9 upstream feeds → parse/normalize → structural security filter
(literal IP/hostname patterns only; never connects to node servers)
→ dedupe → select ≤300 → generate dist/ → push to GitHub
```

Upstream data is treated as untrusted: size limits, timeouts, no
upstream code execution. See [SOURCES.md](SOURCES.md) for attribution.

## Run locally

```bash
pip install pyyaml
python3 main.py                    # fetch + aggregate + generate dist/
python3 main.py --limit 300
bash scripts/publish.sh            # commit + push dist/ via SSH
# or: python3 main.py --publish    # pipeline + publish in one command
python3 -m pytest tests/ -q
```

Scheduled locally every 6 hours by the maintainer.

## License

Code: MIT (see [LICENSE](LICENSE)). Node configurations originate from
the public upstreams listed in SOURCES.md and remain third-party data.
