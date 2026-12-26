# proxy-subscription

Aggregates **public** proxy node subscriptions from multiple upstream
projects, **tests them for real in GitHub Actions** (general HTTPS,
YouTube, GPT, download speed), ranks them by speed, and publishes
stable GitHub-hosted subscription files every 6 hours.

> ⚠️ **Tested from GitHub runners, not from your network.** GitHub
> Actions runners are mostly in the US/EU, so a node that is fast and
> reachable there may be slow or blocked on your local network (and
> vice versa). Node names carry the measured speed and `YT✓/GPT✓`
> flags; the Clash `AUTO` url-test group still lets your client pick
> locally. Public proxies are operated by unknown third parties and
> may log or inspect traffic: **never** use them for banking, account
> logins, or anything sensitive. This project does not operate any
> proxy server and makes no availability guarantee.
>
> 安全提示：节点由上游公共订阅聚合，在 GitHub Actions（多为欧美
> 机房）实测 YouTube/GPT 连通性并测速排名，与你本地网络结果可能
> 不同，请结合客户端 url-test 选节点。公共节点运营者未知，可能
> 记录流量，切勿用于银行、登录等敏感用途。

## Subscribe

| Client | URL |
|---|---|
| Clash / mihomo / Clash Verge | `https://raw.githubusercontent.com/lumia-1270/proxy-subscription/main/dist/clash.yaml` |
| Clash (Japan-labelled only) | `https://raw.githubusercontent.com/lumia-1270/proxy-subscription/main/dist/clash-jp.yaml` |
| v2rayN / v2rayNG / Shadowrocket | `https://raw.githubusercontent.com/lumia-1270/proxy-subscription/main/dist/v2ray.txt` |
| Status report | `https://raw.githubusercontent.com/lumia-1270/proxy-subscription/main/dist/status.json` |

The Clash profile contains `AUTO` (url-test), `FALLBACK`, `SELECT`, and
per-region groups. Up to 400 candidates (round-robin across sources,
Japan-labelled included) are tested; up to 300 are published, ranked
tier-first (pass general+YouTube+GPT > general+YouTube > general),
then by measured speed. Names look like
`01 | JP | 45.2Mbps | YT✓ GPT✓ | vless`. `status.json` records stage
pass counts and per-node metrics. If a run finds nothing that passes,
the last-known-good files are kept and nothing is committed.

## How it works

```
9 upstream feeds → parse/normalize → structural security filter
→ dedupe → select ≤400 candidates
→ GitHub Actions + sing-box: general HTTPS probe → YouTube/GPT checks
→ speed test → rank by tier, then Mbps → publish ≤300 to dist/
```

The workflow (`.github/workflows/update.yml`) runs every 6 hours and
on code changes; bot commits only touch `dist/` with `[skip ci]`, so
publishing never retriggers it.

Upstream data is treated as untrusted: size limits, timeouts, no
upstream code execution. See [SOURCES.md](SOURCES.md) for attribution.

## Run locally

```bash
pip install pyyaml
python3 main.py                    # fetch + aggregate only, no testing
python3 main.py --limit 400 --test # + sing-box probing (needs sing-box
                                   #   binary in PATH or $SING_BOX; this
                                   #   is what Actions runs)
python3 -m pytest tests/ -q
```

Normal updates happen in GitHub Actions every 6 hours; no local
schedule is needed.

## License

Code: MIT (see [LICENSE](LICENSE)). Node configurations originate from
the public upstreams listed in SOURCES.md and remain third-party data.
