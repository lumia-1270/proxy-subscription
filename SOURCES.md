# Sources & attribution

Node configurations published in `dist/` are collected from these public
upstream subscription feeds, then independently re-tested, filtered, and
ranked here. Only published subscription **data** is fetched; no upstream
code is copied. This project does not operate the underlying servers.

| Source | Feed used | Repository license |
|---|---|---|
| [Au1rxx/free-vpn-subscriptions](https://github.com/Au1rxx/free-vpn-subscriptions) | `output/v2ray-base64.txt` | MIT |
| [nostalume/FreeNodes](https://github.com/nostalume/FreeNodes) | `nodes/merged.txt` | MIT |
| [rtwo2/FastNodes](https://github.com/rtwo2/FastNodes) | `outputs/sub/verified.txt` | MIT |
| [4n0nymou3/multi-proxy-config-fetcher](https://github.com/4n0nymou3/multi-proxy-config-fetcher) | `configs/proxy_configs_tested.txt` | MIT |
| [sakha1370/OpenRay](https://github.com/sakha1370/OpenRay) | `output/v2rayn.txt` | not stated |
| [javadz501/SUB0](https://github.com/javadz501/SUB0) | `configs/proxy_configs_tested.txt` | MIT |
| [DaBao-Lee/V2RayN-NodeShare](https://github.com/DaBao-Lee/V2RayN-NodeShare) | `base64` | not stated |
| [mahdibland/V2RayAggregator](https://github.com/mahdibland/V2RayAggregator) | `Eternity.txt` | GPL-3.0 |
| [nodesradar/nodesradar-en](https://github.com/nodesradar/nodesradar-en) | `radarhub.top/v2ray.txt` | not stated |

Exact feed URLs are recorded in `config/sources.json`, and every node in
`dist/status.json` records which source it came from.

Note: an upstream repository's license covers its code; generated node
configurations are third-party data. If you are a source maintainer and
want a feed removed or attribution changed, open an issue and it will be
handled promptly.
