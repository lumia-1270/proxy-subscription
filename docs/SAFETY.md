# Safety & maintenance notes

- Public nodes are untrusted. Assume the operator can see destination
  metadata and any unencrypted traffic. HTTPS protects content, not
  metadata. Never use these nodes for banking, logins, or sensitive work.
- Nodes are aggregated from upstream feeds and are NOT individually
  tested from the maintainer machine. Dead/slow nodes are expected;
  the Clash AUTO url-test group exists so clients pick working ones.
- No GitHub Actions and no node probing: the maintainer machine only
  fetches upstream subscription files on a local 6-hour schedule and
  pushes `dist/`; GitHub hosts the subscription links. If the machine
  is off, subscriptions simply stop refreshing.
- Abuse/removal: open an issue naming the source or node; feeds can be
  dropped from `config/sources.json` and outputs regenerate next run.
- Never commit secrets. The pipeline needs none.
