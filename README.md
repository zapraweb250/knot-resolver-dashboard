# Knot Resolver Web Monitor

Lightweight, zero-dependency web dashboard and configuration manager for **Knot Resolver (`kresd@1`)**, built with Python standard library (`http.server`) and designed for low-RAM VPS setups running LMDB cache on `tmpfs`.

## Features

- **Real-time Telemetry:** Total queries, cache hit ratio, latency buckets (`<=1ms`, `1-10ms`, `>10ms`), DNSSEC AD validation, `SERVFAIL` counter, and `tmpfs` RAM usage.
- **Browser Settings Modal:**
  - **Core Parameters:** Tune `cache.size`, `min_ttl`, `max_ttl`, `ns_tout`, and `net.ipv6`.
  - **Node & Peer:** Customize dashboard node title, peer ping IP/label, and `tmpfs` size directly from the UI.
  - **Raw Lua Editor:** Edit `/etc/knot-resolver/kresd.conf` with automatic backup (`kresd.conf.bak`) and rollback on syntax error.
- **Cache Operations:** One-click LMDB cache flush (`cache.clear()`) and Tranco top-15k cache warming.
```
