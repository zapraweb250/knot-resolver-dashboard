# Knot Resolver Web Monitor

Lightweight, zero-dependency web dashboard and configuration manager for **Knot Resolver (`kresd@1`)**, built with Python standard library (`http.server`) and designed for low-RAM VPS setups running LMDB cache on `tmpfs`.

> **Quick glossary for beginners:** `kresd@1` is the Knot Resolver DNS service, `LMDB` is its local DNS cache database, and `tmpfs` stores that cache in RAM for fast reads and low disk wear.

## Features

- **Real-time Telemetry:** Total queries, cache hit ratio, latency buckets (`<=1ms`, `1-10ms`, `>10ms`), DNSSEC AD validation, `SERVFAIL` counter, and `tmpfs` RAM usage.
- **Browser Settings Modal:**
  - **Core Parameters:** Tune `cache.size`, `min_ttl`, `max_ttl`, `ns_tout`, and `net.ipv6`.
  - **Node & Peer:** Customize dashboard node title, peer ping IP/label, and `tmpfs` size directly from the UI.
  - **Raw Lua Editor:** Edit `/etc/knot-resolver/kresd.conf` with automatic backup (`kresd.conf.bak`) and rollback on syntax error.
- **Cache Operations:** One-click LMDB cache flush (`cache.clear()`) and Tranco top-15k cache warming.

## Prerequisites

- Linux VPS running `systemd` and **Knot Resolver** (`kresd@1`)
- Python 3 (standard library only, no `pip` packages required)
- `curl`, `unzip`, and `dig` (`dnsutils` / `bind-utils`) for `warm-tranco.sh`

## Quick Install

1. Clone the repository and run the installer:
```bash
git clone https://github.com/zapraweb250/knot-resolver-dashboard.git
cd knot-resolver-dashboard
sudo ./install.sh
```

2. Set your login credentials and node settings in `/etc/default/knot-monitor` (`KNOT_MON_USER`, `KNOT_MON_PASS`, and a random `KNOT_MON_SECRET`):
```bash
sudo nano /etc/default/knot-monitor
sudo systemctl restart knot-monitor.service
```

## Access & Reverse Proxy

By default, the monitor listens only on `127.0.0.1:8088` (not exposed directly to the public internet). You can reach it via an SSH port forward (`ssh -L 8088:127.0.0.1:8088 user@your-vps-ip` then open `http://127.0.0.1:8088`) or expose it behind a reverse proxy such as Nginx:

```nginx
location /knot/ {
    proxy_pass http://127.0.0.1:8088/;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
```

## Configuration & Scripts

Key environment variables in `/etc/default/knot-monitor`:

```env
KNOT_MON_USER=admin
KNOT_MON_PASS=change-this-password
KNOT_MON_SECRET=replace-with-openssl-rand-hex-32
KNOT_NODE_TITLE=Knot-Node-1
KNOT_PEER_IP=1.1.1.1
KNOT_TMPFS_MAX_MB=256
```

Tip: generate a strong `KNOT_MON_SECRET` with `openssl rand -hex 32`.

Included helper scripts and systemd units:

- `warm-tranco.sh` & `warm-tranco.timer`: periodically warms the cache using top domains.
- `dns-notrack.sh`: optional firewall/conntrack helper script installed to `/usr/local/bin/`.
- `examples/kresd.conf.example` & `systemd/kresd@1-override.conf`: reference Knot Resolver tuning templates.

## Security Note

This dashboard performs administrative operations (`kresd.conf` edits, cache flushes, `tmpfs` adjustments, and service restarts). Keep it bound to `127.0.0.1`, use strong credentials plus a random `KNOT_MON_SECRET`, and protect remote access with HTTPS, authentication, or a private network/VPN.

## Project Structure

```text
knot-resolver-dashboard/
|-- install.sh
|-- warm-tranco.sh
|-- dns-notrack.sh
|-- examples/kresd.conf.example
|-- systemd/kresd@1-override.conf
|-- LICENSE
`-- README.md
```
