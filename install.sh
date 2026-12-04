#!/usr/bin/env bash
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root"; exit 1; }
install -m 0755 knot-monitor.py /usr/local/bin/knot-monitor.py
install -m 0755 scripts/warm-tranco.sh /usr/local/bin/warm-tranco.sh
install -m 0755 scripts/dns-notrack.sh /usr/local/bin/dns-notrack.sh
if [ ! -f /etc/default/knot-monitor ]; then
  cp examples/knot-monitor.env.example /etc/default/knot-monitor
  chmod 0600 /etc/default/knot-monitor
fi
cp systemd/knot-monitor.service systemd/warm-tranco.service systemd/warm-tranco.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now knot-monitor.service warm-tranco.timer
echo "Done: $(systemctl is-active knot-monitor.service)"
