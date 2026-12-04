#!/usr/bin/env bash
set -euo pipefail
PORTS="${DNS_NOTRACK_PORTS:-53}"
IPT=$(command -v iptables)
if [ "${1:-start}" = "stop" ]; then
  $IPT -t raw -D PREROUTING -p udp -m multiport --dports "$PORTS" -j NOTRACK 2>/dev/null || true
  $IPT -t raw -D OUTPUT -p udp -m multiport --sports "$PORTS" -j NOTRACK 2>/dev/null || true
else
  $IPT -t raw -F PREROUTING 2>/dev/null || true
  $IPT -t raw -F OUTPUT 2>/dev/null || true
  $IPT -t raw -I PREROUTING -p udp -m multiport --dports "$PORTS" -j NOTRACK
  $IPT -t raw -I OUTPUT -p udp -m multiport --sports "$PORTS" -j NOTRACK
fi
