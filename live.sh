#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
left=0
right=0
cleanup() {
    if (( right )); then
        sudo ip netns del routeql-right
    fi
    if (( left )); then
        sudo ip netns del routeql-left
    fi
}
trap cleanup EXIT
sudo -v
sudo ip netns add routeql-left
left=1
sudo ip netns add routeql-right
right=1
for ns in routeql-left routeql-right; do
    sudo ip netns exec "$ns" ip tuntap add dev routeql0 mode tun
    sudo ip -n "$ns" link set lo up
    sudo ip -n "$ns" link set routeql0 mtu 1500 up
done
sudo ip -n routeql-left addr add 192.0.2.1/30 dev routeql0
sudo ip -n routeql-right addr add 198.51.100.1/30 dev routeql0
sudo ip -n routeql-left route add default dev routeql0
sudo ip -n routeql-right route add default dev routeql0
sudo python3 routeql.py
