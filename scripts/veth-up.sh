#!/usr/bin/env bash

set -euo pipefail

SERVER_NS="skarn-server"
CLIENT_NS="skarn-client"

SERVER_IF="veth0"
CLIENT_IF="veth1"

SERVER_IP="192.0.2.1/30"
CLIENT_IP="192.0.2.2/30"
SERVER_IP6="2001:db8::1/64"
CLIENT_IP6="2001:db8::2/64"

if [[ $EUID -ne 0 ]]; then
    echo "This script must be run as root."
    exit 1
fi

echo "[+] Creating network namespaces..."

ip netns add "$SERVER_NS"

trap 'ip netns del "$SERVER_NS" || true' ERR

ip netns add "$CLIENT_NS"

trap 'ip netns del "$SERVER_NS" || true
      ip netns del "$CLIENT_NS" || true' ERR

echo "[+] Creating veth pair..."

ip link add name "$SERVER_IF" netns "$SERVER_NS" \
    type veth peer name "$CLIENT_IF" netns "$CLIENT_NS"

echo "[+] Configuring loopback interfaces..."

ip -n "$SERVER_NS" link set lo up
ip -n "$CLIENT_NS" link set lo up

echo "[+] Assigning IP addresses..."

ip -n "$SERVER_NS" addr add "$SERVER_IP" dev "$SERVER_IF"
ip -n "$CLIENT_NS" addr add "$CLIENT_IP" dev "$CLIENT_IF"
ip -n "$SERVER_NS" addr add "$SERVER_IP6" dev "$SERVER_IF" nodad
ip -n "$CLIENT_NS" addr add "$CLIENT_IP6" dev "$CLIENT_IF" nodad

echo "[+] Bringing interfaces up..."

ip -n "$SERVER_NS" link set "$SERVER_IF" up
ip -n "$CLIENT_NS" link set "$CLIENT_IF" up

trap - ERR

echo "[+] Skarn network environment ready."
echo

ip -n "$SERVER_NS" -br addr
ip -n "$CLIENT_NS" -br addr