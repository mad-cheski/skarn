#!/usr/bin/env bash

set -euo pipefail

SERVER_NS="skarn-server"
CLIENT_NS="skarn-client"

if [[ $EUID -ne 0 ]]; then
    echo "This script must be run as root."
    exit 1
fi

echo "[-] Checking running processes..."

for ns in "$SERVER_NS" "$CLIENT_NS"; do
    if [[ -e "/run/netns/$ns" ]]; then
        pids=$(ip netns pids "$ns")

        if [[ -n "$pids" ]]; then
            echo "[!] Namespace $ns is still in use by PIDs: $pids"
            exit 1
        fi
    fi
done

echo "[-] Removing network namespaces..."

for ns in "$SERVER_NS" "$CLIENT_NS"; do
    if [[ -e "/run/netns/$ns" ]]; then
        ip netns del "$ns"
        echo "[-] Removed $ns"
    fi
done

echo "[+] Skarn network environment removed."