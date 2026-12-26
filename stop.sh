#!/usr/bin/env bash
set -euo pipefail

# Останавливает только собственные процессы и изолированные таблицы Flowery.
pkill -f "zapret_bin/nfqws2" 2>/dev/null || true

if command -v nft >/dev/null 2>&1; then
  nft delete table inet flowery_nfq 2>/dev/null || true
  nft delete table inet flowery_quic 2>/dev/null || true
fi

if command -v iptables >/dev/null 2>&1; then
  while iptables -t mangle -D OUTPUT -j FLOWERY_NFQ 2>/dev/null; do :; done
  iptables -t mangle -F FLOWERY_NFQ 2>/dev/null || true
  iptables -t mangle -X FLOWERY_NFQ 2>/dev/null || true
  while iptables -D OUTPUT -j FLOWERY_QUIC 2>/dev/null; do :; done
  iptables -F FLOWERY_QUIC 2>/dev/null || true
  iptables -X FLOWERY_QUIC 2>/dev/null || true
fi

echo "[+] Процессы nfqws2 и правила Flowery очищены."
