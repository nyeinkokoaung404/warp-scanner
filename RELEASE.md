# Channel404 Warp Scanner v1.0.0 🇲🇲

Find fast, working Cloudflare WARP IP endpoints — every endpoint is tested
end-to-end through a real WireGuard tunnel, so only IPs that actually carry
traffic are reported.

## Install (Termux / Linux)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/nyeinkokoaung404/warp-scanner/main/install.sh)
```

Disconnect any active VPN before scanning, otherwise endpoints are tested
through your VPN tunnel and the results will be wrong.

## What's new

- **Fixed 0 endpoints found:** Cloudflare ignores WireGuard handshakes from
  unregistered keys, so the scanner now registers a WARP account once
  (internally, for scanning only — it does not generate a WARP config for
  you) and caches it in `warp-account.json` (0600). Later scans reuse it.
  Keep that file private.
- Registration tries several API versions and resolves
  `api.cloudflareclient.com` through DNS-over-HTTPS, plain DNS and the
  system resolver. If registration is blocked on your network, import a
  working WARP config with `--warp-config <file>`, or force a fresh account
  with `--register`.
- **CHANNEL404 banner** in channel404-manager style, and the binary/assets
  are now named `channel404-warp-scanner`.
- README rewritten in channel404-manager style with channel, owner and
  donation links.
- Xray-core is now the stock XTLS/Xray-core release (the old fork's releases
  are gone), and the build fails loudly if the core cannot be downloaded
  instead of shipping an archive without `core/xray`.
- Longer per-endpoint timeout (5s), limited scan concurrency, and Termux
  DNS fixes.

## Community & Support

- Telegram Channel: [CHANNEL 404 🇲🇲](https://t.me/premium_channel_404)
- Owner: [@nkka404](https://t.me/nkka404)
- Donations: Binance ID `1163863547` · USDT (TRC20) `TPseccFrucyEcLF9vbNsgWbyjZqYmT3H61`

Developed by: 404\2.0 <🇲🇲/> (@nkka404)
