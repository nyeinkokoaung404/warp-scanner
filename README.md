<h1 align="center">WARP IP Scanner</h1>

A cross-platform scanner for finding fast, working Cloudflare WARP IP endpoints, following [BPB-Warp-Scanner](https://github.com/bia-pain-bache/BPB-Warp-Scanner). It only searches for WARP IPs — it does not generate a WARP config for you. Each endpoint is tested end-to-end: a real WireGuard tunnel is built to it through Xray-core and an HTTP request is sent through the tunnel. An endpoint is reported live only if it actually carries traffic.

## Features

- End-to-end tunnel test per endpoint via Xray-core (WireGuard): only endpoints that really work are reported.
- A WARP account is registered once (Cloudflare ignores handshakes from unregistered keys, so an unregistered scan finds nothing) and cached in `warp-account.json` next to the scanner; later scans reuse it without contacting the registration API again. Keep that file private. Use `--register` to force a new account, or `--warp-config <file>` to import a working WARP WireGuard config instead of registering.
- UDP noise (Xray-core fork feature) for ISPs that block WARP, with a default profile or a fully custom one (base64 / hex / string / random packet, delay range, up to 50 packets).
- Network quality check before scanning: measures latency, jitter and loss and adjusts retries (3/5/7) automatically.
- IPv4-only, IPv6-only, or dual-stack scanning.
- Port selection: all ports (random), port 500 only, or a custom port.
- Quick (100), normal (1000), deep (10000), and custom scan sizes; choose how many results to show.
- Results sorted by average latency, shown in a table and saved to `result.csv`.

## Notes

- The release archive bundles the Xray-core binary (`core/xray`), so the download is larger than the scan-only builds. Do not delete `core/` next to the scanner binary.
- Registration tries several API versions and resolves `api.cloudflareclient.com` through DNS-over-HTTPS, plain DNS and the system resolver, trying every returned IP. If the API is blocked on your network, register once on another network/VPN — the cached `warp-account.json` is then reused — or import a working config with `--warp-config`.
- If a scan finds no live endpoints at all, the network itself may be blocking Cloudflare WARP ranges (some Myanmar ISPs do). Try the same scan from another network, or run the scanner on a VPS that can reach Cloudflare.

## Usage

Disconnect any active VPN before scanning. On Windows, exit v2rayN or other proxy applications completely and clear any system proxy settings.

### Windows, macOS, and Linux

Download the latest archive from the [Releases page](https://github.com/nyeinkokoaung404/warp-scanner/releases/latest), extract it, and run `BPB-Warp-Scanner`.

### Android (Termux)

Install Termux from the [official GitHub releases](https://github.com/termux/termux-app/releases/latest), then run:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/nyeinkokoaung404/warp-scanner/main/install.sh)
```

Install a specific version (for example a dev pre-release) by passing its tag, like channel404-manager:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/nyeinkokoaung404/warp-scanner/dev/install.sh) v1.4.3-dev1
```

The scanner saves `result.csv` in the current directory.

## Build

Go 1.24.3 or newer is required.

```bash
make build
```

The build downloads the matching Xray-core release (XTLS/Xray-core), builds the scanner, and creates a platform archive under `dist/` containing the scanner binary, the `core/` directory with the Xray binary, and the license file.

## License

See [LICENSE](LICENSE).
