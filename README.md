<div align="center">
  <img src="https://img.shields.io/badge/Channel404-Warp%20Scanner-blue?style=for-the-badge&logo=shield" alt="Channel404" />
  <h1>🇲🇲 Channel404 Warp Scanner</h1>
  <p><b>Find fast, working Cloudflare WARP IP endpoints — every endpoint is tested end-to-end through a real WireGuard tunnel, so only IPs that actually carry traffic are reported.</b></p>

  <a href="https://github.com/nyeinkokoaung404/warp-scanner/releases">
    <img src="https://img.shields.io/badge/release-dev%20test-orange?style=flat-square" alt="Release">
  </a>
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Android%20(Termux)-lightgrey?style=flat-square" alt="Platform">
  <img src="https://img.shields.io/badge/Go-1.24-00ADD8?style=flat-square&logo=go" alt="Go">
  <a href="https://t.me/premium_channel_404">
    <img src="https://img.shields.io/badge/Telegram-Channel-blue?style=flat-square&logo=telegram" alt="Telegram">
  </a>
</div>

---

```
   ------------------------------------------------------------------
    ____ _   _    _    _   _ _   _ _____ _       _  _    ___  _  _
   / ___| | | |  / \  | \ | | \ | | ____| |     | || |  / _ \| || |
  | |   | |_| | / _ \ |  \| |  \| |  _| | |     | || |_| | | | || |_
  | |___|  _  |/ ___ \| |\  | |\  | |___| |___  |__   _| |_| |__   _|
   \____|_| |_/_/   \_\_| \_|_| \_|_____|_____|    |_|  \___/   |_|
   ------------------------------------------------------------------
                        WARP IP SCANNER
            Developed by: 404\2.0 <🇲🇲/> (@nkka404)
   ------------------------------------------------------------------
```

## ✨ Why Channel404 Warp Scanner?

Most scanners only check whether an IP answers a ping or a TCP probe — that says nothing about whether WARP traffic really flows through it. Channel404 Warp Scanner builds a **real WireGuard tunnel to every endpoint** through Xray-core and sends an HTTP request through the tunnel. An endpoint is reported live only if it actually carries traffic, with its loss rate and average latency measured over several retries.

It only searches for WARP IPs — it does **not** generate a WARP config for you.

---

## 🚀 Installation

### Android (Termux) / Linux — dev test build

Install Termux from the [official GitHub releases](https://github.com/termux/termux-app/releases/latest), then run:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/nyeinkokoaung404/warp-scanner/dev/install.sh) v1.4.3-dev3
```

The installer detects your architecture, downloads the matching archive, verifies its SHA256 checksum, and starts the scanner.

### Install a Specific Version

Pass any release tag as an argument, exactly like Channel404 Manager:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/nyeinkokoaung404/warp-scanner/dev/install.sh) v1.4.3-dev3
```

### Manual Download

Download the archive for your platform from the [Releases page](https://github.com/nyeinkokoaung404/warp-scanner/releases), extract it, and run `channel404-warp-scanner`. Keep the bundled `core/` directory next to the binary — it contains the Xray-core binary the scanner drives.

---

## 🌟 Features

### 🎯 Real End-to-End Endpoint Testing
* **WireGuard tunnel per endpoint** via Xray-core, with an HTTP `generate_204` request sent through the tunnel.
* **Loss rate + latency ranking** — results are sorted by average latency, shown in a table, and saved to `result.csv`.
* **Network quality check** before scanning: latency, jitter and loss are measured and retries (3/5/7) adjust automatically.

### 🔑 Registered WARP Account, Cached
* Cloudflare ignores handshakes from unregistered keys, so the scanner **registers a WARP account once** and caches it in `warp-account.json` (permissions `0600`) next to the binary. Later scans reuse it — no registration on every run. **Keep that file private.**
* Registration tries several API versions and resolves `api.cloudflareclient.com` through DNS-over-HTTPS, plain DNS and the system resolver, trying every returned IP.
* If the registration API is blocked on your network, register once on another network/VPN and reuse the cached account, or import a working WARP WireGuard config:
  ```bash
  ./channel404-warp-scanner --warp-config warp.conf
  ```
* Force a fresh account any time with `--register`.

### 🛠️ Flexible Scanning
* **Quick (100) / Normal (1000) / Deep (10000) / Custom** scan sizes, and you choose how many results to show.
* **IPv4-only, IPv6-only, or dual-stack** scanning.
* **Port selection:** all ports (random), port 500 only, or a custom port.
* **UDP noise** for ISPs that block WARP, with a default profile or a fully custom one (base64 / hex / string / random packet, delay range, up to 50 packets).

---

## 📖 Usage

1. **Disconnect any active VPN before scanning** — otherwise endpoints are tested through your VPN tunnel and the results will be wrong. On Windows, exit v2rayN or other proxy applications completely and clear any system proxy settings.
2. Run the installer command above (or `./channel404-warp-scanner`).
3. Pick a scan mode, IP version, port mode, and how many endpoints you need.
4. Take the top endpoints from the table or `result.csv` and use them in your WARP config.

| Option | Description |
| --- | --- |
| `--version` | Show the scanner version |
| `--warp-config <file>` | Import a working WARP WireGuard config instead of registering |
| `--register` | Register a new WARP account instead of using the saved one |
| `--account-file <path>` | Path of the saved WARP account file (default `warp-account.json`) |

---

## 🔨 Build

Go 1.24.3 or newer is required.

```bash
make build
```

The build downloads the matching Xray-core release (XTLS/Xray-core), builds the scanner, and creates a platform archive under `dist/` containing the `channel404-warp-scanner` binary, the `core/` directory with the Xray binary, and the license file. The build fails loudly if the Xray core cannot be downloaded, instead of shipping an archive without it.

---

## 💬 Community & Support

* **Telegram Channel:** [CHANNEL 404 🇲🇲](https://t.me/premium_channel_404) — join for updates and support!
* **Owner:** [@nkka404](https://t.me/nkka404) on Telegram
* **GitHub:** [@nyeinkokoaung404](https://github.com/nyeinkokoaung404)
* **Donations:** If you find this project useful and want to support its development, you can contribute via:
    * **Binance ID:** `1163863547`
    * **USDT (TRC20):** `TPseccFrucyEcLF9vbNsgWbyjZqYmT3H61`

---

## 🙏 Credits

Following [BPB-Warp-Scanner](https://github.com/bia-pain-bache/BPB-Warp-Scanner), powered by [XTLS/Xray-core](https://github.com/XTLS/Xray-core).

## 📄 License

See [LICENSE](LICENSE).

---

<div align="center">
  <b>Built by 4 0 4 \ 2.0 [🇲🇲]</b><br>
  <i>"Fast configuration, Secure tunneling, Beautiful interfaces."</i>
</div>
