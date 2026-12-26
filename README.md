<p align="center">
  <img src="assets/logo_96.png" width="76" height="76" alt="Max Ip Finder Logo" />
</p>

<h1 align="center">Max Ip Finder</h1>

<p align="center">
  Fast, lightweight, offline Windows tool to discover IP addresses, MAC addresses, vendors, and open industrial ports on Ethernet devices — with <strong>no Python required</strong>.
</p>

<p align="center">
  <a href="../../releases"><strong>Download Latest Release</strong></a>
  ·
  <a href="#demo">Demo</a>
  ·
  <a href="#standard-mode-vs-layer-2-npcap">Npcap Info</a>
  ·
  <a href="#build-from-source">Build from Source</a>
</p>

<p align="center">
  <img src="assets/screenshot.png" alt="Max Ip Finder screenshot" width="100%" />
</p>

---

## Downloads

Grab the ready-to-run Windows files from the [**Releases**](../../releases) page:

| File | Size | Best For |
| --- | --- | --- |
| **`Max Ip Finder Setup.exe`** | ~8.6 MB | Normal Windows installation (Start Menu & Desktop shortcuts, Add/Remove Programs uninstaller, choose **Just me** with no Admin prompt or **All users**). |
| **`Max Ip Finder Portable.exe`** | ~8.5 MB | Zero-install single EXE for field laptops and USB drives. |
| **`Max_Ip_Finder_Demo.mp4`** | ~85 MB | Full-resolution (`1918×1018`) screen recording walkthrough. |

> **First launch note:** Unsigned local Windows builds may trigger Windows SmartScreen once — click **More info → Run anyway**.

## Demo

<p align="center">
  <a href="../../releases/tag/v1.0.0">
    <img src="assets/demo.gif" alt="Max Ip Finder demo walkthrough" width="100%" />
  </a>
</p>

<p align="center">
  <a href="../../releases/tag/v1.0.0">Watch / download the full HD recording (<code>Max_Ip_Finder_Demo.mp4</code>) on Releases</a>
</p>

## Features

- **Unified IP list:** Every discovered IP is shown together in one clean table sorted by IP address (no PLC/Drive/etc. category segregation), with instant `Ctrl+F` search across IP, MAC, vendor, station/product name, port, and notes.
- **No Python or runtime needed:** Fully self-contained Windows desktop app (powered by Edge WebView2 on Windows 10/11, with `--web` browser fallback).
- **100% offline:** Zero external CDN calls and zero telemetry.
- **Multi-brand industrial discovery:**
  - **EtherNet/IP CIP ListIdentity** (UDP `44818`) — Rockwell / Allen-Bradley, ABB, Schneider, Yaskawa, Cognex, Keyence, Danfoss, Omron
  - **Mitsubishi SLMP Node Search** (`0x0E30`) — MELSEC FX5U, iQ-F, iQ-R, Q, L, GOT
  - **Beckhoff TwinCAT ADS Discovery** (UDP `48899`) — CX / TwinCAT IPC (returns AMS Net ID)
  - **PROFINET DCP Identify All** (`0x8892`, with Npcap) — Siemens, Phoenix Contact, Festo, WAGO, SEW, Lenze, ABB, Danfoss (finds devices even with no IP assigned)
  - **LLDP (`0x88CC`) & DHCP/BOOTP passive listening** (with Npcap)
  - **ARP sweep & 29-port TCP verification** (S7 `102`, Modbus `502`, MELSOFT `5562`, SLMP `5007`, EtherNet/IP `44818`, OPC UA `4840`, ADS `48898`, FINS `9600`, FOCAS `8193`, GE SRTP `18245`, CODESYS, Yokogawa, DNP3, IEC-104, BACnet, HTTP/HTTPS, VNC, SSH, etc.) — closes sockets with `RST` so PLC connection slots are freed.
- **Field-engineer extras:**
  - One-click Copy IP / Copy MAC with inline feedback
  - Subnet conflict detection (warns if Wi-Fi or another adapter overlaps the device's subnet)
  - Ready-to-copy `CMD (netsh)` and `PowerShell` static IP & restore-DHCP commands
  - Persistent local device notes saved to `%LOCALAPPDATA%\Max Ip Finder\notes.json`
  - Native Windows **Save As** CSV & JSON export
  - Searchable factory default IP reference (`F1`)
  - Light & dark themes, single-instance window focus, keyboard navigation (`Ctrl+F`, `↑`/`↓`, `Esc`)

## Standard Mode vs Layer 2 (Npcap)

| Capability | Standard Mode (No Extra Install) | Layer 2 Mode (With Npcap) |
| --- | --- | --- |
| Same-subnet EtherNet/IP, SLMP, Beckhoff ADS | Yes | Yes |
| Same-subnet ARP sweep (`SendARP`), MAC & RTT | Yes | Yes |
| 29-port TCP verification | Yes (`SO_LINGER` RST) | Yes (SYN+RST) |
| Cross-subnet discovery (different PC IP) | No | Yes |
| PROFINET DCP (devices with no IP) | No | Yes |
| Passive boot / plug-in Watch mode | Limited | Full L2 |

> **Third-party notice:** Npcap is **not** bundled with Max Ip Finder because Npcap's free license prohibits redistribution inside third-party installers. If you need cross-subnet scanning or PROFINET DCP, install Npcap from [npcap.com](https://npcap.com/) with *"Install Npcap in WinPcap API-compatible Mode"* enabled. If Npcap is restricted to Administrators, use the in-app **Restart as Administrator** button.

## Command-Line Options

```powershell
# Open in default web browser instead of desktop window
.\Max` Ip` Finder.exe --web

# Run headless terminal scan
.\Max` Ip` Finder.exe --cli-scan --adapter "Ethernet" --verify

# Verify bundled UI, WebView2 imports, APIs, and exports
.\Max` Ip` Finder.exe --self-test

# Silent install (IT deployment)
.\Max` Ip` Finder` Setup.exe /S /DIR="C:\Tools\Max Ip Finder"
```

## Custom Vendor MAC OUIs

Create `%LOCALAPPDATA%\Max Ip Finder\custom_oui.json` (click the folder icon in the titlebar):

```json
{
  "AA:BB:CC": ["Custom Brand", "PLC"]
}
```

## Build from Source

Requires Windows 10/11, Python 3.11+, and built-in .NET Framework 4.x (`csc.exe`, pre-installed on Windows):

```powershell
python -m pip install -r requirements.txt
.\build_all.ps1
```

Outputs are created in `release\Max Ip Finder Setup.exe` and `release\Max Ip Finder Portable.exe`.

## Run Tests

```powershell
python -m unittest discover -s tests -v
node --check ui/app.js
python app.py --self-test
```

## License

MIT License — see [LICENSE](LICENSE).
