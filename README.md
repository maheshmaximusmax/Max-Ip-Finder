<div align="center">

<img src="assets/logo_96.png" width="84" height="84" alt="Max Ip Finder Logo" />

# Max Ip Finder

### Plug in the cable. Hit **Quick Find**. Get every IP & MAC in seconds.

**A fast, lightweight, 100% offline Windows & macOS IP Finder & MAC scanner** built for Ethernet, LAN, PLC, VFD/Drive, HMI, Robot, Vision & DCS troubleshooting — **no Python or extra runtime required.**

<p>
  <a href="https://github.com/maheshmaximusmax/Max-Ip-Finder/actions/workflows/ci.yml"><img src="https://github.com/maheshmaximusmax/Max-Ip-Finder/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/latest"><img src="https://img.shields.io/github/v/release/maheshmaximusmax/Max-Ip-Finder?label=Release&color=0d8a87" alt="Latest Release" /></a>
  <a href="https://github.com/maheshmaximusmax/Max-Ip-Finder/releases"><img src="https://img.shields.io/github/downloads/maheshmaximusmax/Max-Ip-Finder/total?label=Downloads&color=0284c7" alt="Downloads" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20macOS-0f172a" alt="Windows and macOS" />
  <img src="https://img.shields.io/badge/Python-Not%20Required-16a34a" alt="No Python Required" />
  <img src="https://img.shields.io/badge/Size-~8.5%20MB-6366f1" alt="Size ~8.5 MB" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-f59e0b" alt="MIT License" /></a>
</p>

<p>
  <a href="https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.0.0"><strong>⬇ Windows Installer</strong></a>
  &nbsp;&nbsp;•&nbsp;&nbsp;
  <a href="https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.0.0"><strong>⚡ Windows Portable</strong></a>
  &nbsp;&nbsp;•&nbsp;&nbsp;
  <a href="https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.0.0"><strong>🍎 macOS DMG</strong></a>
  &nbsp;&nbsp;•&nbsp;&nbsp;
  <a href="#-live-demo"><strong>🎬 Demo</strong></a>
</p>

<br />

<img src="assets/screenshot.png" alt="Max Ip Finder running on Windows — unified IP and MAC discovery table" width="100%" />

</div>

---

## ⚡ Why Max Ip Finder?

Most IP scanners either need Python/Java, drown you in cluttered tabs, break on factory networks, or force you to guess subnets. **Max Ip Finder** is built to open instantly, show every device clearly, and get out of your way.

| | What You Get |
| --- | --- |
| **One Unified IP List** | Every discovered IP shows together in a single crisp table sorted by IP address — **no PLC/Drive/HMI segregation** — with instant `Ctrl+F` search across IP, MAC, vendor, name, port & notes. |
| **Zero Dependencies** | Just one **8.6 MB** Windows installer (or **8.5 MB** portable EXE). **No Python, no .NET SDK, no separate runtime.** Runs natively on Windows 10/11. |
| **100% Offline & Lightweight** | Zero CDN calls, zero cloud accounts, zero telemetry. Built for isolated plant floors, control cabinets, and air-gapped laptops. |
| **Cross-Subnet Ready** | Finds devices even when your laptop is on a **completely different subnet** (with optional Npcap), plus instant same-subnet scanning with zero extra drivers. |
| **Safe on Live Equipment** | TCP port checks immediately close with **`RST`** (`SO_LINGER` / SYN+RST) so PLC connection slots are never held open. |
| **Real Field Utilities** | Subnet conflict alerts, copy-ready `CMD (netsh)` & `PowerShell` static/DHCP commands, persistent notes, native **Save As** CSV/JSON export, and searchable factory default IPs (`F1`). |

---

## 🎬 Live Demo

<div align="center">
  <a href="https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.0.0">
    <img src="assets/demo.gif" alt="Max Ip Finder live scan walkthrough" width="100%" />
  </a>
  <br />
  <sub>
    Click above to open the release page and watch/download the full HD recording (<code>Max_Ip_Finder_Demo.mp4</code>, 1918×1018).
  </sub>
</div>

---

## 📦 Download & Install

Get the latest release from [**Releases → v1.0.0**](https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.0.0):

| Edition | File | Best For |
| --- | --- | --- |
| **Windows Installer** | `Max Ip Finder Setup.exe` | Normal Windows 10/11 installation (Start Menu & Desktop shortcuts, Installed Apps uninstaller, **Just me** with no Admin UAC or **All users**). |
| **Windows Portable** | `Max Ip Finder Portable.exe` | Field laptops & USB toolkits — copy and double-click, zero install needed. |
| **macOS Apple Silicon** | `Max-Ip-Finder-macOS-arm64.dmg` | M1 / M2 / M3 / M4 Macs — drag **Max Ip Finder.app** into **Applications**. |
| **macOS Intel** | `Max-Ip-Finder-macOS-x86_64.dmg` | Older Intel Macs — drag **Max Ip Finder.app** into **Applications**. |

### Quick Start (3 Steps)
1. **Launch** Max Ip Finder and pick your Ethernet (or Wi-Fi) interface.
2. **Click `Quick Find`** — all active IPs & MACs appear in one clean, live table.
3. **Click any row** to inspect open ports, ping/RTT, copy IP/MAC, add a field note, or copy ready-made PC/Mac IP setup commands.

> **First-launch notes (unsigned builds):**
> - **Windows:** SmartScreen may show *"Windows protected your PC"* once — click **More info → Run anyway**.
> - **macOS:** Drag into **Applications**, then **Right-click → Open** once (or run `xattr -cr "/Applications/Max Ip Finder.app"`). Allow **Local Network** access when macOS prompts so LAN scans work.

---

## 🔍 Supported Protocols & Brands

Whether you are searching for a home/office LAN host or troubleshooting a factory panel, Max Ip Finder combines standard ARP/port discovery with native industrial protocols:

| Protocol / Method | Port / EtherType | Devices & Brands Covered |
| --- | --- | --- |
| **Layer 2 / Native Windows ARP** | `0x0806` / `SendARP` | **Any IPv4 LAN device** (PCs, routers, printers, cameras, switches, PLCs, VFDs, HMIs, DCS) |
| **EtherNet/IP CIP ListIdentity** | UDP `44818` | Rockwell / Allen-Bradley, ABB, Schneider Electric, Yaskawa, FANUC, Cognex, Keyence, Danfoss, Omron |
| **Mitsubishi SLMP Node Search** | `0x0E30` | MELSEC FX5U, iQ-F, iQ-R, Q, L, GOT HMIs, MR servos |
| **Beckhoff TwinCAT ADS Discovery** | UDP `48899` | Beckhoff CX / TwinCAT IPC controllers (returns **AMS Net ID**) |
| **PROFINET DCP Identify All** *(Npcap)* | `0x8892` | Siemens (S7-1200/1500, SINAMICS, SCALANCE), Phoenix Contact, Festo, WAGO, SEW-Eurodrive, Lenze, ABB, Danfoss — even with **no IP assigned** |
| **LLDP & DHCP/BOOTP Passive** *(Npcap)* | `0x88CC` / UDP `67,68` | Managed switches, HMIs, PLCs & drives announcing hostnames and IPs |
| **29-Port Safe TCP Check** | `RST` close | S7 (`102`), Modbus/TCP (`502`), MELSOFT (`5562`), SLMP (`5007`), EtherNet/IP (`44818`), OPC UA (`4840`), ADS (`48898`), Omron FINS (`9600`), FANUC FOCAS (`8193`), GE SRTP (`18245`), PCWorx (`1962`), CODESYS (`1217`/`2455`), Yokogawa (`12289`), DNP3 (`20000`), IEC-104 (`2404`), BACnet (`47808`), HTTP/HTTPS, SSH, Telnet, FTP, VNC, RDP |

Includes **75 verified vendor MAC OUI prefixes** and a searchable **20-brand factory default IP table** (`F1`).

---

## 🛠 Standard Mode vs Layer 2 Mode (Npcap)

| Feature | Standard Mode *(No Extra Install)* | Layer 2 Mode *(Optional Npcap)* |
| --- | :---: | :---: |
| Same-subnet ARP sweep, MAC & RTT latency | ✅ | ✅ |
| Same-subnet EtherNet/IP, SLMP & Beckhoff ADS | ✅ | ✅ |
| 29-port TCP verification (slot-safe `RST`) | ✅ | ✅ |
| Cross-subnet discovery (different PC IP) | — | ✅ |
| PROFINET DCP (devices with no IP assigned) | — | ✅ |
| Full passive plug-in / boot Watch mode | Limited | ✅ |

> **Layer 2 note:**
> - **Windows:** Npcap is **not** bundled because its free license prohibits redistribution. Same-subnet scanning works out of the box with zero extra installs. For cross-subnet scanning or PROFINET DCP, install Npcap from [npcap.com](https://npcap.com/) with *"Install Npcap in WinPcap API-compatible Mode"* enabled. If your Npcap install restricts access to Admins, click the in-app **Restart as Administrator** button.
> - **macOS:** Built-in **`libpcap`** is already included with macOS (no Npcap needed). Same-subnet discovery works immediately; for cross-subnet Layer 2 scanning or PROFINET DCP, click **Restart as Administrator** (uses the native macOS password / Touch ID prompt) or install Wireshark's `ChmodBPF` helper.

---

## ⌨️ Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl + F` | Focus search bar (filter IP, MAC, vendor, name, port, note) |
| `↑` / `↓` | Move selection through discovered devices |
| `F1` | Open searchable factory default IPs & protocols reference |
| `Esc` | Close modal or device inspector drawer |

---

## 💻 Command-Line & Silent Install

```powershell
# Open in default web browser instead of native desktop window
.\Max` Ip` Finder.exe --web

# Run headless terminal scan and verify ports
.\Max` Ip` Finder.exe --cli-scan --adapter "Ethernet" --verify

# Verify bundled UI, WebView2 imports, APIs, and exports
.\Max` Ip` Finder.exe --self-test

# Silent install (IT / fleet deployment)
.\Max` Ip` Finder` Setup.exe /S /DIR="C:\Tools\Max Ip Finder"
```

### Custom Vendor MAC OUIs
Click the folder icon in the top bar (opens `%LOCALAPPDATA%\Max Ip Finder\`) and create `custom_oui.json`:
```json
{
  "AA:BB:CC": ["Custom Brand", "PLC"]
}
```
Device notes persist automatically in `%LOCALAPPDATA%\Max Ip Finder\notes.json`.

---

## ❓ FAQ

**Does Max Ip Finder need Python installed?**  
No. Everything is bundled inside the single `Setup.exe` (8.64 MB) or `Portable.exe` (8.51 MB).

**Can it find devices when my laptop is on a different IP subnet?**  
Yes — install [Npcap](https://npcap.com/) (WinPcap API-compatible Mode). Without Npcap, it still discovers all same-subnet devices immediately.

**Does it work offline with no internet?**  
Yes. 100% offline, zero external CDNs, zero telemetry.

**Does it work for normal LAN / Wi-Fi IP finding, not just PLCs?**  
Yes. Every IPv4 device on the network (routers, switches, PCs, cameras, printers, embedded boards, PLCs, drives) appears together in one unified list.

**How do I uninstall it?**  
Remove **Max Ip Finder** from Windows **Settings → Apps → Installed apps** (or run `Uninstall Max Ip Finder.exe`). Your saved notes are kept unless you check the option to remove them.

---

## 🔧 Build from Source

### Windows
Requires Windows 10/11, Python 3.11+, and built-in .NET Framework 4.x (`csc.exe`, already on Windows):
```powershell
git clone https://github.com/maheshmaximusmax/Max-Ip-Finder.git
cd Max-Ip-Finder
python -m pip install -r requirements.txt
.\build_all.ps1
```

### macOS
Requires macOS 11+ and Python 3.11+ (uses built-in `sips`, `iconutil`, `codesign`, and `hdiutil`):
```bash
git clone https://github.com/maheshmaximusmax/Max-Ip-Finder.git
cd Max-Ip-Finder
python3 -m pip install -r requirements.txt
chmod +x build_mac.sh
./build_mac.sh
```

Run checks:
```powershell
python -m unittest discover -s tests -v
node --check ui/app.js
python app.py --self-test
```

---

<div align="center">

**MIT License** — see [LICENSE](LICENSE).

<sub>If Max Ip Finder saved you time on a job site or troubleshooting a network, consider giving it a ⭐ on GitHub!</sub>

</div>
