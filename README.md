<div align="center">

<img src="assets/logo_96.png" width="84" height="84" alt="Max Ip Finder Logo" />

# Max Ip Finder

### Plug in the cable. Hit **Quick Find**. Get every IP & MAC in seconds.

**A fast, lightweight, 100% offline Windows & macOS IP Finder & MAC scanner** for Ethernet, LAN, PLC, VFD/Drive, HMI, Robot, Vision & DCS troubleshooting — **no Python or extra runtime required.**

<p>
  <a href="https://github.com/maheshmaximusmax/Max-Ip-Finder/actions/workflows/ci.yml"><img src="https://github.com/maheshmaximusmax/Max-Ip-Finder/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/latest"><img src="https://img.shields.io/github/v/release/maheshmaximusmax/Max-Ip-Finder?label=Release&color=0d8a87" alt="Latest Release" /></a>
  <a href="https://github.com/maheshmaximusmax/Max-Ip-Finder/releases"><img src="https://img.shields.io/github/downloads/maheshmaximusmax/Max-Ip-Finder/total?label=Downloads&color=0284c7" alt="Downloads" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Android-0f172a" alt="Windows, macOS, and Android" />
  <img src="https://img.shields.io/badge/Python-Not%20Required-16a34a" alt="No Python Required" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-f59e0b" alt="MIT License" /></a>
</p>

<p>
  <a href="https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.3.0"><strong>⬇ Download Latest (v1.3.0)</strong></a>
  &nbsp;&nbsp;•&nbsp;&nbsp;
  <a href="#-which-file-should-i-download"><strong>📦 Windows, macOS &amp; Android Files</strong></a>
  &nbsp;&nbsp;•&nbsp;&nbsp;
  <a href="#-how-to-use-guide"><strong>📘 How to Use</strong></a>
  &nbsp;&nbsp;•&nbsp;&nbsp;
  <a href="#-code-signing--certification"><strong>🔏 Signing &amp; Checksums</strong></a>
</p>

<br />

<img src="assets/screenshot.png" alt="Max Ip Finder running on Windows — unified IP and MAC discovery table" width="100%" />

</div>

---

## 📦 Which File Should I Download?

All builds + **`SHA256SUMS.txt`** checksums are available on [**Releases → v1.3.0**](https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.3.0). Every file is self-contained (**no Python required**).

### Windows (Windows 10 / 11, 64-bit)

| Software File | Size | Description & Best For |
| --- | --- | --- |
| [**`Max.Ip.Finder.Setup.exe`**](https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.3.0) | **~7.9 MB** | **Recommended Inno Setup 6 installer.** Modern HiDPI wizard, **Just me** or **All users** mode, Start Menu & Desktop shortcuts, clean upgrade-in-place, full Windows *Installed apps* metadata, and rollback-safe uninstaller. |
| [**`Max.Ip.Finder.Portable.exe`**](https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.3.0) | **~7.8 MB** | **No-install single EXE.** Copy onto any Windows laptop or USB drive and double-click. Ultra-fast & lightweight. |

### macOS (macOS 11 Big Sur or newer)

| Software File | Size | Description & Best For |
| --- | --- | --- |
| [**`Max-Ip-Finder-macOS-arm64.dmg`**](https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.3.0) | **~10.9 MB** | **Apple Silicon Macs** — MacBook Air/Pro, iMac, Mac mini, Mac Studio with **M1, M2, M3, or M4** chips. Drag `Max Ip Finder.app` into **Applications**. |
| [**`Max-Ip-Finder-macOS-x86_64.dmg`**](https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.3.0) | **~11.3 MB** | **Intel Macs** — older MacBook / iMac / Mac mini models with Intel processors. Drag `Max Ip Finder.app` into **Applications**. |

### Android (Android 8.0 or newer — Wi-Fi & USB-C Ethernet)

| Software File | Description & Best For |
| --- | --- |
| [**`Max-Ip-Finder-Android.apk`**](https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.3.0) | **Lightweight Android phone / tablet app.** Fixed **USB-C / OTG Ethernet** detection (`eth*`, `usb*`, `enx*`, `rndis*`, `ncm*`, `lan*`), interface-bound `ping -I` + TCP `RST`/`ECONNREFUSED` alive detection, EtherNet/IP, Mitsubishi SLMP, Beckhoff ADS, 36-port check, 136 verified OUIs, notes, CSV/JSON Share Sheet, and Factory Default IPs. |

> **Android OS note:** Unrooted phones cannot send raw Layer 2 frames, so **PROFINET DCP** (no-IP PLCs) and **cross-subnet ARP sweeps** require Windows or macOS. Android 11+ also restricts `/proc/net/arp`, so MAC addresses appear only when reported by the device protocol or older/rooted Android.

> **Not sure which Mac you have?** Click the **Apple icon ()** at the top-left of your screen → **About This Mac**.
> - Shows **Chip: Apple M1 / M2 / M3 / M4** → download `arm64.dmg`.
> - Shows **Processor: Intel Core ...** → download `x86_64.dmg`.

*(GitHub automatically replaces spaces in uploaded Windows release filenames with dots, so `Max Ip Finder Setup.exe` appears as `Max.Ip.Finder.Setup.exe`.)*

---

## 📘 How to Use Guide

### 1. Installing & First Launch

#### On Windows
- **Using Setup (recommended):**
  1. Double-click `Max.Ip.Finder.Setup.exe`.
  2. If Windows SmartScreen displays *"Windows protected your PC"* (normal for unsigned open-source builds), click **More info → Run anyway**.
  3. Choose **Just me** (no Admin required) or **All users**, pick shortcuts, and click **Install → Finish**.
- **Using Portable:**
  1. Put `Max.Ip.Finder.Portable.exe` anywhere (Desktop or USB drive) and double-click it.
  2. Click **More info → Run anyway** once if SmartScreen prompts.
- **Optional — Cross-subnet scanning on Windows:**
  - Same-subnet discovery works immediately with **zero extra installs**.
  - To find PLCs/devices on **different IP subnets** or with **no IP assigned (PROFINET DCP)**, install [Npcap](https://npcap.com/) with **"Install Npcap in WinPcap API-compatible Mode"** checked.
  - If Npcap shows **"Admin Required for Layer 2"**, click **Restart as Administrator** in the top bar.

#### On macOS
1. Open the downloaded `.dmg` file (`arm64` for M1–M4, `x86_64` for Intel).
2. Drag **`Max Ip Finder.app`** into the **`Applications`** folder shortcut inside the DMG window.
3. On first launch, macOS Gatekeeper blocks unsigned apps if double-clicked normally — **Right-click (or Control-click) `Max Ip Finder.app` → Open → Open**.
   *(Alternatively, run once in Terminal: `xattr -cr "/Applications/Max Ip Finder.app"`)*
4. Click **Allow** when macOS asks for **Local Network** permission so Ethernet/Wi-Fi scans can reach devices on your LAN.
5. **Cross-subnet scanning on macOS:** macOS already includes **`libpcap`** (no Npcap needed). Same-subnet discovery works right away; for cross-subnet Layer 2 scanning or PROFINET DCP, click **Restart as Administrator** inside the app (uses your Mac password / Touch ID prompt) or install Wireshark's `ChmodBPF` helper.

#### On Android
1. Download **`Max-Ip-Finder-Android.apk`** on your phone from [**Releases → v1.0.0**](https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.0.0).
2. Tap the APK file and allow **"Install unknown apps"** for your browser / Files app when prompted (tap **Install anyway** if Play Protect mentions an unknown developer).
3. Connect to Wi-Fi **or** plug in a **USB-C → RJ45 Ethernet adapter**, select the interface, and tap **Quick Find**.
4. Tap any discovered IP card to inspect 29 TCP ports, ping/RTT, copy IP/MAC, save notes, open the device's web UI, or tap **Share** to export CSV/JSON.

---

### 2. Finding IPs & MACs (Windows & macOS)

1. **Connect your Ethernet cable** directly to the device, switch, or control panel (USB-C Ethernet dongles work great on MacBooks & laptops).
2. **Select your network interface** from the **Interface** dropdown at the top-left (wired Ethernet adapters are listed first automatically). Click the refresh icon (`↻`) if you just plugged in a cable or USB adapter.
3. **Choose a scan mode:**
   - **`Quick Find`** — Best default. Listens passively, sends EtherNet/IP, Mitsubishi SLMP, Beckhoff ADS, and PROFINET DCP discovery broadcasts, then sweeps the most common factory & LAN subnets (or your adapter's local subnet in Standard Mode).
   - **`Full 192.168`** *(Layer 2 mode)* — Sweeps all 256 `/24` subnets of `192.168.0.0/16` (65,024 hosts) when you have no idea what subnet a device is on.
   - **`Watch`** — Live continuous monitor. Click **Watch**, then power-cycle or plug in the device to catch its IP the instant it boots.
   - **`Custom`** — Scan specific subnets, ranges, or single IPs (examples: `10.0.0.0/24`, `172.16.1.1 - 172.16.1.254`, `192.168.50.10`).
4. **View & search everything in one place:** All discovered IPs appear together in one table sorted naturally by IP address — no category segregation. Press **`Ctrl+F`** (Windows) or **`Cmd+F`** (Mac) to filter by IP, MAC, vendor, station/product name, port, or note.

---

### 3. Inspecting Ports, Copying Commands & Exporting

Click any row to open the **Device Inspector** drawer on the right:

- **Copy IP / Copy MAC:** Hover any row or use the top buttons inside the drawer.
- **Verify Ports:** Probes **36 industrial, camera, IoT & management TCP ports** plus ping/RTT latency safely (closes sockets with **`RST`** immediately so live PLC connection slots are never held open) and grabs HTTP `<title>` / `Server:` and SSH banners. Use **Verify All** in the toolbar to check all listed devices (click **Stop** anytime).
- **Rich Automatic Device Details (v1.1.0):** Right after each scan, Max Ip Finder automatically enriches discovered hosts with:
  - **Gateway & DNS role badges**
  - **Reverse DNS hostname**, **NetBIOS name & workgroup**, and **mDNS `.local` hostname**
  - **UPnP / SSDP friendly name, manufacturer, model & serial** (routers, NAS, printers, cameras)
  - **HTTP `<title>` & `Server:` header** + **SSH banner**
  - **IPv4 TTL → OS / stack hint** (`Linux / macOS / Android / RTOS`, `Windows`, `Router / Switch / Embedded`)
  - **Clear MAC scope labels** (`Universal (Hardware)` vs `Private / Randomized (iOS / Android / Win)`)
- **Open Web UI:** When port `80` or `443` responds, click **Open Web UI ↗** to launch the device's built-in web page.
- **Set Your Laptop's IP to Connect:** Copy the auto-generated command right from the drawer:
  - **Windows:** Choose **`CMD (netsh)`** or **`PowerShell`**, run as Admin to assign a static IP on the device's subnet, and use the **Restore DHCP** command below it when finished.
  - **macOS:** Copy the **`sudo networksetup -setmanual ...`** command into Terminal, and **`sudo networksetup -setdhcp ...`** when finished.
- **Field Notes:** Save labels like `"Line 2 Packaging FX5U"` — notes persist across restarts and are included in exports.
- **Export:** Click **CSV** or **JSON** to save the table via the native Save dialog.
- **Factory Default IPs (`F1`):** Opens a searchable 20-brand commissioning reference — click any default IP to copy it.

---

### 4. Uninstalling

- **Windows:** Go to **Settings → Apps → Installed apps → Max Ip Finder → Uninstall** (or run `Uninstall Max Ip Finder.exe`). Your saved notes are kept unless you check the box to remove them. For Portable mode, simply delete the EXE file.
- **macOS:** Quit Max Ip Finder and drag **`Max Ip Finder.app`** from **Applications** to the **Trash**. (Optional data folder: `~/Library/Application Support/Max Ip Finder/`.)

---

## 🎬 Live Demo

<div align="center">
  <a href="https://github.com/maheshmaximusmax/Max-Ip-Finder/releases/tag/v1.0.0">
    <img src="assets/demo.gif" alt="Max Ip Finder live scan walkthrough" width="100%" />
  </a>
  <br />
  <sub>
    Full-resolution screen recording: <code>Max_Ip_Finder_Demo.mp4</code> (if uploaded on Releases).
  </sub>
</div>

---

## ⚡ Key Features

- **Ultra-fast, zero-lag UI & engine (v1.3.0):** Restored the crisp, instant-response desktop & mobile interface with zero heavy blur/animation lag, fixed public-IP overwrite during active traffic, added fast duplicate-frame skipping, and removed blocking post-scan waits (rich NetBIOS/PTR/UPnP/HTTP/SSH banner details run cleanly when you click **Verify**).
- **Fixed Android USB-C Ethernet discovery:** Detects all USB LAN driver names (`eth*`, `usb*`, `enx*`, `rndis*`, `ncm*`, `lan*`), shows Ethernet even before DHCP assigns an IP, binds sockets + `/system/bin/ping -I <iface>` directly to the wired adapter, and detects live hosts via TCP `RST`/`ECONNREFUSED` even when ports are closed.
- **Unified IP list:** Every discovered IP appears together sorted by IP address — no PLC/Drive/HMI category segregation.
- **Zero dependencies:** No Python, no .NET SDK, no separate runtime needed on Windows or macOS.
- **100% offline & lightweight:** Zero external CDN calls, zero telemetry, ~8.5 MB on Windows / ~11 MB DMG on macOS.
- **Safe on live equipment:** TCP port checks close immediately with `RST` (`SO_LINGER` / SYN+RST).
- **Subnet conflict detection:** Warns automatically if Wi-Fi or another active adapter overlaps a discovered device's subnet.
- **Light & dark themes**, single-instance window focus, and full keyboard navigation.

---

## 🔍 Supported Protocols & Brands

| Protocol / Method | Port / EtherType | Devices & Brands Covered |
| --- | --- | --- |
| **Layer 2 / Native ARP** | `0x0806` / `SendARP` / `arp` | **Any IPv4 LAN device** (PCs, routers, printers, cameras, switches, PLCs, VFDs, HMIs, DCS) |
| **EtherNet/IP CIP ListIdentity** | UDP `44818` | Rockwell / Allen-Bradley, ABB, Schneider Electric, Yaskawa, FANUC, Cognex, Keyence, Danfoss, Omron |
| **Mitsubishi SLMP Node Search** | `0x0E30` | MELSEC FX5U, iQ-F, iQ-R, Q, L, GOT HMIs, MR servos |
| **Beckhoff TwinCAT ADS Discovery** | UDP `48899` | Beckhoff CX / TwinCAT IPC controllers (returns **AMS Net ID**) |
| **PROFINET DCP Identify All** *(L2)* | `0x8892` | Siemens (S7-1200/1500, SINAMICS, SCALANCE), Phoenix Contact, Festo, WAGO, SEW-Eurodrive, Lenze, ABB, Danfoss — even with **no IP assigned** |
| **LLDP & DHCP/BOOTP Passive** *(L2)* | `0x88CC` / UDP `67,68` | Managed switches, HMIs, PLCs & drives announcing hostnames and IPs |
| **36-Port Safe TCP Check** | `RST` close | S7 (`102`), Modbus/TCP (`502`), MELSOFT (`5562`), SLMP (`5007`), EtherNet/IP (`44818`), OPC UA (`4840`), ADS (`48898`), Omron FINS (`9600`), FANUC FOCAS (`8193`), GE SRTP (`18245`), PCWorx (`1962`), CODESYS (`1217`/`2455`), Yokogawa (`12289`), DNP3 (`20000`), IEC-104 (`2404`), BACnet (`47808`), DNS (`53`), RTSP (`554`), MQTT (`1883`), WSDAPI (`5357`), HTTP-Alt (`8080`), HTTPS-Alt (`8443`), JetDirect (`9100`), HTTP/HTTPS, SSH, Telnet, FTP, VNC, RDP |

Includes **136 verified IEEE vendor MAC OUI prefixes** (industrial + routers, cameras, SBCs, and IT hardware) and a searchable **20-brand factory default IP table** (`F1`).

---

## 🔏 Code Signing & Certification

Max Ip Finder's release pipeline supports **real, publicly trusted code signing** out of the box and publishes **`SHA256SUMS.txt`** on every release for integrity verification.

> **Important:** Open-source builds compiled without a paid Certificate Authority (CA) certificate are **unsigned** and may show a one-time SmartScreen / Gatekeeper prompt on another computer. Self-signed certificates do **not** remove SmartScreen warnings on other laptops.

To enable certified, trusted releases automatically in GitHub Actions (**Settings → Secrets and variables → Actions**):

| Platform | Required GitHub Secrets | Trusted Provider Examples |
| --- | --- | --- |
| **Windows (Authenticode)** | `WINDOWS_CERT_PFX_BASE64`, `WINDOWS_CERT_PASSWORD` | Certum Open Source Code Signing, SSL.com, DigiCert, Sectigo, Azure Trusted Signing |
| **macOS (Developer ID + Notarization)** | `APPLE_SIGN_IDENTITY`, `APPLE_ID`, `APPLE_TEAM_ID`, `APPLE_APP_PASSWORD` | Apple Developer Program |
| **Android (Release Keystore)** | `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD` | Your own `.jks` keystore |

---

## 🛠 Standard Mode vs Layer 2 Mode

| Feature | Standard Mode *(No Admin / No Extra Install)* | Layer 2 Mode *(Npcap on Windows · Admin/ChmodBPF on Mac)* |
| --- | :---: | :---: |
| Same-subnet ARP sweep, MAC & RTT latency | ✅ | ✅ |
| Same-subnet EtherNet/IP, SLMP & Beckhoff ADS | ✅ | ✅ |
| 29-port TCP verification (slot-safe `RST`) | ✅ | ✅ |
| Cross-subnet discovery (different PC/Mac IP) | — | ✅ |
| PROFINET DCP (devices with no IP assigned) | — | ✅ |
| Full passive plug-in / boot Watch mode | Limited | ✅ |

---

## ⌨️ Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl + F` / `Cmd + F` | Focus search bar |
| `↑` / `↓` | Move selection through discovered devices |
| `F1` | Open searchable factory default IPs & protocols reference |
| `Esc` | Close modal or device inspector drawer |

---

## 💻 Command-Line & Custom Vendor OUIs

```powershell
# Open in default web browser instead of native desktop window
.\Max` Ip` Finder.exe --web

# Run headless terminal scan and verify ports
.\Max` Ip` Finder.exe --cli-scan --adapter "Ethernet" --verify

# Verify bundled UI, WebView imports, APIs, and exports
.\Max` Ip` Finder.exe --self-test

# Silent install on Windows (Inno Setup 6 official release)
.\Max.Ip.Finder.Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR="C:\Tools\Max Ip Finder"
```

### Custom Vendor MAC OUIs & User Data
- **Windows:** `%LOCALAPPDATA%\Max Ip Finder\`
- **macOS:** `~/Library/Application Support/Max Ip Finder/`

Click the folder icon in the top bar to open it. Create `custom_oui.json` to map extra MAC prefixes:
```json
{
  "AA:BB:CC": ["Custom Brand", "PLC"]
}
```

---

## ❓ Troubleshooting & FAQ

- **No devices found on Ethernet?** Check the link LED pill next to the Interface dropdown — confirm it says **Link Up** and you picked the wired Ethernet adapter (not Wi-Fi). If your PC is on a different subnet, enable Layer 2 Mode (install Npcap on Windows, or click **Restart as Administrator** on macOS).
- **Can't connect to a device even though it's listed?** Check the **Subnet** column. If it shows **Conflict** (e.g., Wi-Fi shares `192.168.1.x`), temporarily turn off Wi-Fi. If it shows **Diff Subnet**, copy the static IP command from the Inspector Drawer.
- **macOS blocks LAN devices?** Open **System Settings → Privacy & Security → Local Network** and make sure **Max Ip Finder** is switched **ON**.
- **Does it need Python?** No — Windows EXEs and macOS DMGs are 100% self-contained.
- **Does it work offline?** Yes — zero internet required, zero telemetry.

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

Run tests:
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
