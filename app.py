"""Max Ip Finder — Industrial PLC, Drive, HMI & DCS IP/MAC Discovery.

Launches as a native Windows desktop application (100% offline, zero external runtime).
Supports --web (open in browser), --cli-scan (headless terminal scan), and --self-test.
"""

from __future__ import annotations

import argparse
import ctypes
import csv
import io
import json
import mimetypes
import os
import sys
import threading
import traceback
import urllib.parse
import webbrowser
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from engine import APP_ID, APP_NAME, APP_VERSION, get_user_data_dir
from engine.npcap_layer import is_admin
from engine.oui_db import (
    FACTORY_DEFAULTS,
    INDUSTRIAL_OUIS,
    INDUSTRIAL_TCP_PORTS,
    get_custom_oui_path,
)
from engine.scanner import ScanController

ROOT_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
UI_DIR = (ROOT_DIR / "ui").resolve()
WINDOW_TITLE = APP_NAME

controller = ScanController(notes_enabled=True)
_active_window: Any = None
_active_server: ThreadingHTTPServer | None = None
_desktop_mode = False
_single_instance_mutex = None


def _configure_windows_identity() -> None:
    if os.name != "nt":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
    except Exception:
        pass
    try:
        # Per-monitor v2 DPI awareness (-4)
        ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _acquire_single_instance() -> bool:
    """Return True if this is the first running instance; else focus existing window."""
    global _single_instance_mutex
    if os.name == "nt":
        try:
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.CreateMutexW(None, False, "Local\\MaxIpFinder_SingleInstance_v1")
            if not handle:
                return True
            if kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
                kernel32.CloseHandle(handle)
                hwnd = ctypes.windll.user32.FindWindowW(None, WINDOW_TITLE)
                if hwnd:
                    ctypes.windll.user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                    ctypes.windll.user32.SetForegroundWindow(hwnd)
                return False
            _single_instance_mutex = handle
            return True
        except Exception:
            return True
    try:
        import fcntl

        lock_path = get_user_data_dir() / ".instance.lock"
        fh = open(lock_path, "w", encoding="utf-8")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        fh.write(str(os.getpid()))
        fh.flush()
        _single_instance_mutex = fh
        return True
    except (OSError, ImportError):
        return False


def _release_single_instance() -> None:
    global _single_instance_mutex
    if not _single_instance_mutex:
        return
    if os.name == "nt":
        try:
            ctypes.windll.kernel32.CloseHandle(_single_instance_mutex)
        except Exception:
            pass
    else:
        try:
            _single_instance_mutex.close()
        except Exception:
            pass
    _single_instance_mutex = None


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


def _export_csv(devices: list[dict[str, Any]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "IP Address",
        "MAC Address",
        "MAC Scope",
        "Brand / Vendor",
        "Roles",
        "Hostname",
        "NetBIOS / Workgroup",
        "mDNS Name",
        "Station / Friendly / Model",
        "Manufacturer",
        "Device Type",
        "HTTP Title",
        "Server / SSH Banner",
        "TTL",
        "OS / Stack Hint",
        "AMS Net ID",
        "Serial",
        "Revision",
        "Ping (ms)",
        "Open Ports",
        "Discovery Sources",
        "Subnet Status",
        "Conflict Adapter",
        "Suggested PC IP",
        "First Seen",
        "Last Seen",
        "Note",
    ])
    for d in devices:
        sub = d.get("subnet") or {}
        ports = ", ".join(f"{p['port']} ({p['label']})" for p in d.get("port_labels", []))
        nb_wg = " / ".join(x for x in (d.get("netbios_name"), d.get("workgroup")) if x)
        model_disp = " · ".join(x for x in (d.get("station_name") or d.get("product_name") or d.get("friendly_name"), d.get("model_name")) if x)
        banners = " | ".join(x for x in (d.get("server_banner"), d.get("ssh_banner")) if x)
        writer.writerow([
            d.get("ip", ""),
            d.get("mac", ""),
            d.get("mac_type", ""),
            d.get("vendor", ""),
            ", ".join(d.get("roles", [])),
            d.get("hostname", ""),
            nb_wg,
            d.get("mdns_name", ""),
            model_disp,
            d.get("manufacturer", ""),
            d.get("device_type", ""),
            d.get("http_title", ""),
            banners,
            "" if d.get("ttl") is None else d["ttl"],
            d.get("os_hint", ""),
            d.get("ams_net_id", ""),
            d.get("serial", ""),
            d.get("revision", ""),
            "" if d.get("ping_ms") is None else d["ping_ms"],
            ports,
            ", ".join(d.get("sources", [])),
            sub.get("status", ""),
            sub.get("conflict_adapter", ""),
            sub.get("suggested_pc_ip", ""),
            d.get("first_seen", ""),
            d.get("last_seen", ""),
            d.get("note", ""),
        ])
    return buf.getvalue().encode("utf-8-sig")


def _export_json(devices: list[dict[str, Any]]) -> bytes:
    payload = {
        "application": APP_NAME,
        "version": APP_VERSION,
        "exported_at": datetime.now().isoformat(timespec="seconds"),
        "device_count": len(devices),
        "devices": devices,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")


def _relaunch_as_admin() -> dict[str, Any]:
    if sys.platform == "darwin":
        try:
            import shlex
            import subprocess

            if getattr(sys, "frozen", False):
                cmd_str = f"{shlex.quote(sys.executable)} --allow-relaunch"
            else:
                cmd_str = f"{shlex.quote(sys.executable)} {shlex.quote(str(Path(__file__).resolve()))} --allow-relaunch"
            # Release lock file first so the elevated process can start cleanly
            _release_single_instance()
            apple_cmd = f'do shell script "{cmd_str.replace(chr(34), chr(92) + chr(34))} >/dev/null 2>&1 &" with administrator privileges'
            rc = subprocess.run(["osascript", "-e", apple_cmd], capture_output=True, text=True, timeout=60)
            if rc.returncode != 0:
                _acquire_single_instance()
                return {"ok": False, "error": "Administrator prompt was cancelled."}

            def _close_mac() -> None:
                import time
                time.sleep(0.25)
                controller.stop_scan()
                if _active_window is not None:
                    try:
                        _active_window.destroy()
                    except Exception:
                        os._exit(0)
                else:
                    os._exit(0)

            threading.Thread(target=_close_mac, daemon=True).start()
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    if os.name != "nt":
        return {"ok": False, "error": "Run with sudo for Layer 2 scanning on Linux."}
    try:
        if getattr(sys, "frozen", False):
            exe = sys.executable
            params = "--allow-relaunch"
            cwd = str(Path(sys.executable).resolve().parent)
        else:
            exe = sys.executable
            params = f'"{Path(__file__).resolve()}" --allow-relaunch'
            cwd = str(Path(__file__).resolve().parent)

        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, cwd, 1)
        if rc <= 32:
            return {"ok": False, "error": "Administrator prompt was cancelled."}

        def _close_later() -> None:
            import time
            time.sleep(0.25)
            controller.stop_scan()
            _release_single_instance()
            if _active_window is not None:
                try:
                    _active_window.destroy()
                except Exception:
                    os._exit(0)
            else:
                os._exit(0)

        threading.Thread(target=_close_later, daemon=True).start()
        return {"ok": True}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _open_data_folder() -> dict[str, Any]:
    folder = get_user_data_dir()
    try:
        if os.name == "nt":
            os.startfile(str(folder))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            import subprocess
            subprocess.Popen(["open", str(folder)])
        else:
            webbrowser.open(folder.as_uri())
        return {"ok": True, "path": str(folder)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


class DesktopApi:
    """Native JS bridge exposed only when running inside pywebview."""

    def save_export(self, kind: str) -> dict[str, Any]:
        global _active_window
        kind_l = (kind or "csv").strip().lower()
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        devices = controller.get_state()["devices"]

        if kind_l == "json":
            filename = f"max_ip_finder_{stamp}.json"
            file_types = ("JSON files (*.json)", "All files (*.*)")
            content = _export_json(devices)
        else:
            filename = f"max_ip_finder_{stamp}.csv"
            file_types = ("CSV files (*.csv)", "All files (*.*)")
            content = _export_csv(devices)

        if _active_window is None:
            return {"ok": False, "error": "Desktop dialog unavailable."}
        try:
            import webview  # type: ignore

            save_dialog = getattr(webview, "FileDialog", None)
            dialog_type = save_dialog.SAVE if save_dialog else webview.SAVE_DIALOG
            result = _active_window.create_file_dialog(
                dialog_type,
                save_filename=filename,
                file_types=file_types,
            )
            if not result:
                return {"ok": False, "cancelled": True}
            target_path = Path(result if isinstance(result, str) else result[0])
            target_path.write_bytes(content)
            return {"ok": True, "path": str(target_path)}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def open_data_folder(self) -> dict[str, Any]:
        return _open_data_folder()

    def relaunch_admin(self) -> dict[str, Any]:
        return _relaunch_as_admin()


class AppHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send(
        self,
        code: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        if length > 1024 * 1024:
            raise ValueError("Payload too large")
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/app-info":
            return self._send(
                HTTPStatus.OK,
                _json_bytes({
                    "name": APP_NAME,
                    "version": APP_VERSION,
                    "platform": sys.platform,
                    "is_macos": sys.platform == "darwin",
                    "is_windows": os.name == "nt",
                    "is_admin": is_admin(),
                    "is_desktop": _desktop_mode,
                    "is_frozen": bool(getattr(sys, "frozen", False)),
                    "data_dir": str(get_user_data_dir()),
                    "custom_oui_path": str(get_custom_oui_path()),
                }),
                "application/json; charset=utf-8",
            )

        if path == "/api/adapters":
            return self._send(HTTPStatus.OK, _json_bytes(controller.get_adapters()), "application/json; charset=utf-8")

        if path == "/api/state":
            return self._send(HTTPStatus.OK, _json_bytes(controller.get_state()), "application/json; charset=utf-8")

        if path == "/api/reference":
            return self._send(
                HTTPStatus.OK,
                _json_bytes({
                    "factory_defaults": FACTORY_DEFAULTS,
                    "oui_count": len(INDUSTRIAL_OUIS),
                    "ports": [{"port": p, "label": n, "category": c} for p, n, c in INDUSTRIAL_TCP_PORTS],
                }),
                "application/json; charset=utf-8",
            )

        if path == "/api/export/csv":
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            data = _export_csv(controller.get_state()["devices"])
            return self._send(
                HTTPStatus.OK,
                data,
                "text/csv; charset=utf-8",
                {"Content-Disposition": f'attachment; filename="max_ip_finder_{stamp}.csv"'},
            )

        if path == "/api/export/json":
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            data = _export_json(controller.get_state()["devices"])
            return self._send(
                HTTPStatus.OK,
                data,
                "application/json; charset=utf-8",
                {"Content-Disposition": f'attachment; filename="max_ip_finder_{stamp}.json"'},
            )

        rel = "index.html" if path in ("/", "") else urllib.parse.unquote(path.lstrip("/"))
        target = (UI_DIR / rel).resolve()
        try:
            target.relative_to(UI_DIR)
        except ValueError:
            return self._send(HTTPStatus.FORBIDDEN, b"Forbidden", "text/plain; charset=utf-8")
        if not target.is_file():
            return self._send(HTTPStatus.NOT_FOUND, b"Not found", "text/plain; charset=utf-8")

        ctype, _ = mimetypes.guess_type(str(target))
        if not ctype:
            ctype = "application/octet-stream"
        if ctype.startswith(("text/", "application/javascript", "application/json")):
            ctype += "; charset=utf-8"
        return self._send(HTTPStatus.OK, target.read_bytes(), ctype)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json()
        except Exception as exc:
            return self._send(HTTPStatus.BAD_REQUEST, _json_bytes({"ok": False, "error": str(exc)}), "application/json; charset=utf-8")

        if path == "/api/scan/start":
            res = controller.start_scan(
                adapter_id=str(body.get("adapter_id", "")),
                mode=str(body.get("mode", "quick")),
                custom_range=str(body.get("custom_range", "")),
            )
            return self._send(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST, _json_bytes(res), "application/json; charset=utf-8")

        if path == "/api/scan/stop":
            return self._send(HTTPStatus.OK, _json_bytes(controller.stop_scan()), "application/json; charset=utf-8")

        if path == "/api/devices/clear":
            controller.clear_devices()
            return self._send(HTTPStatus.OK, _json_bytes({"ok": True}), "application/json; charset=utf-8")

        if path == "/api/devices/verify":
            res = controller.verify_device(str(body.get("key", "")), str(body.get("adapter_id", "")))
            return self._send(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST, _json_bytes(res), "application/json; charset=utf-8")

        if path == "/api/devices/verify-all":
            res = controller.start_verify_all(str(body.get("adapter_id", "")))
            return self._send(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST, _json_bytes(res), "application/json; charset=utf-8")

        if path == "/api/devices/note":
            controller.set_note(str(body.get("key", "")), str(body.get("note", "")))
            return self._send(HTTPStatus.OK, _json_bytes({"ok": True}), "application/json; charset=utf-8")

        if path == "/api/open-url":
            url = str(body.get("url", "")).strip()
            if url.startswith(("http://", "https://")):
                webbrowser.open(url)
                return self._send(HTTPStatus.OK, _json_bytes({"ok": True}), "application/json; charset=utf-8")
            return self._send(HTTPStatus.BAD_REQUEST, _json_bytes({"ok": False, "error": "Invalid URL"}), "application/json; charset=utf-8")

        if path == "/api/open-data-folder":
            res = _open_data_folder()
            return self._send(HTTPStatus.OK if res.get("ok") else HTTPStatus.INTERNAL_SERVER_ERROR, _json_bytes(res), "application/json; charset=utf-8")

        if path == "/api/relaunch-admin":
            res = _relaunch_as_admin()
            return self._send(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST, _json_bytes(res), "application/json; charset=utf-8")

        return self._send(HTTPStatus.NOT_FOUND, _json_bytes({"ok": False, "error": "Unknown endpoint"}), "application/json; charset=utf-8")


def start_server(port: int = 0) -> tuple[ThreadingHTTPServer, str]:
    global _active_server
    server = ThreadingHTTPServer(("127.0.0.1", port), AppHandler)
    _active_server = server
    actual_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{actual_port}/"


def _safe_print(msg: str) -> None:
    try:
        if sys.stdout is not None:
            print(msg)
    except Exception:
        pass


def _show_fatal_error(msg: str) -> None:
    try:
        log_dir = get_user_data_dir() / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        (log_dir / f"error_{stamp}.log").write_text(msg, encoding="utf-8")
    except Exception:
        pass
    _safe_print(msg)
    if getattr(sys, "frozen", False) and os.name == "nt":
        try:
            short = msg if len(msg) < 1200 else msg[:1200] + "\n..."
            ctypes.windll.user32.MessageBoxW(0, short, f"{APP_NAME} — Error", 0x10)
        except Exception:
            pass


def run_cli_scan(adapter_query: str, mode: str, custom_range: str, verify: bool) -> int:
    import time

    info = controller.get_adapters()
    st_np = info["npcap"]
    print(f"{APP_NAME} v{APP_VERSION} — {st_np['mode_label']}")
    chosen_id = ""
    for ad in info["adapters"]:
        tag = "[UP]" if ad["is_up"] else "[DOWN]"
        print(f"  {tag} {ad['name']} | {ad['description']} | IP={ad['ip'] or '-'} | MAC={ad['mac']} | Npcap={ad['has_npcap']}")
        if adapter_query and (adapter_query.lower() in ad["name"].lower() or adapter_query.lower() in ad["description"].lower()):
            chosen_id = ad["id"]
    if not chosen_id and info["adapters"]:
        chosen_id = info["adapters"][0]["id"]

    res = controller.start_scan(chosen_id, mode, custom_range)
    if not res.get("ok"):
        print("Error:", res.get("error"))
        return 1
    print(f"\nScanning on '{res['adapter']}' (mode={mode})...")
    while controller.get_state()["running"]:
        time.sleep(0.25)

    st = controller.get_state()
    print(f"Done in {st['elapsed_sec']}s | TX={st['packets_sent']} RX={st['packets_recv']} | found={len(st['devices'])}")
    if st["notice"]:
        print("NOTE:", st["notice"])
    if st["error"]:
        print("ERROR:", st["error"])
        return 2
    for d in st["devices"]:
        if verify and d.get("ip"):
            vr = controller.verify_device(d["key"], chosen_id)
            if vr.get("ok"):
                d = vr["device"]
        ports = ", ".join(f"{p['port']}({p['label']})" for p in d.get("port_labels", []))
        sub = d.get("subnet", {})
        print(
            f"  IP={d.get('ip') or '-':15s} | MAC={d.get('mac') or '-':17s} | "
            f"{d.get('vendor')} [{d.get('category')}] | src={','.join(d.get('sources', []))} | "
            f"ping={d.get('ping_ms')}ms | ports=[{ports}] | subnet={sub.get('status')}"
        )
    return 0


def _ensure_offline_ssl_stub() -> None:
    """Provide a minimal stub if OpenSSL/ssl is excluded from the offline bundle.

    Max Ip Finder serves only local http://127.0.0.1 and never uses HTTPS/TLS in Python;
    pywebview imports `ssl` unconditionally solely for its unused optional SSL server.
    """
    try:
        import ssl  # noqa: F401
    except ImportError:
        import types

        stub = types.ModuleType("ssl")
        stub.HAS_SNI = False
        stub.CERT_NONE = 0
        stub.CERT_OPTIONAL = 1
        stub.CERT_REQUIRED = 2
        stub.PROTOCOL_TLS_SERVER = 0
        stub.PROTOCOL_TLS_CLIENT = 0

        class _DisabledSSLContext:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                raise RuntimeError("TLS/SSL is disabled in the offline Max Ip Finder build.")

        stub.SSLContext = _DisabledSSLContext  # type: ignore[attr-defined]
        stub.SSLError = OSError  # type: ignore[attr-defined]
        sys.modules["ssl"] = stub


def run_self_test(port: int, out_path_str: str) -> int:
    import urllib.request

    _ensure_offline_ssl_stub()
    server, url = start_server(port)
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        html = opener.open(url, timeout=5).read().decode("utf-8")
        css = opener.open(url + "styles.css", timeout=5).read().decode("utf-8")
        js = opener.open(url + "app.js", timeout=5).read().decode("utf-8")
        logo = opener.open(url + "logo.png", timeout=5).read()
        app_info = json.loads(opener.open(url + "api/app-info", timeout=5).read())
        adapters = json.loads(opener.open(url + "api/adapters", timeout=5).read())
        ref = json.loads(opener.open(url + "api/reference", timeout=5).read())
        csv_data = opener.open(url + "api/export/csv", timeout=5).read()
        json_data = json.loads(opener.open(url + "api/export/json", timeout=5).read())

        # Verify desktop window stack imports cleanly (catches over-aggressive PyInstaller excludes)
        webview_ok = False
        webview_err = ""
        try:
            import hashlib
            import uuid
            import webview  # type: ignore

            if os.name == "nt":
                import webview.platforms.edgechromium  # noqa: F401
                import webview.platforms.winforms  # noqa: F401
                import clr  # noqa: F401
            elif sys.platform == "darwin":
                import webview.platforms.cocoa  # noqa: F401

            _ = hashlib.sha256(b"max-ip-finder").hexdigest()
            _ = str(uuid.uuid4())
            webview_ok = callable(getattr(webview, "create_window", None))
        except Exception as exc:
            webview_err = repr(exc)

        ok = (
            APP_NAME in html
            and "--accent" in css
            and "/api/scan/start" in js
            and "filterChips" not in html
            and len(logo) > 200
            and app_info.get("name") == APP_NAME
            and app_info.get("version") == APP_VERSION
            and b"IP Address" in csv_data
            and json_data.get("application") == APP_NAME
            and ref.get("oui_count", 0) > 40
            and len(ref.get("factory_defaults", [])) >= 15
            and webview_ok
        )
        result = {
            "ok": ok,
            "name": APP_NAME,
            "version": APP_VERSION,
            "frozen": bool(getattr(sys, "frozen", False)),
            "webview_ok": webview_ok,
            "webview_err": webview_err,
            "ui_dir": str(UI_DIR),
            "logo_bytes": len(logo),
            "npcap_mode": adapters["npcap"]["mode_label"],
            "npcap_ready": adapters["npcap"]["ready"],
            "npcap_restricted": adapters["npcap"]["restricted"],
            "adapters": len(adapters["adapters"]),
            "ouis": ref["oui_count"],
            "ports": len(ref["ports"]),
            "defaults": len(ref["factory_defaults"]),
            "data_dir": app_info["data_dir"],
        }
        if out_path_str:
            out_path = Path(out_path_str)
        else:
            out_dir = get_user_data_dir() / "logs"
            out_dir.mkdir(parents=True, exist_ok=True)
            out_path = out_dir / "selftest.json"
        out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        _safe_print(json.dumps(result))
        return 0 if ok else 1
    except Exception as exc:
        _show_fatal_error(f"Self-test failed: {traceback.format_exc() or exc}")
        return 1
    finally:
        server.shutdown()


def main() -> int:
    global _active_window, _desktop_mode

    parser = argparse.ArgumentParser(description=f"{APP_NAME} — Industrial PLC, Drive, HMI & DCS IP/MAC Discovery")
    parser.add_argument("--web", action="store_true", help="Open UI in your default web browser")
    parser.add_argument("--port", type=int, default=0, help="Local HTTP port (default: auto)")
    parser.add_argument("--cli-scan", action="store_true", help="Run a headless CLI scan")
    parser.add_argument("--adapter", default="", help="Adapter name substring for --cli-scan")
    parser.add_argument("--mode", default="quick", choices=["quick", "full192", "custom"], help="Scan mode for --cli-scan")
    parser.add_argument("--range", default="", help="Custom CIDR/range for --mode custom")
    parser.add_argument("--verify", action="store_true", help="Verify ping and ports in --cli-scan")
    parser.add_argument("--self-test", action="store_true", help="Verify bundled UI, API, and exports then exit")
    parser.add_argument("--selftest-out", default="", help="Output JSON path for --self-test")
    parser.add_argument("--allow-relaunch", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.cli_scan:
        return run_cli_scan(args.adapter, args.mode, args.range, args.verify)

    if args.self_test:
        return run_self_test(args.port, args.selftest_out)

    _configure_windows_identity()

    if not args.web and not args.allow_relaunch:
        if not _acquire_single_instance():
            return 0
    elif args.allow_relaunch:
        import time
        time.sleep(0.35)
        _acquire_single_instance()

    server, url = start_server(args.port)
    _safe_print(f"{APP_NAME} running at {url}")

    if not args.web:
        try:
            _ensure_offline_ssl_stub()
            import webview  # type: ignore

            _desktop_mode = True
            icon_path = ROOT_DIR / "assets" / "max_ip_finder.ico"
            api = DesktopApi()
            _active_window = webview.create_window(
                WINDOW_TITLE,
                url,
                js_api=api,
                width=1360,
                height=860,
                min_size=(980, 640),
                text_select=True,
                background_color="#0f1419",
            )
            if os.name == "nt" and icon_path.is_file():
                try:
                    webview.start(icon=str(icon_path))
                except TypeError:
                    webview.start()
            else:
                webview.start()
            controller.stop_scan()
            server.shutdown()
            _release_single_instance()
            return 0
        except Exception as exc:
            _desktop_mode = False
            _safe_print(f"Desktop window unavailable ({exc}); opening in browser instead.")

    webbrowser.open(url)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        controller.stop_scan()
        server.shutdown()
        _release_single_instance()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        _show_fatal_error(traceback.format_exc())
        _release_single_instance()
        sys.exit(1)
