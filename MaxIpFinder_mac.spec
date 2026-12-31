# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_data_files

datas = [
    ('ui', 'ui'),
    ('assets/logo_256.png', 'assets'),
]
hiddenimports = [
    'psutil',
    'engine',
    'engine.enrich',
    'engine.npcap_layer',
    'engine.net_adapters',
    'engine.oui_db',
    'engine.protocols',
    'engine.scanner',
    'bottle',
    'webview',
    'webview.http',
    'webview.platforms.cocoa',
    'objc',
    'Foundation',
    'AppKit',
    'WebKit',
]

datas += collect_data_files('webview', include_py_files=False)

DROP_DATA_SUBSTRINGS = (
    'pywebview-android.jar',
    'win-arm64',
    'win-x64',
    'win-x86',
    'Microsoft.Web.WebView2',
    '__pycache__',
    'LICENSE',
    'AUTHORS',
)

a = Analysis(
    ['app.py'],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'matplotlib', 'numpy', 'scipy', 'pandas', 'torch', 'tensorflow',
        'PIL', 'cv2', 'tkinter', 'customtkinter', 'flask', 'pymodbus', 'pytest',
        'openpyxl', 'rich', 'pygments', 'cryptography',
        'jinja2', 'markupsafe', 'setuptools', 'pkg_resources', 'wheel',
        'tomli', 'zipp', 'unittest', 'pydoc', 'doctest', 'pdb', 'difflib',
        'xmlrpc', 'ftplib', 'imaplib', 'poplib', 'smtplib', 'sqlite3',
        'tarfile', 'lzma', 'bz2', 'asyncio', 'multiprocessing',
        'clr', 'pythonnet', 'clr_loader',
        'webview.platforms.android', 'webview.platforms.edgechromium',
        'webview.platforms.winforms', 'webview.platforms.mshtml',
        'webview.platforms.gtk', 'webview.platforms.qt', 'webview.platforms.cef',
        'gi', 'qtpy', 'PyQt5', 'PyQt6', 'PySide2', 'PySide6',
    ],
    noarchive=False,
    optimize=2,
)

a.datas = [
    d for d in a.datas
    if not any(s.lower() in d[0].lower() for s in DROP_DATA_SUBSTRINGS)
]

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='Max Ip Finder',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name='Max Ip Finder',
)

app = BUNDLE(
    coll,
    name='Max Ip Finder.app',
    icon='assets/max_ip_finder.icns',
    bundle_identifier='com.maxengineering.maxipfinder',
    version='1.2.0',
    info_plist={
        'CFBundleName': 'Max Ip Finder',
        'CFBundleDisplayName': 'Max Ip Finder',
        'CFBundleShortVersionString': '1.2.0',
        'CFBundleVersion': '1.2.0',
        'NSHighResolutionCapable': True,
        'LSMinimumSystemVersion': '11.0',
        'NSLocalNetworkUsageDescription': (
            'Max Ip Finder scans your connected Ethernet or Wi-Fi network to discover '
            'IP addresses, MAC addresses, and open industrial ports.'
        ),
        'NSHumanReadableCopyright': 'Copyright (c) 2026 Max Engineering Tools',
    },
)
