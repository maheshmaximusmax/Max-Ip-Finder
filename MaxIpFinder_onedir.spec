# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs

datas = [
    ('ui', 'ui'),
    ('assets/max_ip_finder.ico', 'assets'),
]
binaries = []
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
    'clr',
    'pythonnet',
    'clr_loader',
    'clr_loader.netfx',
    'webview',
    'webview.http',
    'webview.platforms.edgechromium',
    'webview.platforms.winforms',
]

# Collect only runtime data/DLLs (avoid collect_all pulling unused platform modules/tests)
for pkg in ('webview', 'pythonnet', 'clr_loader'):
    datas += collect_data_files(pkg, include_py_files=False)
    binaries += collect_dynamic_libs(pkg)

DROP_DATA_SUBSTRINGS = (
    'pywebview-android.jar',
    'Python.Runtime.xml',
    '__pycache__',
    '.pdb',
    'LICENSE',
    'AUTHORS',
)

DROP_BINARY_BASENAMES = {
    'libssl-3.dll',
    'libcrypto-3.dll',
    '_ssl.pyd',
    '_lzma.pyd',
    '_bz2.pyd',
    '_zstd.pyd',
    '_decimal.pyd',
    '_asyncio.pyd',
    '_sqlite3.pyd',
    '_testcapi.pyd',
    '_testinternalcapi.pyd',
    '_overlapped.pyd',
}

a = Analysis(
    ['app.py'],
    pathex=[],
    binaries=binaries,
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
        'tarfile', 'lzma', 'bz2', 'asyncio', 'ssl', 'multiprocessing',
        'webview.platforms.android', 'webview.platforms.cocoa',
        'webview.platforms.gtk', 'webview.platforms.qt',
        'webview.platforms.mshtml', 'webview.platforms.cef',
        'gi', 'qtpy', 'PyQt5', 'PyQt6', 'PySide2', 'PySide6',
    ],
    noarchive=False,
    optimize=2,
)

a.datas = [
    d for d in a.datas
    if not any(s.lower() in d[0].lower() for s in DROP_DATA_SUBSTRINGS)
]
a.binaries = [
    b for b in a.binaries
    if b[0].replace('\\', '/').split('/')[-1].lower() not in DROP_BINARY_BASENAMES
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
    icon='assets/max_ip_finder.ico',
    version='file_version_info.txt',
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name='Max Ip Finder',
)
