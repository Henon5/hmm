#!/usr/bin/env python3
"""
Phone Remote v6.0 — Control your Windows PC from any phone browser.

Fixes in v6.0 (see README.md / CHANGELOG.md):
  #1  LAN discovery: enumerate ALL local IPs (Wi-Fi/Ethernet/hotspot), show all URLs + QR
  #2  is_local_client(): proper subnet check via ipaddress + IPv6 handling
  #3  Service worker: network-first for HTML (no stale cached page)
  #4  Touchscreen/mouse: drag, scroll, right-click, double-tap, pinch-zoom, touchpad mode
  #5  Security: session-token auth on every /api/*, PIN rate-limiting
  #6  .gitignore for settings/history (see .gitignore)
  #7  instant_paste(): base64 PowerShell (no injection, full Unicode)
  #8  launch_app(): allowlist + subprocess (no keystroke simulation)
  #9  get_json(silent=True) guards on all routes
  #10 Logging instead of bare `except: pass`
  #11 Cached mss instance, monitor selection, letterbox-aware click mapping
  #12 /api/update: backup + syntax check + size limit + auth
  #13 load_settings(): backup corrupt file instead of silently resetting PIN
  #14 XSS fix: escape history HTML
  #15 tests/ (see tests/test_phone_remote.py)
  #16 README.md / CHANGELOG.md
  #17 requirements.txt (pinned)
  #18 CLI args (--host/--port/--pin/--no-admin), logging, RES_MAP fix
  #19 BuildEXE.bat / GetUpdate.bat: pinned deps, log files
  #20 Accessibility: allow scaling, 44px touch targets, ARIA labels
"""
import sys
import os
import threading
import socket
import time
import random
import io
import base64
import subprocess
import json
import datetime
import argparse
import ipaddress
import secrets
import logging
import shutil
import py_compile
from collections import defaultdict

VERSION = "6.0"
APP_DIR = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, 'frozen', False) else __file__))
SETTINGS_FILE = os.path.join(APP_DIR, "PhoneRemote_settings.json")
HISTORY_FILE = os.path.join(APP_DIR, "PhoneRemote_history.txt")
LOG_FILE = os.path.join(APP_DIR, "PhoneRemote.log")
MAX_UPDATE_BYTES = 500 * 1024  # 500 KB cap for /api/update
TOKEN_TTL_SECONDS = 12 * 60 * 60  # 12h session tokens
PIN_MAX_ATTEMPTS = 5
PIN_LOCKOUT_SECONDS = 60

DEFAULT_SETTINGS = {
    "auto_start": True, "auto_connect": True, "background_mode": True,
    "allow_remote": True, "allow_local": True, "screen_mirror": True,
    "save_history": True, "pin": "", "resolution": "480p", "monitor": 1,
}

# ---------------------------------------------------------------- logging (#10)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("PhoneRemote")

# ---------------------------------------------------------------- settings (#13)
def load_settings():
    """Load settings; on corrupt JSON, back up the bad file instead of wiping the PIN."""
    try:
        with open(SETTINGS_FILE, 'r', encoding='utf-8') as f:
            s = json.load(f)
            for k, v in DEFAULT_SETTINGS.items():
                if k not in s:
                    s[k] = v
            return s
    except FileNotFoundError:
        log.info("No settings file found; creating defaults.")
        save_settings(DEFAULT_SETTINGS)
        return DEFAULT_SETTINGS.copy()
    except Exception as e:
        log.warning("Settings file corrupt (%s); backing up and using defaults.", e)
        try:
            backup = SETTINGS_FILE + f".corrupt-{datetime.datetime.now():%Y%m%d%H%M%S}.bak"
            shutil.copy2(SETTINGS_FILE, backup)
            log.warning("Corrupt settings backed up to %s", backup)
        except Exception:
            log.exception("Could not back up corrupt settings file")
        save_settings(DEFAULT_SETTINGS)
        return DEFAULT_SETTINGS.copy()

def save_settings(s):
    try:
        tmp = SETTINGS_FILE + ".tmp"
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(s, f, indent=2)
        os.replace(tmp, SETTINGS_FILE)  # atomic replace
    except Exception:
        log.exception("Failed to save settings")

settings = load_settings()

# ---------------------------------------------------------------- admin / firewall (#10, #18)
def ensure_admin():
    """Re-launch elevated on Windows only. Skipped via --no-admin / env / non-Windows / tests."""
    if os.environ.get("PHONEREMOTE_NO_ADMIN") == "1":
        return
    if sys.platform != "win32":
        return
    try:
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            log.info("Not admin; requesting elevation.")
            ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, " ".join(sys.argv), None, 1)
            sys.exit(0)
    except SystemExit:
        raise
    except Exception:
        log.exception("ensure_admin failed (continuing without elevation)")

def add_firewall_rule(port=5000):
    """Allow inbound TCP on Private+Public profiles (fixes Public Wi-Fi blocking)."""
    if sys.platform != "win32":
        return
    try:
        # Delete stale rule first so profile changes take effect, then re-add for all profiles.
        subprocess.run(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', 'name=PhoneRemote'],
                       capture_output=True, creationflags=0x08000000)
        r = subprocess.run(['netsh', 'advfirewall', 'firewall', 'add', 'rule',
                            'name=PhoneRemote', 'dir=in', 'action=allow', 'protocol=TCP',
                            f'localport={port}', 'profile=any'],
                           capture_output=True, creationflags=0x08000000)
        if r.returncode != 0:
            log.warning("Firewall rule add returned %s: %s", r.returncode, r.stderr.decode(errors="ignore")[:300])
        else:
            log.info("Firewall rule added for port %s (all profiles).", port)
    except Exception:
        log.exception("Failed to add firewall rule")

def set_auto_start(enable):
    if sys.platform != "win32":
        return
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                             r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_ALL_ACCESS)
        exe = sys.executable if getattr(sys, 'frozen', False) else os.path.abspath(__file__)
        if enable:
            winreg.SetValueEx(key, "PhoneRemote", 0, winreg.REG_SZ, f'"{exe}"')
        else:
            try:
                winreg.DeleteValue(key, "PhoneRemote")
            except Exception:
                pass
        winreg.CloseKey(key)
    except Exception:
        log.exception("set_auto_start failed")

# ---------------------------------------------------------------- imports (Flask/pynput/mss)
from flask import Flask, request, render_template_string, jsonify, send_file, g

# pynput is the keyboard/mouse backend. It is optional so the app and its test
# suite can run headless (CI, Linux, no input devices) without it installed.
HAS_INPUT = False
try:
    from pynput.keyboard import Controller as _KBController, Key
    from pynput.mouse import Controller as MC, Button
    HAS_INPUT = True
except Exception:
    log.warning("pynput not available; keyboard/mouse input disabled.")
    class _Stub:
        def __getattr__(self, name):
            return name
    Key = _Stub()
    MC = None
    Button = None
    class _KBController:
        def __getattr__(self, name):
            return lambda *a, **k: None

HAS_SCREEN = False
try:
    import mss
    from PIL import Image, ImageDraw
    HAS_SCREEN = True
except Exception:
    log.warning("mss/Pillow not available; screen mirror disabled.")

try:
    import qrcode  # optional, for QR codes (#1)
    HAS_QR = True
except Exception:
    HAS_QR = False

app = Flask(__name__)
kb = _KBController()
mouse = MC() if MC else None
PIN = settings.get("pin", "") or str(random.randint(100000, 999999))
settings["pin"] = PIN
save_settings(settings)
SRES = (1920, 1080)
ICON_BYTES = None
SERVER_IP = '127.0.0.1'
SERVER_IPS = ['127.0.0.1']
connected_devices = {}  # ip -> last_seen timestamp (#18: expiry)
device_lock = threading.Lock()
connection_status = "starting"
history_lock = threading.Lock()

RES_MAP = {"480p": (854, 480), "720p": (1280, 720), "768p": (1366, 768), "1080p": (1920, 1080)}
RES_QUAL = {"480p": 45, "720p": 55, "768p": 55, "1080p": 65}

# Cached mss instance (#11) — one per thread, reused across frames.
_mss_local = threading.local()
def _get_sct():
    if not hasattr(_mss_local, 'sct'):
        _mss_local.sct = mss.mss()
    return _mss_local.sct

def _detect_screen():
    global SRES
    if HAS_SCREEN:
        try:
            with mss.mss() as sct:
                if len(sct.monitors) > 1:
                    m = sct.monitors[1]
                    SRES = (m['width'], m['height'])
        except Exception:
            log.exception("Screen detection failed")

_detect_screen()
if HAS_SCREEN:
    try:
        img = Image.new('RGB', (192, 192), '#0a0a0a')
        d = ImageDraw.Draw(img)
        d.rounded_rectangle([16, 40, 176, 152], radius=18, fill='#00ff88')
        d.rounded_rectangle([28, 55, 164, 137], radius=10, fill='#000')
        buf = io.BytesIO(); img.save(buf, format='PNG')
        ICON_BYTES = buf.getvalue()
    except Exception:
        log.exception("Icon generation failed")

SK = {
    'enter': Key.enter, 'backspace': Key.backspace, 'tab': Key.tab,
    'esc': Key.esc, 'space': Key.space, 'up': Key.up, 'down': Key.down,
    'left': Key.left, 'right': Key.right, 'delete': Key.delete,
    'f1': Key.f1, 'f2': Key.f2, 'f3': Key.f3, 'f4': Key.f4,
    'f5': Key.f5, 'f6': Key.f6, 'f7': Key.f7, 'f8': Key.f8,
    'f9': Key.f9, 'f10': Key.f10, 'f11': Key.f11, 'f12': Key.f12,
    'home': Key.home, 'end': Key.end, 'pgup': Key.page_up, 'pgdn': Key.page_down, 'insert': Key.insert,
}
CB = {
    'win': [Key.cmd], 'win_d': [Key.cmd, 'd'], 'win_e': [Key.cmd, 'e'],
    'win_l': [Key.cmd, 'l'], 'win_r': [Key.cmd, 'r'], 'win_tab': [Key.cmd, Key.tab],
    'win_i': [Key.cmd, 'i'], 'win_s': [Key.cmd, Key.shift, 's'],
    'win_a': [Key.cmd, 'a'], 'win_v': [Key.cmd, 'v'],
    'alt_tab': [Key.alt, Key.tab], 'alt_f4': [Key.alt, Key.f4],
    'ctrl_c': [Key.ctrl, 'c'], 'ctrl_v': [Key.ctrl, 'v'], 'ctrl_z': [Key.ctrl, 'z'],
    'ctrl_a': [Key.ctrl, 'a'], 'ctrl_s': [Key.ctrl, 's'], 'ctrl_x': [Key.ctrl, 'x'],
    'ctrl_y': [Key.ctrl, 'y'], 'ctrl_w': [Key.ctrl, 'w'], 'ctrl_t': [Key.ctrl, 't'],
    'ctrl_n': [Key.ctrl, 'n'], 'ctrl_f': [Key.ctrl, 'f'], 'ctrl_p': [Key.ctrl, 'p'],
    'ctrl_shift_esc': [Key.ctrl, Key.shift, Key.esc],
}
MK = {
    'play': Key.media_play_pause, 'volup': Key.media_volume_up,
    'voldn': Key.media_volume_down, 'mute': Key.media_volume_mute,
    'next': Key.media_next, 'prev': Key.media_previous,
}
# Allowlist for launch (#8) — name -> (executable, args). No arbitrary strings.
LAUNCH_ALLOWLIST = {
    'cmd': ('cmd.exe', []), 'powershell': ('powershell.exe', []),
    'notepad': ('notepad.exe', []), 'calc': ('calc.exe', []),
    'mspaint': ('mspaint.exe', []), 'explorer': ('explorer.exe', []),
    'taskmgr': ('taskmgr.exe', []), 'chrome': ('chrome.exe', []),
    'msedge': ('msedge.exe', []), 'code': ('code.exe', []),
}

# ---------------------------------------------------------------- networking (#1, #2)
def get_all_ips():
    """Enumerate ALL non-loopback IPv4 addresses (Wi-Fi, Ethernet, hotspot, VPN)."""
    ips = []
    try:
        hostname = socket.gethostname()
        for ip in socket.gethostbyname_ex(hostname)[2]:
            if not ip.startswith('127.') and ip not in ips:
                ips.append(ip)
    except Exception:
        log.exception("gethostbyname_ex failed")
    # Also probe via UDP to catch the default-route interface.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('10.255.255.255', 1))
        ip = s.getsockname()[0]
        s.close()
        if not ip.startswith('127.') and ip not in ips:
            ips.insert(0, ip)
    except Exception:
        pass
    return ips or ['127.0.0.1']

def get_ip():
    """Primary IP (default-route interface). Kept for backward compat."""
    ips = get_all_ips()
    return ips[0] if ips else '127.0.0.1'

def _normalize_ip(ip):
    """Strip IPv4-mapped IPv6 prefix (::ffff:192.168.1.1 -> 192.168.1.1)."""
    if not ip:
        return ''
    ip = ip.strip()
    if ip.lower().startswith('::ffff:'):
        ip = ip[7:]
    return ip

def is_local_ip(client_ip, server_ips=None):
    """True if client_ip is on the same /24 (or /16 for 10.x) as any server IP, or loopback."""
    client_ip = _normalize_ip(client_ip)
    if not client_ip or client_ip.startswith('127.'):
        return True
    if server_ips is None:
        server_ips = SERVER_IPS
    try:
        cip = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    for sip in server_ips:
        sip = _normalize_ip(sip)
        try:
            sip_addr = ipaddress.ip_address(sip)
        except ValueError:
            continue
        if cip.version != sip_addr.version:
            continue
        # Same /24 for 192.168/172.16-31, same /16 for 10.x — matches home/hotspot layouts.
        if str(cip).startswith('10.'):
            if str(cip).split('.')[0] == str(sip_addr).split('.')[0] and \
               str(cip).split('.')[1] == str(sip_addr).split('.')[1]:
                return True
        else:
            if str(cip).rsplit('.', 1)[0] == str(sip_addr).rsplit('.', 1)[0]:
                return True
    return False

def has_internet():
    """Best-effort connectivity check (DNS + TCP). False negatives possible on filtered nets."""
    for host, port in (('8.8.8.8', 53), ('1.1.1.1', 53)):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect((host, port))
            s.close()
            return True
        except Exception:
            continue
    return False

def is_local_client():
    try:
        return is_local_ip(request.remote_addr or '', SERVER_IPS)
    except Exception:
        log.exception("is_local_client failed")
        return False

def map_tap_to_screen_coords(tap_x_pct, tap_y_pct, img_w, img_h, screen_w, screen_h):
    """
    Map a tap (percent of the *element* box) to PC pixel coords, accounting for
    `object-fit: contain` letterboxing (#4, #11). Pure function — unit-tested.
    Returns (x, y) clamped to screen bounds.
    """
    # Compute the actual displayed image rect inside the element box.
    scale = min(img_w / screen_w, img_h / screen_h) if screen_w and screen_h else 1
    disp_w = screen_w * scale
    disp_h = screen_h * scale
    off_x = (img_w - disp_w) / 2
    off_y = (img_h - disp_h) / 2
    px = tap_x_pct / 100 * img_w
    py = tap_y_pct / 100 * img_h
    # Convert element-box pixels -> screen pixels.
    sx = (px - off_x) / scale if scale else 0
    sy = (py - off_y) / scale if scale else 0
    sx = max(0, min(int(sx), screen_w - 1))
    sy = max(0, min(int(sy), screen_h - 1))
    return sx, sy

def escape_html(s):
    """Escape HTML for safe innerHTML insertion (#14)."""
    return (str(s).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            .replace('"', '&quot;').replace("'", '&#x27;'))

# ---------------------------------------------------------------- auth (#5)
_tokens = {}  # token -> expiry timestamp
_tokens_lock = threading.Lock()
_pin_attempts = defaultdict(list)  # ip -> [timestamps]

def issue_token():
    tok = secrets.token_urlsafe(32)
    with _tokens_lock:
        _tokens[tok] = time.time() + TOKEN_TTL_SECONDS
    return tok

def is_token_valid(tok):
    if not tok:
        return False
    with _tokens_lock:
        exp = _tokens.get(tok)
        if exp is None:
            return False
        if exp < time.time():
            _tokens.pop(tok, None)
            return False
        return True

def get_auth_token():
    """Token from X-Auth-Token header, Authorization: Bearer, or ?token= (last resort)."""
    tok = request.headers.get('X-Auth-Token') or request.headers.get('Authorization', '')
    if tok.lower().startswith('bearer '):
        tok = tok[7:]
    if not tok:
        tok = request.args.get('token', '')
    return tok

def require_auth(f):
    from functools import wraps
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not is_token_valid(get_auth_token()):
            return jsonify(ok=False, error="unauthorized"), 401
        return f(*args, **kwargs)
    return wrapper

def pin_rate_limited(ip):
    """True if this IP has too many recent PIN failures."""
    now = time.time()
    with _tokens_lock:
        attempts = [t for t in _pin_attempts[ip] if now - t < PIN_LOCKOUT_SECONDS]
        _pin_attempts[ip] = attempts
        return len(attempts) >= PIN_MAX_ATTEMPTS

def record_pin_failure(ip):
    with _tokens_lock:
        _pin_attempts[ip].append(time.time())

def record_pin_success(ip):
    with _tokens_lock:
        _pin_attempts.pop(ip, None)

def get_json_safe():
    """Always returns a dict, never None / 500 (#9)."""
    try:
        d = request.get_json(silent=True)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}

# ---------------------------------------------------------------- input helpers
def do_combo(n):
    ks = CB.get(n, [])
    if not ks:
        return
    for k in ks:
        kb.press(k)
    time.sleep(0.03)
    for k in reversed(ks):
        kb.release(k)

def launch_app(a):
    """Launch via allowlist + subprocess (#8). Raises ValueError on unknown app."""
    if a not in LAUNCH_ALLOWLIST:
        raise ValueError(f"Unknown app: {a!r}")
    exe, args = LAUNCH_ALLOWLIST[a]
    log.info("Launching %s (%s %s)", a, exe, args)
    subprocess.Popen([exe] + args, creationflags=0x08000000 if sys.platform == "win32" else 0)

def instant_paste(text):
    """Set clipboard via base64 PowerShell (no injection, full Unicode) then Ctrl+V (#7)."""
    if not text:
        return
    # Try pyperclip first (cleanest, cross-platform).
    try:
        import pyperclip
        pyperclip.copy(text)
        time.sleep(0.03)
        kb.press(Key.ctrl); kb.press('v')
        time.sleep(0.02)
        kb.release('v'); kb.release(Key.ctrl)
        return
    except Exception:
        pass
    # Fallback: base64 UTF-16LE -> PowerShell decode -> Set-Clipboard. No string interpolation of user text.
    try:
        b64 = base64.b64encode(text.encode('utf-16-le')).decode()
        ps = (f"$t=[System.Text.Encoding]::Unicode.GetString("
              f"[System.Convert]::FromBase64String('{b64}')); Set-Clipboard -Value $t")
        subprocess.run(['powershell', '-NoProfile', '-Command', ps],
                       capture_output=True, creationflags=0x08000000, timeout=5)
        time.sleep(0.03)
        kb.press(Key.ctrl); kb.press('v')
        time.sleep(0.02)
        kb.release('v'); kb.release(Key.ctrl)
    except Exception:
        log.exception("instant_paste failed; falling back to kb.type")
        try:
            kb.type(text)
        except Exception:
            log.exception("kb.type fallback failed")

def cap_screen():
    if not HAS_SCREEN or not settings.get("screen_mirror", True):
        return None
    try:
        res = settings.get("resolution", "480p")
        size = RES_MAP.get(res, (854, 480))
        qual = RES_QUAL.get(res, 45)
        mon_idx = int(settings.get("monitor", 1))
        sct = _get_sct()
        monitors = sct.monitors
        if mon_idx < 1 or mon_idx >= len(monitors):
            mon_idx = 1
        img = sct.grab(monitors[mon_idx])
        p = Image.frombytes('RGB', img.size, img.bgra, 'raw', 'BGRX')
        p.thumbnail(size)
        b = io.BytesIO(); p.save(b, format='JPEG', quality=qual)
        return base64.b64encode(b.getvalue()).decode()
    except Exception:
        log.exception("cap_screen failed")
        return None

def save_history(text, action="typed"):
    if not settings.get("save_history", True):
        return
    try:
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with history_lock:
            with open(HISTORY_FILE, 'a', encoding='utf-8') as f:
                f.write(f"[{ts}] [{action}] {text}\n")
    except Exception:
        log.exception("save_history failed")

def get_history(limit=200):
    try:
        with history_lock:
            if not os.path.exists(HISTORY_FILE):
                return []
            with open(HISTORY_FILE, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            return [l.strip() for l in lines[-limit:] if l.strip()]
    except Exception:
        log.exception("get_history failed")
        return []

def monitor_connection():
    global connection_status
    while True:
        try:
            if has_internet():
                connection_status = "internet"
            elif get_ip() != '127.0.0.1':
                connection_status = "local"
            else:
                connection_status = "offline"
        except Exception:
            connection_status = "offline"
            log.exception("monitor_connection failed")
        time.sleep(10)

def prune_devices():
    """Expire devices not seen in 10 minutes (#18)."""
    now = time.time()
    with device_lock:
        stale = [ip for ip, ts in connected_devices.items() if now - ts > 600]
        for ip in stale:
            connected_devices.pop(ip, None)

def touch_device(ip):
    with device_lock:
        connected_devices[ip] = time.time()
    prune_devices()

MANIFEST = {"name": "PC Remote", "short_name": "PC Remote", "start_url": "/",
    "display": "standalone", "background_color": "#000", "theme_color": "#00ff88",
    "orientation": "any",
    "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"}]}
# Network-first for HTML/manifest; cache only static assets (#3).
SW_JS = """const C='pcr-v7';
self.addEventListener('install',e=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(clients.claim()));
self.addEventListener('fetch',e=>{
  const u=new URL(e.request.url);
  if(u.pathname.startsWith('/api/'))return;
  if(u.pathname==='/'||u.pathname==='/manifest.json'||u.pathname==='/sw.js'){
    e.respondWith(fetch(e.request).catch(()=>caches.match(e.request)));
    return;
  }
  e.respondWith(fetch(e.request).then(r=>{const c=r.clone();caches.open(C).then(ca=>ca.put(e.request,c));return r}).catch(()=>caches.match(e.request)));
});"""

HTML = r"""<!DOCTYPE html><html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="PC Remote">
<meta name="theme-color" content="#000">
<meta name="mobile-web-app-capable" content="yes">
<link rel="manifest" href="/manifest.json">
<link rel="apple-touch-icon" href="/icon-192.png">
<title>PC Remote</title>
<style>
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent;touch-action:manipulation}
body{font-family:-apple-system,system-ui,sans-serif;background:#000;color:#fff;margin:0;padding:0;overflow-x:hidden;padding-bottom:env(safe-area-inset-bottom)}
#pinS{display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;padding:20px;background:linear-gradient(135deg,#0a0a2e,#1a0a2e)}
#pinS h1{color:#00ff88;font-size:24px}
#pinS p{color:#888;margin-bottom:12px;text-align:center;font-size:13px}
#pinI{font-size:30px;text-align:center;letter-spacing:10px;width:200px;padding:12px;border-radius:12px;border:2px solid #00ff88;background:#111;color:#00ff88;outline:none}
#pinB{margin-top:12px;padding:14px 40px;font-size:17px;border:none;border-radius:10px;background:#00ff88;color:#000;font-weight:bold;min-height:44px}
#pinE{color:#ff3b30;margin-top:8px;display:none}
#main{display:none}
#mir{width:100%;background:#111;position:relative;border-bottom:2px solid #00ff88;min-height:60px;overflow:hidden}
#sImg{width:100%;display:block;transition:all .3s;object-fit:contain;touch-action:none;cursor:pointer}
#mLbl{position:absolute;top:4px;left:6px;background:#000a;padding:2px 6px;border-radius:4px;font-size:10px;color:#00ff88;z-index:2}
#mTap{position:absolute;bottom:4px;right:6px;background:#000a;padding:2px 6px;border-radius:4px;font-size:10px;color:#ff9500;z-index:2}
#mFps{position:absolute;top:4px;right:6px;background:#000a;padding:2px 6px;border-radius:4px;font-size:9px;color:#555;z-index:2}
#mFull{position:absolute;bottom:4px;left:6px;background:#000a;padding:4px 8px;border-radius:4px;font-size:12px;color:#007aff;z-index:2;cursor:pointer;border:none;min-height:44px;min-width:44px}
#noS{padding:20px;text-align:center;color:#555;font-size:12px;display:none}
#ctrl{padding:8px 10px 30px}
textarea{width:100%;height:50px;font-size:17px;padding:8px;border-radius:10px;border:1px solid #333;background:#1a1a1a;color:#fff;outline:none;resize:none}
.b{padding:10px 3px;border:none;border-radius:8px;font-size:11px;font-weight:600;cursor:pointer;text-align:center;min-height:44px;min-width:44px}
.g{background:#00ff88;color:#000}.bl{background:#007aff;color:#fff}
.o{background:#ff9500;color:#000}.p{background:#af52de;color:#fff}
.gr{background:#2c2c2e;color:#fff;border:1px solid #444}
.t{background:#30d158;color:#000}.pk{background:#ff2d55;color:#fff}
.yl{background:#ffd60a;color:#000}.wh{background:#fff;color:#000}
.row{display:flex;gap:6px;margin-top:6px}.row .b{flex:1}
.sec{margin-top:12px}
.sec h3{color:#555;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin:0 0 5px;border-bottom:1px solid #1a1a1a;padding-bottom:2px}
.gd{display:grid;grid-template-columns:repeat(4,1fr);gap:4px}
.gd .b{padding:10px 2px;font-size:10px;line-height:1.3}
.st{text-align:center;margin-top:5px;color:#444;font-size:11px;min-height:16px}
.startB{width:100%;padding:14px;font-size:18px;background:linear-gradient(90deg,#007aff,#00ff88);color:#fff;border:none;border-radius:12px;font-weight:bold;min-height:44px}
label{font-size:11px;color:#777}
#liveBadge{display:none;background:#ff3b30;color:#fff;padding:2px 8px;border-radius:4px;font-size:10px;font-weight:bold;animation:pulse 1.5s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.5}}
.tabs{display:flex;gap:0;margin-top:8px;border-radius:10px;overflow:hidden;border:1px solid #333}
.tab{flex:1;padding:10px;text-align:center;font-size:12px;font-weight:bold;background:#1a1a1a;color:#888;border:none;cursor:pointer;min-height:44px}
.tab.active{background:#00ff88;color:#000}
.tabPage{display:none}.tabPage.active{display:block}
.histItem{background:#1a1a1a;padding:8px;border-radius:8px;margin-bottom:4px;font-size:12px;border-left:3px solid #00ff88}
.histTime{color:#555;font-size:10px}.histText{color:#ddd;margin-top:2px;word-break:break-word}
.histAction{color:#ff9500;font-size:10px}
.setRow{display:flex;justify-content:space-between;align-items:center;padding:12px;background:#1a1a1a;border-radius:8px;margin-bottom:6px}
.setLabel{font-size:13px;color:#ddd}.setDesc{font-size:10px;color:#666;margin-top:2px}
.toggle{position:relative;width:48px;height:28px;flex-shrink:0}
.toggle input{opacity:0;width:0;height:0}
.slider{position:absolute;cursor:pointer;top:0;left:0;right:0;bottom:0;background:#333;border-radius:28px;transition:.3s}
.slider:before{content:"";position:absolute;height:22px;width:22px;left:3px;bottom:3px;background:#fff;border-radius:50%;transition:.3s}
.toggle input:checked+.slider{background:#00ff88}
.toggle input:checked+.slider:before{transform:translateX(20px)}
#installBox{background:#1a2a1a;border:1px solid #00ff88;padding:10px;border-radius:10px;margin-top:8px;text-align:center;display:none}
#installBox button{padding:12px 24px;background:#00ff88;color:#000;border:none;border-radius:8px;font-weight:bold;font-size:14px;margin-top:6px;min-height:44px}
.iosH{font-size:11px;color:#aaa;margin-top:4px}
/* FULLSCREEN MIRROR */
#fullScreen{display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:#000;z-index:9999;flex-direction:column}
#fullScreen.show{display:flex}
#fsImg{width:100%;height:100%;object-fit:contain;touch-action:none;cursor:pointer}
#fsClose{position:absolute;top:10px;right:10px;background:#ff3b30;color:#fff;border:none;padding:10px 20px;border-radius:8px;font-size:16px;font-weight:bold;z-index:10000;min-height:44px}
#fsLbl{position:absolute;top:10px;left:10px;color:#00ff88;font-size:12px;z-index:10000;background:#000a;padding:4px 8px;border-radius:4px}
/* TOUCHPAD */
#pad{width:100%;height:220px;background:#1a1a2e;border:2px dashed #00ff88;border-radius:12px;position:relative;touch-action:none;overflow:hidden}
#padDot{position:absolute;width:18px;height:18px;background:#00ff88;border-radius:50%;pointer-events:none;transform:translate(-50%,-50%);display:none}
#padHint{position:absolute;top:8px;left:8px;font-size:11px;color:#888;pointer-events:none}
.padBtns{display:flex;gap:6px;margin-top:6px}
.padBtns .b{flex:1}
#tapRipple{position:absolute;width:28px;height:28px;border:2px solid #00ff88;border-radius:50%;pointer-events:none;transform:translate(-50%,-50%);display:none}
</style></head><body>

<div id="pinS">
<h1>🔐 PC Remote</h1>
<p>Enter 6-digit PIN from PC<br>iPhone · Android · iPad · Tablets · Any browser</p>
<input id="pinI" type="tel" maxlength="6" placeholder="------" inputmode="numeric" autocomplete="off" aria-label="PIN">
<button id="pinB" onclick="chkPin()">CONNECT</button>
<p id="pinE">❌ Wrong PIN!</p>
</div>

<div id="main">
<div id="mir">
<div id="mLbl">🖥️ PC Screen</div>
<div id="mFps">--</div>
<button id="mFull" onclick="goFull()" aria-label="Fullscreen">⛶ Full</button>
<div id="mTap">👆 Tap to click · Drag to move</div>
<img id="sImg" src="" alt="PC screen mirror">
<div id="noS">Screen loading...</div>
<div id="tapRipple"></div>
</div>
<div id="ctrl">

<div class="tabs" role="tablist">
<button class="tab active" onclick="switchTab('kb',this)" role="tab" aria-selected="true">⌨️ Keyboard</button>
<button class="tab" onclick="switchTab('pad',this)" role="tab" aria-selected="false">🖱️ Touchpad</button>
<button class="tab" onclick="switchTab('hist',this)" role="tab" aria-selected="false">📜 History</button>
<button class="tab" onclick="switchTab('set',this)" role="tab" aria-selected="false">⚙️ Settings</button>
</div>

<!-- KEYBOARD TAB -->
<div id="tab-kb" class="tabPage active">
<textarea id="t" placeholder="Type or use phone mic 🎤" aria-label="Text to send to PC"></textarea>
<div class="row">
<button class="b g" style="flex:2" onclick="sendT()" aria-label="Send text">SEND TO PC ➤</button>
<button class="b wh" style="flex:0.6" onclick="sendEnter()" aria-label="Enter">⏎</button>
<button class="b gr" onclick="clr()" aria-label="Clear">✕</button>
</div>
<div style="margin-top:4px;display:flex;align-items:center;gap:6px;flex-wrap:wrap">
<label><input type="checkbox" id="lv" onchange="toggleLive()"> Live Mode</label>
<span style="color:#555;font-size:10px">(send only new letters)</span>
<span id="liveBadge">● LIVE</span>
</div>

<div id="installBox">
<b>📲 Install as App on Home Screen!</b><br>
<button id="installBtn" onclick="doInstall()">Install App</button>
<p class="iosH" id="iosHint" style="display:none">iPhone: Tap Share ↗️ → "Add to Home Screen"</p>
</div>

<div class="sec"><button class="startB" onclick="cb('win')" aria-label="Windows Start">⊞ START / WINDOWS</button></div>
<div class="sec"><h3>🪟 Windows</h3><div class="gd">
<button class="b bl" onclick="cb('win_d')">⊞D Desktop</button>
<button class="b bl" onclick="cb('win_e')">⊞E Files</button>
<button class="b bl" onclick="cb('win_l')">⊞L Lock</button>
<button class="b bl" onclick="cb('win_r')">⊞R Run</button>
<button class="b bl" onclick="cb('win_tab')">⊞Tab Tasks</button>
<button class="b bl" onclick="cb('win_i')">⊞I Settings</button>
<button class="b bl" onclick="cb('win_s')">⊞⇧S Snip</button>
<button class="b bl" onclick="cb('win_a')">⊞A Notif</button>
</div></div>
<div class="sec"><h3>🚀 Open Apps</h3><div class="gd">
<button class="b t" onclick="la('cmd')">CMD</button>
<button class="b t" onclick="la('powershell')">PowerShell</button>
<button class="b t" onclick="la('notepad')">Notepad</button>
<button class="b t" onclick="la('calc')">Calc</button>
<button class="b t" onclick="la('mspaint')">Paint</button>
<button class="b t" onclick="la('explorer')">Files</button>
<button class="b t" onclick="la('taskmgr')">TaskMgr</button>
<button class="b t" onclick="la('chrome')">Chrome</button>
</div></div>
<div class="sec"><h3>🪟 Tabs</h3><div class="gd">
<button class="b p" onclick="cb('alt_tab')">Alt+Tab</button>
<button class="b p" onclick="cb('alt_f4')">Alt+F4</button>
<button class="b p" onclick="cb('ctrl_w')">Ctrl+W</button>
<button class="b p" onclick="cb('ctrl_t')">Ctrl+T</button>
</div></div>
<div class="sec"><h3>✏️ Edit</h3><div class="gd">
<button class="b o" onclick="cb('ctrl_c')">Copy</button>
<button class="b o" onclick="cb('ctrl_v')">Paste</button>
<button class="b o" onclick="cb('ctrl_x')">Cut</button>
<button class="b o" onclick="cb('ctrl_z')">Undo</button>
<button class="b o" onclick="cb('ctrl_y')">Redo</button>
<button class="b o" onclick="cb('ctrl_a')">SelAll</button>
<button class="b o" onclick="cb('ctrl_s')">Save</button>
<button class="b o" onclick="cb('ctrl_f')">Find</button>
</div></div>
<div class="sec"><h3>⬆️ Navigation</h3>
<div style="display:grid;grid-template-columns:repeat(3,52px);gap:4px;justify-content:center">
<div></div><button class="b gr" onclick="ky('up')" aria-label="Up">▲</button><div></div>
<button class="b gr" onclick="ky('left')" aria-label="Left">◀</button>
<button class="b gr" onclick="ky('down')" aria-label="Down">▼</button>
<button class="b gr" onclick="ky('right')" aria-label="Right">▶</button>
</div>
<div class="gd" style="margin-top:6px">
<button class="b gr" onclick="ky('enter')">Enter⏎</button>
<button class="b gr" onclick="ky('backspace')">⌫Back</button>
<button class="b gr" onclick="ky('tab')">Tab</button>
<button class="b gr" onclick="ky('esc')">Esc</button>
<button class="b gr" onclick="ky('space')">Space</button>
<button class="b gr" onclick="ky('delete')">Del</button>
<button class="b gr" onclick="ky('home')">Home</button>
<button class="b gr" onclick="ky('end')">End</button>
<button class="b gr" onclick="ky('pgup')">PgUp</button>
<button class="b gr" onclick="ky('pgdn')">PgDn</button>
<button class="b gr" onclick="ky('f5')">F5</button>
<button class="b gr" onclick="ky('insert')">Ins</button>
</div></div>
<div class="sec"><h3>🎵 Media</h3><div class="gd">
<button class="b pk" onclick="md('prev')">⏮</button>
<button class="b pk" onclick="md('play')">⏯</button>
<button class="b pk" onclick="md('next')">⏭</button>
<button class="b pk" onclick="md('mute')">🔇</button>
<button class="b pk" onclick="md('voldn')">🔉</button>
<button class="b pk" onclick="md('volup')">🔊</button>
</div></div>
<div class="sec"><h3>⚡ Custom</h3><div class="row">
<select id="m1" style="flex:1;padding:8px;border-radius:8px;background:#1a1a1a;color:#fff;border:1px solid #444;font-size:13px;min-height:44px" aria-label="Modifier 1"><option value="">None</option><option value="ctrl">Ctrl</option><option value="alt">Alt</option><option value="win">Win</option><option value="shift">Shift</option></select>
<select id="m2" style="flex:1;padding:8px;border-radius:8px;background:#1a1a1a;color:#fff;border:1px solid #444;font-size:13px;min-height:44px" aria-label="Modifier 2"><option value="">None</option><option value="ctrl">Ctrl</option><option value="alt">Alt</option><option value="win">Win</option><option value="shift">Shift</option></select>
<input id="ck" placeholder="Key" maxlength="1" style="flex:1;padding:8px;border-radius:8px;background:#1a1a1a;color:#fff;border:1px solid #444;text-align:center;font-size:16px;min-height:44px" aria-label="Key">
<button class="b g" onclick="cGo()">GO</button>
</div></div>
</div>

<!-- TOUCHPAD TAB (#4) -->
<div id="tab-pad" class="tabPage">
<h3 style="color:#00ff88;margin-top:8px">🖱️ Touchpad — drag to move, tap to click</h3>
<div id="pad" aria-label="Touchpad area">
<div id="padHint">👆 Drag = move cursor · Tap = left-click · Two-finger drag = scroll</div>
<div id="padDot"></div>
</div>
<div class="padBtns">
<button class="b bl" onclick="padClick('left')" aria-label="Left click">Left Click</button>
<button class="b o" onclick="padClick('right')" aria-label="Right click">Right Click</button>
<button class="b gr" onclick="padClick('double')" aria-label="Double click">Double</button>
<button class="b pk" onclick="padScroll(-5)" aria-label="Scroll up">▲ Scroll</button>
<button class="b pk" onclick="padScroll(5)" aria-label="Scroll down">▼ Scroll</button>
</div>
<p style="font-size:11px;color:#555;margin-top:6px">Tip: the mirror image above also supports tap-to-click, drag-to-move, and pinch-zoom.</p>
</div>

<!-- HISTORY TAB -->
<div id="tab-hist" class="tabPage">
<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
<h3 style="margin:0;color:#00ff88">📜 History</h3>
<button class="b yl" onclick="loadHist()">🔄 Refresh</button>
</div>
<p style="font-size:11px;color:#555">Saved to PhoneRemote_history.txt on PC</p>
<div id="histContent" style="max-height:65vh;overflow-y:auto"></div>
<button class="b gr" style="width:100%;margin-top:8px" onclick="clearHist()">🗑️ Clear All</button>
</div>

<!-- SETTINGS TAB -->
<div id="tab-set" class="tabPage">
<h3 style="color:#007aff;margin-top:0">⚙️ Settings</h3>
<div id="setRows"></div>
<div class="sec"><h3>📺 Screen Resolution</h3>
<div class="gd">
<button class="b bl" onclick="setRes('480p')">480p</button>
<button class="b bl" onclick="setRes('720p')">720p</button>
<button class="b bl" onclick="setRes('768p')">768p</button>
<button class="b bl" onclick="setRes('1080p')">1080p</button>
</div>
<p id="resInfo" style="font-size:11px;color:#555;margin-top:4px"></p>
</div>
<div class="sec"><h3>🔗 Connection</h3>
<div id="connInfo" style="background:#1a1a1a;padding:10px;border-radius:8px;font-size:12px;color:#aaa"></div>
<div id="qrBox" style="text-align:center;margin-top:8px"></div>
</div>
<div class="sec"><h3>🔄 Update System</h3>
<p style="font-size:11px;color:#888">Paste new Python code below and tap Apply. App will update and restart. No CMD needed.</p>
<textarea id="updateCode" placeholder="Paste new PhoneRemote.py code here..." style="height:120px;font-size:12px;font-family:monospace"></textarea>
<div class="row">
<button class="b g" onclick="applyUpdate()">Apply Update</button>
<button class="b gr" onclick="document.getElementById('updateCode').value=''">Clear</button>
</div>
<p id="updateStatus" style="font-size:11px;color:#ff9500;margin-top:4px"></p>
</div>
</div>

<p class="st" id="st">Connected ✓</p>
</div></div>

<!-- FULLSCREEN MIRROR -->
<div id="fullScreen">
<div id="fsLbl">🖥️ Full Screen · Tap to click · Drag to move · Pinch to zoom</div>
<button id="fsClose" onclick="closeFull()">✕ Close</button>
<img id="fsImg" src="" alt="PC screen fullscreen">
</div>

<script>
let ok=false,ls='',lt=null,scrT=null,deferredPrompt=null,fc=0,ft=Date.now(),isFull=false,fsT=null;
let authToken=sessionStorage.getItem('pcr_token')||'';

window.addEventListener('beforeinstallprompt',e=>{e.preventDefault();deferredPrompt=e;document.getElementById('installBox').style.display='block'});
function doInstall(){if(!deferredPrompt)return;deferredPrompt.prompt();deferredPrompt.userChoice.then(r=>{if(r.outcome==='accepted')document.getElementById('installBox').style.display='none';deferredPrompt=null})}
if(/iPhone|iPad|iPod/.test(navigator.userAgent)){document.getElementById('installBox').style.display='block';document.getElementById('installBtn').style.display='none';document.getElementById('iosHint').style.display='block'}

function switchTab(t,btn){
    document.querySelectorAll('.tab').forEach(b=>{b.classList.remove('active');b.setAttribute('aria-selected','false')});
    document.querySelectorAll('.tabPage').forEach(p=>p.classList.remove('active'));
    document.getElementById('tab-'+t).classList.add('active');
    btn.classList.add('active');btn.setAttribute('aria-selected','true');
    if(t==='hist')loadHist();
    if(t==='set')loadSettings();
}

function chkPin(){
    fetch('/api/pin',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pin:document.getElementById('pinI').value})})
    .then(r=>r.json()).then(d=>{
        if(d.ok){authToken=d.token||'';sessionStorage.setItem('pcr_token',authToken);goMain();}
        else{document.getElementById('pinE').innerText=d.error||'❌ Wrong PIN!';document.getElementById('pinE').style.display='block';document.getElementById('pinI').value=''}
    })
    .catch(()=>{document.getElementById('pinE').innerText='Cannot reach PC';document.getElementById('pinE').style.display='block'})
}
document.getElementById('pinI').addEventListener('keyup',e=>{if(e.key==='Enter')chkPin()});
fetch('/api/checklocal').then(r=>r.json()).then(d=>{if(d.local){authToken=d.token||'';sessionStorage.setItem('pcr_token',authToken);goMain()}}).catch(()=>{});

function goMain(){
    ok=true;document.getElementById('pinS').style.display='none';document.getElementById('main').style.display='block';startScr();
}

function authHeaders(){return {'Content-Type':'application/json','X-Auth-Token':authToken}}
function P(u,d){if(!ok)return Promise.reject();return fetch(u,{method:'POST',headers:authHeaders(),body:JSON.stringify(d)}).then(r=>{if(r.status===401){location.reload();throw new Error('unauthorized')}return r}).catch(()=>{document.getElementById('st').innerText='⚠️ Lost!'})}
function G(u){if(!ok)return Promise.reject();return fetch(u,{headers:{'X-Auth-Token':authToken}}).then(r=>{if(r.status===401){location.reload();throw new Error('unauthorized')}return r}).catch(()=>{})}

function sendT(){
    const v=document.getElementById('t').value;if(!v)return;
    P('/api/type',{text:v}).then(()=>{document.getElementById('st').innerText='Sent!';document.getElementById('t').value='';ls=''});
}
function sendEnter(){P('/api/key',{key:'enter'}).then(()=>document.getElementById('st').innerText='Enter sent')}
function ky(k){P('/api/key',{key:k}).then(()=>document.getElementById('st').innerText='Key: '+k)}
function cb(c){P('/api/combo',{combo:c}).then(()=>document.getElementById('st').innerText=c)}
function la(a){P('/api/launch',{app:a}).then(()=>document.getElementById('st').innerText='Opening '+a)}
function md(m){P('/api/media',{action:m}).then(()=>document.getElementById('st').innerText=m)}
function cGo(){const a=document.getElementById('m1').value,b=document.getElementById('m2').value,k=document.getElementById('ck').value.toLowerCase();if(!k)return;let p=[];if(a)p.push(a);if(b&&b!==a)p.push(b);p.push(k);P('/api/custom',{keys:p})}
function clr(){document.getElementById('t').value='';ls=''}

function toggleLive(){
    const on=document.getElementById('lv').checked;
    document.getElementById('liveBadge').style.display=on?'inline':'none';
    if(on)ls=document.getElementById('t').value;
}
document.getElementById('t').addEventListener('input',()=>{
    if(!document.getElementById('lv').checked)return;
    clearTimeout(lt);
    lt=setTimeout(()=>{
        const cur=document.getElementById('t').value;if(cur===ls)return;
        if(cur.length>ls.length&&cur.startsWith(ls)){P('/api/type',{text:cur.substring(ls.length)});ls=cur;document.getElementById('st').innerText='Live ✓';return}
        if(cur.length<ls.length&&ls.startsWith(cur)){const n=ls.length-cur.length;for(let i=0;i<n;i++)P('/api/key',{key:'backspace'});ls=cur;document.getElementById('st').innerText='Live ⌫';return}
        ls=cur;document.getElementById('st').innerText='⚠️ Autocorrect - press SEND';
    },150);
});

function esc(s){const d=document.createElement('div');d.textContent=s;return d.innerHTML}
function loadHist(){
    G('/api/history').then(r=>r.json()).then(d=>{
        const c=document.getElementById('histContent');
        if(!d.items||!d.items.length){c.innerHTML='<p style="color:#555;text-align:center">No history yet</p>';return}
        c.innerHTML=d.items.map(i=>{
            const p=i.match(/\[(.*?)\]\s*\[(.*?)\]\s*(.*)/);
            if(!p)return `<div class="histItem"><div class="histText">${esc(i)}</div></div>`;
            return `<div class="histItem"><div class="histTime">${esc(p[1])}</div><div class="histAction">${esc(p[2])}</div><div class="histText">${esc(p[3])}</div></div>`;
        }).reverse().join('');
    }).catch(()=>{});
}
function clearHist(){if(!confirm('Delete all?'))return;P('/api/clearhistory',{}).then(()=>loadHist())}

const SETS=[
    {key:'auto_start',label:'Auto-Start with Windows',desc:'Starts when PC turns on'},
    {key:'auto_connect',label:'Auto-Connect Local',desc:'No PIN for local devices'},
    {key:'background_mode',label:'Background Mode',desc:'Runs in tray when closed'},
    {key:'allow_remote',label:'Allow Remote (Internet)',desc:'Internet users need PIN'},
    {key:'allow_local',label:'Allow Local Network',desc:'Hotspot/WiFi users'},
    {key:'screen_mirror',label:'Screen Mirror',desc:'Show PC screen on phone'},
    {key:'save_history',label:'Save History',desc:'Save to notepad file'},
];
function loadSettings(){
    G('/api/settings').then(r=>r.json()).then(d=>{
        document.getElementById('setRows').innerHTML=SETS.map(s=>`
            <div class="setRow"><div><div class="setLabel">${esc(s.label)}</div><div class="setDesc">${esc(s.desc)}</div></div>
            <label class="toggle"><input type="checkbox" ${d[s.key]?'checked':''} onchange="setSetting('${s.key}',this.checked)" aria-label="${esc(s.label)}"><span class="slider"></span></label></div>`).join('');
        const ips=(d.ips||[d.ip||'--']).map(esc).join('<br>');
        document.getElementById('connInfo').innerHTML=`Status: <b style="color:#00ff88">${esc(d.connection||'--')}</b><br>PC IPs:<br>${ips}<br>Devices: ${esc(String(d.devices||0))}<br>PIN: ${esc(d.pin||'--')}<br>Version: ${esc(d.version||'--')}`;
        document.getElementById('resInfo').innerText='Current: '+(d.resolution||'480p');
        if(d.qr){document.getElementById('qrBox').innerHTML=`<img src="${d.qr}" alt="QR code" style="width:180px;height:180px;border-radius:8px">`}
    }).catch(()=>{});
}
function setSetting(k,v){P('/api/setting',{key:k,value:v}).then(()=>document.getElementById('st').innerText='Saved: '+k)}
function setRes(r){P('/api/setting',{key:'resolution',value:r}).then(()=>{document.getElementById('resInfo').innerText='Current: '+r;document.getElementById('st').innerText='Resolution: '+r})}

function applyUpdate(){
    const code=document.getElementById('updateCode').value;
    if(!code||code.length<100){document.getElementById('updateStatus').innerText='Paste full Python code first!';return}
    if(!confirm('This will update and restart the app. Continue?'))return;
    document.getElementById('updateStatus').innerText='Updating...';
    P('/api/update',{code:code}).then(r=>r.json()).then(d=>{
        document.getElementById('updateStatus').innerText=d.msg||'Done! App restarting...';
        setTimeout(()=>location.reload(),5000);
    }).catch(()=>{document.getElementById('updateStatus').innerText='Update failed'});
}

function startScr(){rScr();scrT=setInterval(rScr,800)}
function rScr(){
    if(!ok)return;
    fetch('/api/screen',{headers:{'X-Auth-Token':authToken}}).then(r=>r.json()).then(d=>{
        if(d.img){
            const src='data:image/jpeg;base64,'+d.img;
            document.getElementById('sImg').src=src;
            document.getElementById('sImg').style.display='block';
            document.getElementById('noS').style.display='none';
            if(isFull)document.getElementById('fsImg').src=src;
            fc++;const now=Date.now();
            if(now-ft>3000){document.getElementById('mFps').innerText=(fc/((now-ft)/1000)).toFixed(1)+' fps';fc=0;ft=now}
        }else{document.getElementById('sImg').style.display='none';document.getElementById('noS').style.display='block'}
    }).catch(()=>{});
}

// --- Touch / mouse on mirror (#4): tap, drag, pinch-zoom, letterbox-aware coords ---
function imgTapCoords(imgEl, clientX, clientY){
    const r=imgEl.getBoundingClientRect();
    // Account for object-fit:contain letterboxing.
    const natW=imgEl.naturalWidth||r.width, natH=imgEl.naturalHeight||r.height;
    const scale=Math.min(r.width/natW, r.height/natH);
    const dispW=natW*scale, dispH=natH*scale;
    const offX=(r.width-dispW)/2, offY=(r.height-dispH)/2;
    const px=clientX-r.left-offX, py=clientY-r.top-offY;
    const sx=px/scale, sy=py/scale;
    return {x:parseFloat((sx/natW*100).toFixed(2)), y:parseFloat((sy/natH*100).toFixed(2))};
}
function showRipple(imgEl, clientX, clientY){
    const mir=document.getElementById('mir');
    const rip=document.getElementById('tapRipple');
    const mr=mir.getBoundingClientRect();
    rip.style.left=(clientX-mr.left)+'px';rip.style.top=(clientY-mr.top)+'px';
    rip.style.display='block';
    setTimeout(()=>rip.style.display='none',400);
}
function bindMirror(imgEl, isFs){
    let downX=0,downY=0,downT=0,moved=false,lastX=0,lastY=0,pinchD=0;
    imgEl.addEventListener('pointerdown',e=>{
        imgEl.setPointerCapture(e.pointerId);
        downX=e.clientX;downY=e.clientY;downT=Date.now();moved=false;lastX=e.clientX;lastY=e.clientY;
        if(e.isPrimary===false){pinchD=0}
    });
    imgEl.addEventListener('pointermove',e=>{
        if(!downT)return;
        const dx=e.clientX-lastX, dy=e.clientY-lastY;
        if(Math.abs(e.clientX-downX)+Math.abs(e.clientY-downY)>10)moved=true;
        if(moved){
            // Drag = move cursor (relative).
            const r=imgEl.getBoundingClientRect();
            const relX=dx/r.width*100, relY=dy/r.height*100;
            P('/api/move',{dx:parseFloat(relX.toFixed(2)),dy:parseFloat(relY.toFixed(2))});
        }
        lastX=e.clientX;lastY=e.clientY;
    });
    imgEl.addEventListener('pointerup',e=>{
        if(!downT)return;
        const dt=Date.now()-downT;
        if(!moved&&dt<500){
            const c=imgTapCoords(imgEl,e.clientX,e.clientY);
            P('/api/click',{x:c.x,y:c.y,button:'left'});
            if(!isFs)showRipple(imgEl,e.clientX,e.clientY);
            document.getElementById('st').innerText='👆 Clicked';
        }
        downT=0;
    });
    imgEl.addEventListener('dblclick',e=>{
        const c=imgTapCoords(imgEl,e.clientX,e.clientY);
        P('/api/click',{x:c.x,y:c.y,button:'double'});
    });
    imgEl.addEventListener('contextmenu',e=>{
        e.preventDefault();
        const c=imgTapCoords(imgEl,e.clientX,e.clientY);
        P('/api/click',{x:c.x,y:c.y,button:'right'});
        document.getElementById('st').innerText='👆 Right-clicked';
    });
    // Pinch-zoom (fullscreen): two-pointer distance -> scroll/zoom hint via move.
    imgEl.addEventListener('touchmove',e=>{
        if(e.touches.length===2){
            const d=Math.hypot(e.touches[0].clientX-e.touches[1].clientX,e.touches[0].clientY-e.touches[1].clientY);
            if(pinchD){const delta=d-pinchD;P('/api/scroll',{dy:parseFloat((delta/4).toFixed(1))})}
            pinchD=d;
            e.preventDefault();
        }
    },{passive:false});
}
bindMirror(document.getElementById('sImg'),false);
bindMirror(document.getElementById('fsImg'),true);

// --- Touchpad (#4) ---
(function(){
    const pad=document.getElementById('pad'), dot=document.getElementById('padDot');
    let down=false,lastX=0,lastY=0,downT=0,moved=false;
    pad.addEventListener('pointerdown',e=>{pad.setPointerCapture(e.pointerId);down=true;downT=Date.now();moved=false;lastX=e.clientX;lastY=e.clientY;dot.style.display='block';moveDot(e)});
    pad.addEventListener('pointermove',e=>{
        if(!down)return;moveDot(e);
        const dx=e.clientX-lastX,dy=e.clientY-lastY;
        if(Math.abs(dx)+Math.abs(dy)>2)moved=true;
        if(moved){const r=pad.getBoundingClientRect();P('/api/move',{dx:parseFloat((dx/r.width*100).toFixed(2)),dy:parseFloat((dy/r.height*100).toFixed(2))})}
        lastX=e.clientX;lastY=e.clientY;
    });
    pad.addEventListener('pointerup',e=>{
        if(down&&!moved&&Date.now()-downT<400){P('/api/click',{button:'left'})}
        down=false;dot.style.display='none';
    });
    function moveDot(e){const r=pad.getBoundingClientRect();dot.style.left=(e.clientX-r.left)+'px';dot.style.top=(e.clientY-r.top)+'px'}
})();
function padClick(btn){P('/api/click',{button:btn}).then(()=>document.getElementById('st').innerText='Click: '+btn)}
function padScroll(dy){P('/api/scroll',{dy:dy})}

function goFull(){
    isFull=true;
    document.getElementById('fullScreen').classList.add('show');
    document.getElementById('fsImg').src=document.getElementById('sImg').src;
    document.getElementById('mLbl').innerText='🖥️ '+document.getElementById('mFps').innerText;
}
function closeFull(){isFull=false;document.getElementById('fullScreen').classList.remove('show')}

if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js').catch(()=>{});
</script></body></html>"""

# ===== ROUTES =====
@app.route("/")
def index():
    touch_device(request.remote_addr or 'unknown')
    return render_template_string(HTML)

@app.route("/manifest.json")
def manifest():
    return jsonify(MANIFEST)

@app.route("/sw.js")
def sw():
    return app.response_class(SW_JS, mimetype='application/javascript')

@app.route("/icon-192.png")
def icon():
    if ICON_BYTES:
        return send_file(io.BytesIO(ICON_BYTES), mimetype='image/png')
    return '', 404

@app.route("/api/checklocal")
def api_checklocal():
    local = is_local_client() and settings.get("allow_local", True)
    if local:
        touch_device(request.remote_addr or 'unknown')
        return jsonify(local=True, token=issue_token())
    return jsonify(local=False)

@app.route("/api/pin", methods=["POST"])
def api_pin():
    ip = request.remote_addr or 'unknown'
    if pin_rate_limited(ip):
        log.warning("PIN rate-limited for %s", ip)
        return jsonify(ok=False, error="Too many attempts. Try again in a minute."), 429
    d = get_json_safe()
    # Local auto-connect still issues a token (no PIN needed on your own Wi-Fi/hotspot).
    if is_local_client() and settings.get("allow_local", True):
        touch_device(ip)
        record_pin_success(ip)
        return jsonify(ok=True, token=issue_token())
    if settings.get("allow_remote", True) and d.get("pin") == PIN:
        touch_device(ip)
        record_pin_success(ip)
        log.info("PIN auth success from %s", ip)
        return jsonify(ok=True, token=issue_token())
    record_pin_failure(ip)
    log.warning("PIN auth failed from %s", ip)
    return jsonify(ok=False, error="Wrong PIN!")

@app.route("/api/devices")
@require_auth
def api_devices():
    prune_devices()
    with device_lock:
        n = len(connected_devices)
    return jsonify(count=n, status=connection_status)

@app.route("/api/history")
@require_auth
def api_history():
    return jsonify(items=get_history())

@app.route("/api/clearhistory", methods=["POST"])
@require_auth
def api_clearhistory():
    try:
        with history_lock:
            open(HISTORY_FILE, 'w').close()
    except Exception:
        log.exception("clearhistory failed")
    return jsonify(ok=True)

@app.route("/api/settings")
@require_auth
def api_settings():
    prune_devices()
    with device_lock:
        n = len(connected_devices)
    qr_data_url = None
    if HAS_QR:
        try:
            import qrcode
            qr = qrcode.QRCode(box_size=6, border=2)
            qr.add_data(f"http://{SERVER_IP}:5000")
            qr.make(fit=True)
            buf = io.BytesIO()
            qr.make_image(fill_color="black", back_color="white").save(buf, format='PNG')
            qr_data_url = 'data:image/png;base64,' + base64.b64encode(buf.getvalue()).decode()
        except Exception:
            log.exception("QR generation failed")
    return jsonify(**settings, connection=connection_status, ip=SERVER_IP,
                   ips=SERVER_IPS, devices=n, version=VERSION, qr=qr_data_url)

@app.route("/api/setting", methods=["POST"])
@require_auth
def api_setting():
    d = get_json_safe()
    k, v = d.get("key", ""), d.get("value")
    # Never allow changing the PIN via settings (#5).
    if k == "pin":
        return jsonify(ok=False, error="PIN cannot be changed via settings"), 403
    if k in settings and v is not None:
        # Validate resolution / monitor.
        if k == "resolution" and v not in RES_MAP:
            return jsonify(ok=False, error="Invalid resolution"), 400
        if k == "monitor":
            try:
                v = int(v)
            except Exception:
                return jsonify(ok=False, error="Invalid monitor"), 400
        settings[k] = v
        save_settings(settings)
        if k == "auto_start":
            set_auto_start(v)
    return jsonify(ok=True)

@app.route("/api/type", methods=["POST"])
@require_auth
def api_type():
    t = get_json_safe().get("text", "")
    if t:
        instant_paste(t)
        save_history(t, "typed")
    return jsonify(ok=True)

@app.route("/api/key", methods=["POST"])
@require_auth
def api_key():
    k = get_json_safe().get("key", "")
    if k in SK:
        try:
            kb.press(SK[k]); kb.release(SK[k])
        except Exception:
            log.exception("api_key failed")
        save_history(k, "key")
    return jsonify(ok=True)

@app.route("/api/combo", methods=["POST"])
@require_auth
def api_combo():
    c = get_json_safe().get("combo", "")
    try:
        do_combo(c)
    except Exception:
        log.exception("api_combo failed")
    save_history(c, "combo")
    return jsonify(ok=True)

@app.route("/api/launch", methods=["POST"])
@require_auth
def api_launch():
    a = get_json_safe().get("app", "")
    if a:
        try:
            launch_app(a)
        except ValueError as e:
            log.warning("Blocked launch: %s", e)
            return jsonify(ok=False, error=str(e)), 400
        except Exception:
            log.exception("api_launch failed")
            return jsonify(ok=False, error="Launch failed"), 500
        save_history(a, "launch")
    return jsonify(ok=True)

@app.route("/api/media", methods=["POST"])
@require_auth
def api_media():
    m = get_json_safe().get("action", "")
    if m in MK:
        try:
            kb.press(MK[m]); kb.release(MK[m])
        except Exception:
            log.exception("api_media failed")
    return jsonify(ok=True)

@app.route("/api/custom", methods=["POST"])
@require_auth
def api_custom():
    mm = {'ctrl': Key.ctrl, 'alt': Key.alt, 'win': Key.cmd, 'shift': Key.shift}
    rs = []
    for k in get_json_safe().get("keys", []):
        if k in mm:
            rs.append(mm[k])
        elif isinstance(k, str) and len(k) == 1:
            rs.append(k)
        elif k in SK:
            rs.append(SK[k])
    if rs:
        try:
            for k in rs:
                kb.press(k)
            time.sleep(0.03)
            for k in reversed(rs):
                kb.release(k)
        except Exception:
            log.exception("api_custom failed")
    return jsonify(ok=True)

@app.route("/api/click", methods=["POST"])
@require_auth
def api_click():
    d = get_json_safe()
    try:
        btn = d.get("button", "left")
        if "x" in d and "y" in d:
            x = int(SRES[0] * float(d.get("x", 0)) / 100)
            y = int(SRES[1] * float(d.get("y", 0)) / 100)
            x = max(0, min(x, SRES[0] - 1))
            y = max(0, min(y, SRES[1] - 1))
            mouse.position = (x, y)
            time.sleep(0.02)
        if btn == "right":
            mouse.click(Button.right, 1)
        elif btn == "double":
            mouse.click(Button.left, 2)
        else:
            mouse.click(Button.left, 1)
    except Exception:
        log.exception("api_click failed")
    return jsonify(ok=True)

@app.route("/api/move", methods=["POST"])
@require_auth
def api_move():
    """Relative cursor move (touchpad drag). dx/dy are % of screen."""
    d = get_json_safe()
    try:
        cx, cy = mouse.position
        dx = float(d.get("dx", 0)) / 100 * SRES[0]
        dy = float(d.get("dy", 0)) / 100 * SRES[1]
        nx = max(0, min(int(cx + dx), SRES[0] - 1))
        ny = max(0, min(int(cy + dy), SRES[1] - 1))
        mouse.position = (nx, ny)
    except Exception:
        log.exception("api_move failed")
    return jsonify(ok=True)

@app.route("/api/scroll", methods=["POST"])
@require_auth
def api_scroll():
    d = get_json_safe()
    try:
        dy = int(float(d.get("dy", 0)))
        mouse.scroll(0, dy)
    except Exception:
        log.exception("api_scroll failed")
    return jsonify(ok=True)

@app.route("/api/screen")
@require_auth
def api_screen():
    return jsonify(img=cap_screen())

@app.route("/api/update", methods=["POST"])
@require_auth
def api_update():
    code = get_json_safe().get("code", "")
    if len(code) < 100:
        return jsonify(ok=False, msg="Code too short")
    if len(code.encode('utf-8', errors='ignore')) > MAX_UPDATE_BYTES:
        return jsonify(ok=False, msg=f"Code too large (max {MAX_UPDATE_BYTES//1024} KB)")
    if "PhoneRemote" not in code and "VERSION" not in code:
        return jsonify(ok=False, msg="Does not look like PhoneRemote.py")
    try:
        new_py = os.path.join(APP_DIR, "PhoneRemote_new.py")
        with open(new_py, 'w', encoding='utf-8') as f:
            f.write(code)
        # Syntax check before replacing (#12).
        try:
            py_compile.compile(new_py, doraise=True)
        except Exception as e:
            os.remove(new_py)
            return jsonify(ok=False, msg=f"Syntax error in new code: {e}")
        # Backup current file (#12).
        cur_py = os.path.join(APP_DIR, "PhoneRemote.py")
        if os.path.exists(cur_py):
            backup = cur_py + f".bak-{datetime.datetime.now():%Y%m%d%H%M%S}"
            shutil.copy2(cur_py, backup)
            log.info("Backed up current PhoneRemote.py to %s", backup)
        bat = os.path.join(APP_DIR, "_auto_update.bat")
        exe = sys.executable if getattr(sys, 'frozen', False) else ""
        with open(bat, 'w', encoding='utf-8') as f:
            f.write('@echo off\ntimeout /t 2 /nobreak >nul\n')
            f.write(f'copy /y "{new_py}" "{cur_py}"\n')
            f.write(f'del "{new_py}"\n')
            if exe:
                # Use the running interpreter's PyInstaller if available; fall back to `pyinstaller`.
                f.write(f'"{exe}" -m PyInstaller --onefile --noconsole --name PhoneRemote "{cur_py}" --distpath "{APP_DIR}" --workpath "%TEMP%\\prb" --specpath "%TEMP%\\prb" -y >> "{LOG_FILE}" 2>&1\n')
            f.write(f'del "%~f0"\n')
            if exe:
                f.write(f'start "" "{exe}"\n')
        subprocess.Popen([bat], creationflags=0x08000000 if sys.platform == "win32" else 0)
        log.info("Update applied; restarting.")
        return jsonify(ok=True, msg="Update applied! Restarting...")
    except Exception as e:
        log.exception("api_update failed")
        return jsonify(ok=False, msg=str(e))

def run_flask(host='0.0.0.0', port=5000):
    try:
        from werkzeug.serving import make_server
        log.info("Flask starting on %s:%s", host, port)
        srv = make_server(host, port, app, threaded=True)
        srv.serve_forever()
    except Exception:
        log.exception("Flask failed to start (port %s in use?)", port)

def run_tray():
    try:
        import pystray
        from PIL import Image as PI
        icon_img = PI.new('RGB', (64, 64), '#00ff88')
        d = ImageDraw.Draw(icon_img)
        d.rounded_rectangle([8, 16, 56, 48], radius=6, fill='#000')
        def on_quit(i, _):
            i.stop(); os._exit(0)
        def on_open(i, _):
            try:
                import webbrowser
                webbrowser.open(f"http://{SERVER_IP}:5000")
            except Exception:
                log.exception("tray open failed")
        menu = pystray.Menu(
            pystray.MenuItem("Open", on_open),
            pystray.MenuItem(f"PIN: {PIN}", lambda: None, enabled=False),
            pystray.MenuItem("Quit", on_quit))
        pystray.Icon("PR", icon_img, "Phone Remote", menu).run()
    except Exception:
        log.exception("Tray failed (continuing without tray)")

def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Phone Remote — control your PC from any phone browser")
    p.add_argument('--host', default='0.0.0.0', help='Bind host (default: 0.0.0.0)')
    p.add_argument('--port', type=int, default=5000, help='Bind port (default: 5000)')
    p.add_argument('--pin', default=None, help='Override PIN (6 digits)')
    p.add_argument('--no-admin', action='store_true', help='Skip admin elevation')
    p.add_argument('--no-tray', action='store_true', help='Disable system tray')
    p.add_argument('--no-firewall', action='store_true', help='Skip firewall rule')
    return p.parse_args(argv)

def main():
    global SERVER_IP, SERVER_IPS, PIN
    args = parse_args()
    if args.no_admin:
        os.environ["PHONEREMOTE_NO_ADMIN"] = "1"
    if args.pin:
        PIN = args.pin
        settings["pin"] = PIN
        save_settings(settings)
    ensure_admin()
    if not args.no_firewall:
        add_firewall_rule(args.port)
    if settings.get("auto_start"):
        set_auto_start(True)

    SERVER_IPS = get_all_ips()
    SERVER_IP = SERVER_IPS[0] if SERVER_IPS else '127.0.0.1'
    urls = [f"http://{ip}:{args.port}" for ip in SERVER_IPS]
    log.info("Phone Remote v%s starting. URLs: %s", VERSION, urls)

    threading.Thread(target=monitor_connection, daemon=True).start()
    threading.Thread(target=run_flask, args=(args.host, args.port), daemon=True).start()
    time.sleep(2)
    if settings.get("background_mode", True) and not args.no_tray:
        threading.Thread(target=run_tray, daemon=True).start()

    try:
        import tkinter as tk
    except Exception:
        log.exception("tkinter unavailable; running headless (open %s in a browser)", urls[0])
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
        return

    root = tk.Tk()
    root.title(f"Phone Remote v{VERSION}")
    root.geometry("440x520")
    root.configure(bg='#111')
    root.resizable(False, False)
    try:
        root.attributes('-topmost', True)
    except Exception:
        pass

    def on_close():
        if settings.get("background_mode", True):
            root.withdraw()
        else:
            os._exit(0)
    root.protocol("WM_DELETE_WINDOW", on_close)
    tk.Label(root, text=f"🖥️  Phone Remote v{VERSION}", font=("Arial", 16, "bold"), bg='#111', fg='#00ff88').pack(pady=(10, 3))
    pf = tk.Frame(root, bg='#1a1a2e', padx=20, pady=8)
    pf.pack(pady=3)
    tk.Label(pf, text=f"🔐  PIN:  {PIN}", font=("Arial", 22, "bold"), bg='#1a1a2e', fg='#fff').pack()
    tk.Label(pf, text="(remote users only)", font=("Arial", 9), bg='#1a1a2e', fg='#666').pack()
    tk.Label(root, text="✅ Local = auto-connect · No PIN needed", font=("Arial", 10, "bold"), bg='#111', fg='#30d158').pack(pady=(4, 2))
    tk.Label(root, text="Open on any phone (same Wi-Fi or hotspot):", font=("Arial", 11), bg='#111', fg='#888').pack(pady=(4, 2))
    # Show ALL URLs (#1) with copy buttons.
    for url in urls:
        row = tk.Frame(root, bg='#111')
        row.pack(pady=1)
        uv = tk.StringVar(value=url)
        tk.Entry(row, textvariable=uv, font=("Arial", 11, "bold"), bg='#1a1a1a', fg='#007aff',
                 insertbackground='#007aff', relief='flat', bd=5, width=32, justify='center', state='readonly').pack(side='left', padx=2)
        def make_copy(u):
            def _copy():
                root.clipboard_clear(); root.clipboard_append(u)
            return _copy
        tk.Button(row, text="Copy", font=("Arial", 9, "bold"), bg='#00ff88', fg='#000', relief='flat', padx=8, pady=4,
                  command=make_copy(url)).pack(side='left', padx=2)
    tk.Label(root, text="✅ iPhone  ✅ Android  ✅ iPad  ✅ Tablets  ✅ Any browser", font=("Arial", 9), bg='#111', fg='#666').pack(pady=2)
    sl = tk.Label(root, text="🟢 Starting...", font=("Arial", 9), bg='#111', fg='#30d158')
    sl.pack(pady=2)
    tk.Label(root, text=f"📁 {HISTORY_FILE}", font=("Arial", 7), bg='#111', fg='#333').pack()
    tk.Label(root, text="Close = tray · Right-click tray to quit", font=("Arial", 8), bg='#111', fg='#444').pack(side='bottom', pady=6)

    def us():
        while True:
            time.sleep(3)
            try:
                prune_devices()
                with device_lock:
                    n = len(connected_devices)
                ic = {"internet": "🌐", "local": "📶", "offline": "⏳", "starting": "🔄"}
                sl.config(text=f"{ic.get(connection_status,'❓')} {connection_status.upper()} · {settings.get('resolution','480p')} · {n} device(s)")
            except Exception:
                break
    threading.Thread(target=us, daemon=True).start()
    root.mainloop()

if __name__ == '__main__':
    main()
