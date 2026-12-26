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
import hashlib
import hmac
import re
import urllib.request
import py_compile
import traceback
from collections import defaultdict

VERSION = "6.18"
GITHUB_REPO = "Henon5/hmm"  # source for in-app updates + release EXE downloads
APP_DIR = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, 'frozen', False) else __file__))
# Paths can be overridden via env (used by the test suite so it never touches real settings).
SETTINGS_FILE = os.environ.get("PHONEREMOTE_SETTINGS_FILE") or os.path.join(APP_DIR, "PhoneRemote_settings.json")
HISTORY_FILE = os.environ.get("PHONEREMOTE_HISTORY_FILE") or os.path.join(APP_DIR, "PhoneRemote_history.txt")
LOG_FILE = os.environ.get("PHONEREMOTE_LOG_FILE") or os.path.join(APP_DIR, "PhoneRemote.log")
MAX_UPDATE_BYTES = 500 * 1024  # 500 KB cap for /api/update
TOKEN_TTL_SECONDS = 12 * 60 * 60  # 12h session tokens
PIN_MAX_ATTEMPTS = 5
PIN_LOCKOUT_SECONDS = 60
DEVICE_COOKIE = "pcr_device"  # long-lived "trusted device" login (#21)

DEFAULT_SETTINGS = {
    "auto_start": True, "auto_connect": True, "background_mode": True,
    "allow_remote": True, "allow_local": True, "screen_mirror": True,
    "save_history": True, "trust_devices": True, "pin": "", "resolution": "480p",
    "monitor": 1, "update_repo": GITHUB_REPO, "default_mode": "auto",
    "auto_open_shared_links": False, "share_hotkey": True,
    "share_mouse": False, "share_mouse_edge": "right", "share_mouse_target": 2,
    "mouse_ball": True, "ball_speed": "normal", "screen_quality": "balanced",
    "log_input": True,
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
def _is_admin():
    try:
        if sys.platform == "win32":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False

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
            # Relaunch elevated with ONLY the real args, properly quoted, working
            # directory pinned to the exe folder (#34b). Passing the exe path as an
            # argument (the old space-join of sys.argv) made the elevated copy die
            # in argparse — silently — and guaranteed failure whenever the exe sat
            # in a folder containing a space, e.g. "Phone Remote".
            params = subprocess.list2cmdline(sys.argv[1:])
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, APP_DIR, 1)
            if rc and int(rc) > 32:
                log.info("Elevation accepted (rc=%s); elevated copy is starting.", rc)
                sys.exit(0)   # elevated copy is starting
            # Declined/failed elevation used to make the app silently vanish (#33).
            log.error("Administrator request was declined (rc=%s). Continuing without admin: "
                      "the Windows Firewall rule may fail, which can block tablets on public "
                      "Wi-Fi while hotspot still works. To fix: quit Phone Remote, right-click "
                      "PhoneRemote.exe -> Run as administrator, and click Yes.", rc)
            _warn_user("Phone Remote needs administrator permission",
                       "You clicked No on the Windows administrator prompt.\n\n"
                       "Phone Remote will keep starting without admin rights - it still works, "
                       "but tablets may be blocked on public Wi-Fi (home Wi-Fi and hotspot "
                       "usually still work).\n\n"
                       "To fix properly: quit Phone Remote, then right-click PhoneRemote.exe "
                       "-> 'Run as administrator' -> Yes.")
    except SystemExit:
        raise
    except Exception:
        log.exception("ensure_admin failed (continuing without elevation)")

def firewall_rule_exists():
    """True/False whether our inbound firewall rule is present; None when it cannot be told (#36)."""
    if sys.platform != "win32":
        return None
    try:
        r = subprocess.run(['netsh', 'advfirewall', 'firewall', 'show', 'rule', 'name=PhoneRemote'],
                           capture_output=True, creationflags=0x08000000, timeout=10)
        out = (r.stdout or b'').decode(errors='ignore').lower()
        if 'no rules' in out or 'not found' in out:
            return False
        return 'phoneremote' in out
    except Exception:
        return None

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
            log.error("Could not add the Windows Firewall rule (rc=%s: %s). Tablets may then "
                      "work on a hotspot but be blocked on public Wi-Fi. Fix: quit Phone Remote, "
                      "right-click PhoneRemote.exe -> Run as administrator once, click Yes to the "
                      "prompt, then start it normally from then on.", r.returncode,
                      r.stderr.decode(errors="ignore")[:300])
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
SERVER_PORT = 5000   # set from --port in main(); used by the Settings QR code (#33)
# device id -> {"ip","name","type","mode","last_seen"} — many devices can be connected at once (#23)
connected_devices = {}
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
    # Fixed, safe helpers for setting up the tablet as a second screen (#24)
    'display_settings': ('cmd.exe', ['/c', 'start', '', 'ms-settings:display']),
    'virtual_display_page': ('cmd.exe', ['/c', 'start', '', 'https://github.com/nomi-san/parsec-vdd/releases']),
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

def running_version(port):
    """Version of a Phone Remote already answering on this port, else None (#33).

    Two copies on the Desktop used to fight over port 5000 and both die silently.
    Now the second copy detects the first and explains itself."""
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{int(port)}/api/version', timeout=1) as r:
            d = json.loads(r.read().decode('utf-8', 'replace'))
        v = d.get('version') if isinstance(d, dict) else None
        return str(v) if v else None
    except Exception:
        return None

def _warn_user(title, msg):
    """Best-effort visible popup — the EXE build has no console, so print/log alone
    looks like "nothing happened" (#34). Never raises."""
    try:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        try:
            root.attributes('-topmost', True)
        except Exception:
            pass
        messagebox.showwarning(title, msg, parent=root)
        root.destroy()
    except Exception:
        pass

def _startup_fatal(exc):
    """A startup crash must be VISIBLE in the no-console EXE build (#34): log it,
    save PhoneRemote_startup_error.txt next to the exe, and pop it up."""
    tb = ''.join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    log.error("Phone Remote failed to start:\n%s", tb)
    try:
        with open(os.path.join(APP_DIR, "PhoneRemote_startup_error.txt"), "w", encoding="utf-8") as f:
            f.write("Phone Remote v%s failed to start at %s\n\n%s\n" % (VERSION, datetime.datetime.now().isoformat(), tb))
    except Exception:
        pass
    _warn_user("Phone Remote did not start",
               "Phone Remote failed to start.\n\n"
               "The error was saved to PhoneRemote_startup_error.txt next to the app. "
               "Please keep that file / tell me what it says.\n\n" + str(exc)[:300])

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
# token -> {"exp": ts, "device_id":…, "name":…, "type":…, "mode":…, "last_touch": ts}
# Binding the device to its token is what lets several devices be connected at once (#23).
_tokens = {}
_tokens_lock = threading.Lock()
DEVICE_TOUCH_INTERVAL = 5  # seconds between "last seen" writes per device
_pin_attempts = defaultdict(list)  # ip -> [timestamps]

def issue_token(device=None):
    """Issue a session token, remembering which device it belongs to (#23)."""
    tok = secrets.token_urlsafe(32)
    now = time.time()
    rec = {"exp": now + TOKEN_TTL_SECONDS, "last_touch": 0}
    if isinstance(device, dict):
        rec["device_id"] = device.get("id")
        rec["name"] = device.get("name")
        rec["type"] = device.get("type") or ""
        rec["mode"] = device.get("mode") or "auto"
    with _tokens_lock:
        _tokens[tok] = rec
    return tok

def token_record(tok):
    """The session record for a token, or None when unknown/expired."""
    if not tok:
        return None
    with _tokens_lock:
        rec = _tokens.get(tok)
        if rec is None:
            return None
        if rec["exp"] < time.time():
            _tokens.pop(tok, None)
            return None
        return rec

def is_token_valid(tok):
    return token_record(tok) is not None

def current_session():
    """Session record for the request being served (None when unauthenticated)."""
    try:
        return getattr(g, "session", None) or token_record(get_auth_token())
    except Exception:
        return None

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
        tok = get_auth_token()
        rec = token_record(tok)
        if rec is None:
            return jsonify(ok=False, error="unauthorized"), 401
        g.session = rec
        # Keep "connected devices" accurate on every call — throttled, so the 800 ms
        # screen poll does not rewrite state constantly (#23).
        now = time.time()
        if now - rec.get("last_touch", 0) > DEVICE_TOUCH_INTERVAL:
            rec["last_touch"] = now
            touch_device(request.remote_addr, rec.get("device_id") or ("s:" + tok[:8]),
                         rec.get("name"), rec.get("type"), rec.get("mode"))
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

# ---------------------------------------------------------------- trusted devices (#21)
def hash_device_key(raw):
    """Only the SHA-256 of a device key is ever stored (never the key itself)."""
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()

def _trusted_list():
    devices = settings.get("trusted_devices")
    return devices if isinstance(devices, list) else []

def clean_device_name(name):
    """Strip control chars, collapse whitespace, cap length."""
    name = re.sub(r'[\x00-\x1f\x7f]', ' ', str(name or ''))
    return re.sub(r'\s+', ' ', name).strip()[:40]

def device_label(ua):
    """Friendly default name from a browser User-Agent."""
    ua = ua or ''
    kind = 'Device'
    if ua:
        kind = 'Browser'
        if 'iPad' in ua or 'Tablet' in ua:
            kind = 'iPad' if 'iPad' in ua else 'Tablet'
        elif re.search(r'iPhone|Mobile|Android.+Mobile', ua):
            kind = 'Phone'
    if 'Edg' in ua:
        br = 'Edge'
    elif 'Firefox' in ua or 'FxiOS' in ua:
        br = 'Firefox'
    elif 'Chrome' in ua or 'CriOS' in ua:
        br = 'Chrome'
    elif 'Safari' in ua:
        br = 'Safari'
    else:
        br = ''
    return clean_device_name(f"{kind} · {br}".strip(' ·')) or 'Device'

def trust_device(name, ua='', device_type=None, mode=None):
    """Register this browser as trusted. Returns the raw device key (shown once, to that browser)."""
    raw = secrets.token_urlsafe(32)
    now = time.time()
    settings["trusted_devices"] = _trusted_list() + [{
        "id": secrets.token_hex(6), "hash": hash_device_key(raw),
        "name": clean_device_name(name) or device_label(ua),
        "created": now, "last_seen": now,
        "type": normalize_device_type(device_type) or detect_device_type(ua),
        "mode": normalize_mode(mode), "monitor": None,
    }]
    save_settings(settings)
    return raw

def trusted_device_from_key(raw):
    """Return the trusted-device record for a raw key (constant-time compare), else None."""
    if not raw or not isinstance(raw, str) or len(raw) > 200:
        return None
    if not settings.get("trust_devices", True):
        return None
    h = hash_device_key(raw)
    for d in _trusted_list():
        stored = d.get("hash", "")
        if isinstance(stored, str) and hmac.compare_digest(stored, h):
            return d
    return None

def find_trusted_device(device_id):
    for d in _trusted_list():
        if d.get("id") == device_id:
            return d
    return None

def revoke_trusted_device(device_id):
    before = _trusted_list()
    after = [d for d in before if d.get("id") != device_id]
    if len(after) == len(before):
        return False
    settings["trusted_devices"] = after
    save_settings(settings)
    return True

def rename_trusted_device(device_id, name):
    d = find_trusted_device(device_id)
    name = clean_device_name(name)
    if not d or not name:
        return False
    d["name"] = name
    save_settings(settings)
    return True

def revoke_all_trusted_devices():
    settings["trusted_devices"] = []
    save_settings(settings)

def public_trusted_devices():
    """Safe view for the UI: no hashes, ever."""
    return [{"id": d.get("id"), "name": d.get("name", "Device"),
             "created": d.get("created"), "last_seen": d.get("last_seen"),
             "type": d.get("type") or "", "mode": d.get("mode") or "auto",
             "monitor": d.get("monitor")}
            for d in _trusted_list()]

def set_trusted_device_prefs(device_id, device_type=None, mode=None, monitor=None):
    """Remember a device's type / view mode / display so it comes back the same way (#23, #24)."""
    d = find_trusted_device(device_id)
    if not d:
        return False
    changed = False
    if device_type is not None:
        t = normalize_device_type(device_type)
        if t:
            d["type"] = t
            changed = True
    if mode is not None:
        d["mode"] = normalize_mode(mode)
        changed = True
    if monitor is not None:
        try:
            d["monitor"] = int(monitor)
            changed = True
        except (TypeError, ValueError):
            pass
    if changed:
        save_settings(settings)
    return changed

def request_device_key(body=None):
    """Device key from the JSON body, X-Device-Key header, or the pcr_device cookie."""
    raw = (body or {}).get("device_key") if isinstance(body, dict) else None
    raw = raw or request.headers.get('X-Device-Key') or request.cookies.get(DEVICE_COOKIE) or ''
    return raw if isinstance(raw, str) else ''

def mark_trusted_seen(dev, ip):
    try:
        dev["last_seen"] = time.time()
        save_settings(settings)
    except Exception:
        log.exception("mark_trusted_seen failed")
    touch_device(ip, dev.get("id"), dev.get("name"), dev.get("type"), dev.get("mode"))

def set_device_cookie(resp, raw_key):
    """1-year cookie so every tab/browser-session on this device auto-logs-in (cookie is HttpOnly)."""
    resp.set_cookie(DEVICE_COOKIE, raw_key, max_age=365 * 24 * 3600, httponly=True,
                    samesite='Lax', path='/')
    return resp

# ---------------------------------------------------------------- displays / second screen (#24)
_mons_lock = threading.Lock()
_mons_cache = {"ts": 0.0, "out": None, "mss_id": None}
MONS_TTL = 10.0  # displays rarely change; stop creating a fresh mss session per frame (#35).
# The cache is keyed by the mss module object: if the module object is ever swapped
# (e.g. patched in tests), the cached list is ignored instead of serving stale data.

def list_monitors(force=False):
    """
    Every display attached to the PC, with its real position in the Windows desktop.
    Index 1 is the primary; higher indexes are additional screens (including a virtual
    one added by a display driver). The tablet can BE any of them (#24).
    """
    if HAS_SCREEN:
        with _mons_lock:
            if not force and _mons_cache["out"] is not None and _mons_cache.get("mss_id") == id(mss) and time.monotonic() - _mons_cache["ts"] < MONS_TTL:
                return [dict(m) for m in _mons_cache["out"]]
    out = []
    if HAS_SCREEN:
        try:
            with mss.mss() as sct:
                for i, m in enumerate(sct.monitors):
                    if i == 0:
                        continue  # index 0 is the union of all displays, not a real one
                    out.append({"index": i, "left": int(m.get("left", 0)), "top": int(m.get("top", 0)),
                                "width": int(m.get("width", 0)), "height": int(m.get("height", 0)),
                                "primary": i == 1, "name": "Display %d" % i})
        except Exception:
            log.exception("list_monitors failed")
    if not out:
        out = [{"index": 1, "left": 0, "top": 0, "width": SRES[0], "height": SRES[1],
                "primary": True, "name": "Display 1"}]
    else:
        with _mons_lock:
            _mons_cache["ts"] = time.monotonic()
            _mons_cache["out"] = [dict(m) for m in out]
            _mons_cache["mss_id"] = id(mss)
    return out

def get_monitor(index):
    """Geometry of one display; falls back to the primary display."""
    mons = list_monitors()
    try:
        index = int(index)
    except (TypeError, ValueError):
        index = 1
    for m in mons:
        if m["index"] == index:
            return m
    return mons[0]

def desktop_bounds():
    """The rectangle covering ALL displays — so the mouse can travel between them (#24)."""
    mons = list_monitors()
    left = min(m["left"] for m in mons)
    top = min(m["top"] for m in mons)
    right = max(m["left"] + m["width"] for m in mons)
    bottom = max(m["top"] + m["height"] for m in mons)
    return {"left": left, "top": top, "width": right - left, "height": bottom - top}

def map_pct_to_monitor(x_pct, y_pct, mon):
    """
    Turn a tap on the tablet's picture into an ABSOLUTE point inside the display it is
    showing — so tapping the tablet really puts the mouse on that screen (#24).
    Pure function — unit tested.
    """
    x_pct = max(0.0, min(100.0, float(x_pct)))
    y_pct = max(0.0, min(100.0, float(y_pct)))
    x = mon["left"] + int(round(x_pct / 100.0 * mon["width"]))
    y = mon["top"] + int(round(y_pct / 100.0 * mon["height"]))
    x = max(mon["left"], min(x, mon["left"] + mon["width"] - 1))
    y = max(mon["top"], min(y, mon["top"] + mon["height"] - 1))
    return x, y

def screen_frame(res=None, monitor=None):
    """One mirrored frame plus the geometry of the display and the real PC cursor (#24, #26)."""
    mon = get_monitor(monitor if monitor is not None else settings.get("monitor", 1))
    return {"img": cap_screen(res, mon["index"]), "monitor": mon,
            "monitors": list_monitors(), "res": res if res in RES_MAP else settings.get("resolution", "480p"),
            "cursor": cursor_state(mon["index"]), "version": VERSION}

_input_seen = set()
_input_count = {}
_input_lock = threading.Lock()

def log_input(kind, detail=""):
    """
    Log input arriving from a device (#28). The first event of each kind is logged at
    INFO so you can SEE in the PC console that the tablet is really reaching the PC —
    that is the fastest way to tell whether a touch problem is the tablet or the network.
    Everything after that is logged at DEBUG so the console is not flooded.
    """
    if not settings.get("log_input", True):
        return
    who = "?"
    try:
        dev = trusted_device_from_key(request_device_key())
        who = dev.get("name") if dev else (request.remote_addr or "?")
    except Exception:
        who = "?"
    key = (who, kind)
    with _input_lock:
        first = key not in _input_seen
        _input_seen.add(key)
        _input_count[key] = _input_count.get(key, 0) + 1
        n = _input_count[key]
    if first:
        log.info("Input from %s: %s %s  (this device is reaching the PC)", who, kind, detail)
    else:
        log.debug("Input #%d from %s: %s %s", n, who, kind, detail)

# ---------------------------------------------------------------- lossless code transfer (#29)
# Code passed between devices / AIs must arrive byte-for-byte: exact UTF-8, exact
# line endings, tabs, trailing spaces and blank lines intact. Nothing on this path
# is normalized (no NFC/NFD), smart-quoted, entity-decoded or silently truncated.
# Transfers are verified with sha256 per chunk AND overall, and an incomplete
# transfer is REFUSED with the missing part numbers — never saved half-way (#29).
MAX_CODE_BYTES = 10 * 1024 * 1024         # hard cap for one assembled transfer
MAX_CODE_CHUNK_BYTES = 2 * 1024 * 1024    # hard cap for one chunk
MAX_CODE_PARTS = 10000
_SHA256_RE = re.compile(r'^[0-9a-f]{64}$')
_TRANSFER_ID_RE = re.compile(r'^[A-Za-z0-9_-]{1,64}$')
_PART_HEADER_RE = re.compile(r'\[\[PART\s+(\d+)\s*/\s*(\d+)\s*\|([^\]]*)\]\]')
_code_transfers = {}
_code_transfers_lock = threading.Lock()

def code_fingerprint(data):
    """
    Fingerprint exact bytes: {sha256, byte_length, line_count, line_ending}.
    `data` may be bytes or str (str is encoded as UTF-8 exactly as-is).
    The data itself is never altered in any way.
    """
    if isinstance(data, str):
        data = data.encode('utf-8')
    raw = bytes(data)
    crlf = raw.count(b'\r\n')
    lf = raw.count(b'\n') - crlf
    cr = raw.count(b'\r') - crlf
    kinds = [name for name, n in (('CRLF', crlf), ('LF', lf), ('CR', cr)) if n]
    ending = 'MIXED' if len(kinds) > 1 else (kinds[0] if kinds else 'NONE')
    if not raw:
        lines = 0
    elif b'\n' in raw:
        lines = raw.count(b'\n') + (0 if raw.endswith(b'\n') else 1)
    elif b'\r' in raw:
        lines = raw.count(b'\r') + (0 if raw.endswith(b'\r') else 1)
    else:
        lines = 1
    return {"sha256": hashlib.sha256(raw).hexdigest(), "byte_length": len(raw),
            "line_count": lines, "line_ending": ending}

def _chunk_bytes(data, encoding):
    # Exact bytes for one chunk. Returns (bytes_or_None, error_or_None). No normalization, ever.
    enc = str(encoding or 'raw').lower()
    if enc in ('raw', 'utf8', 'utf-8', 'text'):
        if not isinstance(data, str):
            return None, "chunk data must be a string (or send encoding=b64 with base64 text)"
        try:
            return data.encode('utf-8'), None
        except UnicodeEncodeError:
            return None, "chunk data is not encodable as UTF-8 (lone surrogates?) — resend as encoding=b64"
    if enc in ('b64', 'base64'):
        if not isinstance(data, str):
            return None, "base64 chunk data must be a string"
        try:
            return base64.b64decode(''.join(data.split()), validate=True), None
        except Exception:
            return None, "chunk data is not valid base64"
    return None, "unknown encoding %r (use raw or b64)" % enc

def _as_int(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().isdigit():
        return int(v.strip())
    return None

def _normalize_code_chunk(spec):
    # Validate one chunk spec -> (chunk_or_None, error_or_None, http_status).
    # chunk = {transfer_id, index, total, data(bytes), sha256, byte_length, total_sha256}
    tid = spec.get('transfer_id') if spec.get('transfer_id') is not None else spec.get('id')
    tid = str(tid or '').strip()
    if not _TRANSFER_ID_RE.match(tid):
        return None, "transfer_id must be 1-64 chars of A-Z a-z 0-9 _ - (got %r)" % tid, 400
    index = _as_int(spec.get('index'))
    total = _as_int(spec.get('total'))
    if index is None or total is None:
        return None, "part %s: index and total must be integers" % tid, 400
    if total < 1 or total > MAX_CODE_PARTS:
        return None, "part %s: total %d out of range (1..%d)" % (tid, total, MAX_CODE_PARTS), 400
    if index < 1 or index > total:
        return None, "part %s: index %d out of range 1..%d" % (tid, index, total), 400
    encoding = spec.get('encoding')
    data = spec.get('data')
    if data is None and 'data_b64' in spec:
        data = spec.get('data_b64')
        encoding = encoding or 'b64'   # explicit encoding=b64 + data_b64 field both work (#29)
    raw, err = _chunk_bytes(data, encoding)
    if err:
        return None, "part %s %d/%d: %s" % (tid, index, total, err), 400
    if len(raw) > MAX_CODE_CHUNK_BYTES:
        return None, "part %s %d/%d too large (%d bytes, max %d)" % (
            tid, index, total, len(raw), MAX_CODE_CHUNK_BYTES), 413
    want_len = _as_int(spec.get('byte_length') if spec.get('byte_length') is not None else spec.get('bytes'))
    if spec.get('byte_length') is not None or spec.get('bytes') is not None:
        if want_len is None:
            return None, "part %s %d/%d: byte_length must be an integer" % (tid, index, total), 400
        if want_len != len(raw):
            return None, ("part %s %d/%d byte_length mismatch: header says %d bytes, "
                          "data is %d bytes — refusing truncated/corrupt chunk") % (
                              tid, index, total, want_len, len(raw)), 400
    want_sha = str(spec.get('sha256') or '').strip().lower()
    if not _SHA256_RE.match(want_sha):
        return None, ("part %s %d/%d: sha256 missing or not 64 hex chars — "
                      "refusing unverified chunk") % (tid, index, total), 400
    got_sha = hashlib.sha256(raw).hexdigest()
    if got_sha != want_sha:
        return None, ("part %s %d/%d sha256 mismatch: header says %s, data hashes to %s "
                      "— refusing corrupt chunk") % (tid, index, total, want_sha, got_sha), 400
    want_total = spec.get('total_sha256') if spec.get('total_sha256') is not None else spec.get('overall_sha256')
    total_sha = str(want_total).strip().lower() if want_total else None
    if total_sha and not _SHA256_RE.match(total_sha):
        return None, "part %s: total_sha256 must be 64 hex chars" % tid, 400
    return {"transfer_id": tid, "index": index, "total": total, "data": raw,
            "sha256": got_sha, "byte_length": len(raw), "total_sha256": total_sha}, None, 200

def _transfer_view(tid):
    st = _code_transfers.get(tid)
    if not st:
        return None
    received = sorted(st['parts'])
    missing = [i for i in range(1, st['total'] + 1) if i not in st['parts']]
    return {"transfer_id": tid, "total": st['total'], "received": received,
            "missing": missing, "complete": not missing,
            "total_sha256": st.get('total_sha256')}

def _store_code_chunks(chunks):
    # Validate ALL chunks against stored state first, then commit — a bad chunk
    # late in a batch must not leave a half-stored batch behind (#29).
    with _code_transfers_lock:
        planned = {}
        def plan_for(tid):
            if tid not in planned:
                st = _code_transfers.get(tid)
                planned[tid] = {"total": st['total'] if st else None,
                                "total_sha256": st.get('total_sha256') if st else None,
                                "parts": dict(st['parts']) if st else {}}
            return planned[tid]
        order = []
        for c in chunks:
            tid = c['transfer_id']
            if tid not in order:
                order.append(tid)
            p = plan_for(tid)
            if p['total'] is not None and p['total'] != c['total']:
                return None, ("transfer %s: part %d says total=%d but earlier parts say "
                              "total=%d — refusing to mix transfers" % (tid, c['index'], c['total'], p['total'])), 400
            p['total'] = c['total']
            if c.get('total_sha256'):
                if p['total_sha256'] and p['total_sha256'] != c['total_sha256']:
                    return None, "transfer %s: conflicting total_sha256 between parts — refusing" % tid, 400
                p['total_sha256'] = c['total_sha256']
            prev = p['parts'].get(c['index'])
            if prev is not None and prev != c['data']:
                return None, ("transfer %s: conflicting duplicate part %d (same index, "
                              "different content) — refusing" % (tid, c['index'])), 409
            p['parts'][c['index']] = c['data']
        for tid in order:
            p = planned[tid]
            st = _code_transfers.get(tid)
            if st is None:
                while len(_code_transfers) >= 50:   # keep only recent transfers in memory
                    oldest = min(_code_transfers, key=lambda k: _code_transfers[k].get('created', 0))
                    _code_transfers.pop(oldest, None)
                st = {"total": p['total'], "total_sha256": p['total_sha256'],
                      "parts": {}, "created": time.time()}
                _code_transfers[tid] = st
            st['total'] = p['total']
            if p['total_sha256']:
                st['total_sha256'] = p['total_sha256']
            st['parts'].update(p['parts'])
        return [_transfer_view(t) for t in order], None, 200

def _assemble_code_transfer(transfer_id, total_sha256=None):
    # Returns (payload_dict, http_status). On failure NOTHING is consumed or
    # written: the parts stay stored so the missing ones can still be sent (#29).
    tid = str(transfer_id or '').strip()
    if not _TRANSFER_ID_RE.match(tid):
        return {"ok": False, "error": "transfer_id must be 1-64 chars of A-Z a-z 0-9 _ -"}, 400
    want_total = str(total_sha256).strip().lower() if total_sha256 else None
    if want_total and not _SHA256_RE.match(want_total):
        return {"ok": False, "error": "total_sha256 must be 64 hex chars"}, 400
    with _code_transfers_lock:
        st = _code_transfers.get(tid)
        if not st:
            return {"ok": False, "transfer_id": tid,
                    "error": "unknown transfer_id %r — no parts stored under this id" % tid}, 404
        view = _transfer_view(tid)
        if view['missing']:
            return {"ok": False, "error": ("transfer %s is incomplete: missing part(s) %s "
                    "of %d — nothing assembled or written. Send the missing part(s) and retry."
                    % (tid, view['missing'], st['total'])), **view}, 400
        size = sum(len(st['parts'][i]) for i in range(1, st['total'] + 1))
        if size > MAX_CODE_BYTES:
            return {"ok": False, "error": "assembled transfer too large (%d bytes, max %d)" % (
                size, MAX_CODE_BYTES), **view}, 413
        raw = b''.join(st['parts'][i] for i in range(1, st['total'] + 1))
        fp = code_fingerprint(raw)
        expected = want_total or st.get('total_sha256')
        if expected and expected != fp['sha256']:
            return {"ok": False, "error": ("total_sha256 mismatch for transfer %s: expected %s, "
                    "assembled code hashes to %s — refusing. The parts do not belong together."
                    % (tid, expected, fp['sha256'])), **view, **fp}, 400
        try:
            text = raw.decode('utf-8')   # strict: never replace/invent characters
        except UnicodeDecodeError:
            return {"ok": False, "error": "assembled bytes of transfer %s are not valid UTF-8 text" % tid,
                    **view, **fp}, 400
        total = st['total']
        del _code_transfers[tid]
    log.info("Code transfer %s assembled losslessly: %s (%d bytes, %d lines, %s)",
             tid, fp['sha256'], fp['byte_length'], fp['line_count'], fp['line_ending'])
    return {"ok": True, "transfer_id": tid, "code": text, "parts": total, **fp}, 200

def parse_code_envelope(text):
    """
    Parse Telegram-style [[PART n/total | id=.. | bytes=.. | sha256=..]] blocks.
    Returns (specs, errors). Payload text is preserved exactly, except the single
    line-break separator that puts [[END_PART]] on its own line. A block with no
    [[END_PART]] is reported as truncated and refused (#29).
    """
    if not isinstance(text, str):
        return [], ["envelope payload must be text"]
    specs, errors = [], []
    pos, blockno = 0, 0
    while True:
        m = _PART_HEADER_RE.search(text, pos)
        if not m:
            break
        blockno += 1
        endm = text.find('[[END_PART]]', m.end())
        if endm == -1:
            errors.append("part block %d (part %s/%s) has no [[END_PART]] marker — "
                          "truncated chunk refused" % (blockno, m.group(1), m.group(2)))
            break
        start = m.end()
        if text[start:start + 2] == '\r\n':
            start += 2
        elif text[start:start + 1] in ('\n', '\r'):
            start += 1
        region = text[start:endm]
        if region.endswith('\r\n'):
            region = region[:-2]
        elif region.endswith('\n') or region.endswith('\r'):
            region = region[:-1]
        fields = {}
        for piece in m.group(3).split('|'):
            piece = piece.strip()
            if not piece:
                continue
            if '=' not in piece:
                errors.append("part block %d: malformed header field %r" % (blockno, piece))
                continue
            k, v = piece.split('=', 1)
            fields[k.strip().lower()] = v.strip()
        specs.append({"index": m.group(1), "total": m.group(2),
                      "transfer_id": fields.get('id') or fields.get('transfer_id'),
                      "byte_length": fields.get('bytes') or fields.get('byte_length'),
                      "sha256": fields.get('sha256'), "encoding": fields.get('encoding'),
                      "total_sha256": fields.get('total_sha256') or fields.get('overall_sha256'),
                      "data": region})
        pos = endm + len('[[END_PART]]')
    return specs, errors

def _write_exact(path, raw):
    # Write bytes exactly as given — no newline translation, no encoding surprises (#29).
    with open(path, 'wb') as f:
        f.write(bytes(raw))


INPUT_HELP = ("This PC cannot be controlled yet: the input driver (pynput) is not available. "
              "On the PC, install it with  pip install pynput  and restart Phone Remote.")

def type_direct(text):
    """
    Type text as real keystrokes — exactly like a keyboard attached to the PC (#24).
    Used by tablet mode so writing is direct: no text box, no Send button, and the
    user's clipboard is never touched.
    """
    if not text:
        return
    kb.type(text)

# ---------------------------------------------------------------- sharing & files (#25)
MAX_FILE_BYTES = 200 * 1024 * 1024      # 200 MB cap per transferred file
MAX_SHARE_LEN = 20000                   # cap on shared text
SHARE_TTL_SECONDS = 600                 # an uncollected share expires after 10 minutes
SHARE_TYPES = ("url", "text", "file", "clipboard")

_shares = []                            # newest last: {id,type,value,name,size,ts,source}
_shares_lock = threading.Lock()

def add_share(kind, value, name=None, size=None, source="pc"):
    """Queue something from the PC for the connected devices to pick up (#25)."""
    if kind not in SHARE_TYPES:
        return None
    if kind in ("text", "url", "clipboard"):
        value = str(value or "")[:MAX_SHARE_LEN]
        if not value.strip():
            return None
    item = {"id": secrets.token_hex(6), "type": kind, "value": value, "name": name,
            "size": size, "ts": time.time(), "source": source}
    now = time.time()
    with _shares_lock:
        _shares[:] = [x for x in _shares if now - x["ts"] < SHARE_TTL_SECONDS][-19:]
        _shares.append(item)
    log.info("Share queued: %s from %s", kind, source)
    return item

def pending_shares(since=0):
    now = time.time()
    with _shares_lock:
        return [dict(x) for x in _shares if x["ts"] > float(since or 0) and now - x["ts"] < SHARE_TTL_SECONDS]

def clear_share(share_id=None, clear_all=False):
    with _shares_lock:
        if clear_all:
            _shares[:] = []
            return True
        before = len(_shares)
        _shares[:] = [x for x in _shares if x["id"] != share_id]
        return len(_shares) != before

def pc_clipboard_get():
    """Read the PC clipboard (never raises)."""
    try:
        import pyperclip
        return pyperclip.paste() or ""
    except Exception:
        pass
    try:
        r = subprocess.run(['powershell', '-NoProfile', '-Command', 'Get-Clipboard -Raw'],
                           capture_output=True, timeout=5, creationflags=0x08000000 if sys.platform == "win32" else 0)
        return r.stdout.decode('utf-8', errors='replace').rstrip("\r\n")
    except Exception:
        log.exception("pc_clipboard_get failed")
        return ""

def pc_clipboard_set(text):
    """Put text on the PC clipboard. Returns True on success."""
    try:
        import pyperclip
        pyperclip.copy(text)
        return True
    except Exception:
        pass
    try:
        b64 = base64.b64encode(text.encode('utf-16-le')).decode()
        ps = ("$t=[System.Text.Encoding]::Unicode.GetString("
              "[System.Convert]::FromBase64String('%s')); Set-Clipboard -Value $t" % b64)
        subprocess.run(['powershell', '-NoProfile', '-Command', ps], capture_output=True, timeout=5,
                       creationflags=0x08000000 if sys.platform == "win32" else 0)
        return True
    except Exception:
        log.exception("pc_clipboard_set failed")
        return False

def looks_like_url(text):
    t = str(text or "").strip()
    if not t or " " in t or len(t) > 2000:
        return False
    return bool(re.match(r'^(https?://\S+|www\.\S+)$', t, re.I))

def share_pc_clipboard():
    """Push whatever is on the PC clipboard to the connected devices (hotkey/tray) (#25)."""
    text = pc_clipboard_get()
    if not text.strip():
        return None
    kind = "url" if looks_like_url(text) else "clipboard"
    return add_share(kind, text, source="pc")

# ---- files: strictly confined to the user's home folder (#25)
def home_root():
    return os.path.abspath(os.path.expanduser("~"))

def inbox_dir():
    """Where files sent FROM the tablet are saved on the PC."""
    base = os.path.join(home_root(), "Downloads")
    if not os.path.isdir(base):
        base = home_root()
    d = os.path.join(base, "PhoneRemote")
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        log.exception("inbox_dir failed")
        return base
    return d

def safe_path(rel):
    """
    Resolve a path for the file browser, confined to the user's home folder.
    Returns an absolute path, or None when the path tries to escape (#25 security).
    """
    rel = str(rel or "").replace("\\", "/").strip()
    if rel in ("", "/", ".", "~"):
        return home_root()
    # Absolute paths and drive letters are refused outright rather than silently
    # reinterpreted, so "C:/Windows" or "/etc/passwd" can never be reached (#25 security).
    if rel.startswith("/") or re.match(r'^[A-Za-z]:', rel):
        return None
    if rel.startswith("~"):
        rel = rel.lstrip("~").lstrip("/")
    target = os.path.abspath(os.path.join(home_root(), rel))
    root = home_root()
    if target != root and not target.startswith(root + os.sep):
        return None
    # Resolve EVERY component, not just the final one: a symlinked folder inside
    # home must not smuggle a nested path (link/secret.txt) outside it.
    try:
        real_root = os.path.realpath(root)
        real = os.path.realpath(target)
        if real != real_root and not real.startswith(real_root + os.sep):
            return None
    except Exception:
        return None
    return target

def list_directory(rel):
    """Folder listing for the tablet's file browser (#25)."""
    path = safe_path(rel)
    if not path or not os.path.isdir(path):
        return None
    items = []
    try:
        for entry in sorted(os.listdir(path), key=lambda n: (not os.path.isdir(os.path.join(path, n)), n.lower()))[:500]:
            full = os.path.join(path, entry)
            try:
                st = os.stat(full)
                items.append({"name": entry, "dir": os.path.isdir(full), "size": st.st_size,
                              "mtime": st.st_mtime})
            except Exception:
                continue
    except Exception:
        log.exception("list_directory failed")
        return None
    relpath = os.path.relpath(path, home_root()).replace("\\", "/")
    if relpath == ".":
        relpath = ""
    parent = "" if not relpath else os.path.dirname(relpath).replace("\\", "/")
    return {"path": relpath, "parent": parent, "abs": path, "items": items}

def safe_filename(name):
    """Strip any directory part and dodgy characters from an uploaded filename."""
    name = os.path.basename(str(name or "").replace("\\", "/")).strip()
    name = re.sub(r'[^A-Za-z0-9._ ()\-]', '_', name).strip(". ")
    return name or ("file-%s.bin" % secrets.token_hex(4))

def save_uploaded_file(storage, folder=None):
    """Store a file sent from the tablet into the PC's PhoneRemote folder (#25)."""
    name = safe_filename(getattr(storage, "filename", ""))
    target_dir = inbox_dir() if folder is None else folder
    dest = os.path.join(target_dir, name)
    base, ext = os.path.splitext(name)
    n = 1
    while os.path.exists(dest):            # never overwrite an existing file
        dest = os.path.join(target_dir, "%s (%d)%s" % (base, n, ext))
        n += 1
    storage.save(dest)
    size = os.path.getsize(dest)
    return dest, size

def human_size(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "?"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%.0f %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return "?"

# ---------------------------------------------------------------- shared mouse (#26)
MOUSE_EDGES = ("off", "right", "left", "top", "bottom")

def cursor_position():
    """Where the PC mouse actually is right now (absolute desktop pixels), or None."""
    if mouse is None:
        return None
    try:
        x, y = mouse.position
        return int(x), int(y)
    except Exception:
        return None

def cursor_monitor(pos=None, mons=None):
    """Which display the PC mouse is currently on."""
    pos = pos or cursor_position()
    mons = mons or list_monitors()
    if not pos:
        return None
    x, y = pos
    for m in mons:
        if m["left"] <= x < m["left"] + m["width"] and m["top"] <= y < m["top"] + m["height"]:
            return m
    return None

def cursor_state(monitor_index=None):
    """
    The PC cursor, expressed both absolutely and as a percentage of the display being
    mirrored — so every device can DRAW the real mouse on its own screen (#26).
    Without this the mirror is just a picture with no pointer at all.
    """
    pos = cursor_position()
    if not pos:
        return {"visible": False}
    mons = list_monitors()
    mon = get_monitor(monitor_index) if monitor_index is not None else (cursor_monitor(pos, mons) or mons[0])
    on = cursor_monitor(pos, mons)
    rel_x = (pos[0] - mon["left"]) / float(mon["width"] or 1) * 100.0
    rel_y = (pos[1] - mon["top"]) / float(mon["height"] or 1) * 100.0
    return {"visible": True, "x": pos[0], "y": pos[1],
            "pct_x": round(rel_x, 2), "pct_y": round(rel_y, 2),
            "monitor": mon["index"], "on_monitor": on["index"] if on else None,
            "in_view": bool(on and on["index"] == mon["index"])}

def warp_cursor(x, y):
    """Put the PC mouse at an absolute desktop position."""
    if mouse is None:
        return False
    try:
        mouse.position = (int(x), int(y))
        return True
    except Exception:
        log.exception("warp_cursor failed")
        return False

def edge_target_position(mon, edge, offset_pct=50.0):
    """
    Where the cursor should appear on `mon` when it arrives over `edge` (#26).
    Arriving from the right-hand screen -> appear at its left edge, and so on.
    """
    off = max(0.0, min(100.0, float(offset_pct))) / 100.0
    if edge == "right":      # travelled off the right side -> land on the left side
        return mon["left"] + 2, mon["top"] + int(mon["height"] * off)
    if edge == "left":
        return mon["left"] + mon["width"] - 3, mon["top"] + int(mon["height"] * off)
    if edge == "bottom":
        return mon["left"] + int(mon["width"] * off), mon["top"] + 2
    if edge == "top":
        return mon["left"] + int(mon["width"] * off), mon["top"] + mon["height"] - 3
    return mon["left"] + mon["width"] // 2, mon["top"] + mon["height"] // 2

def hit_edge(pos, mon, edge, margin=1):
    """True when the cursor is pressed against `edge` of display `mon`."""
    if not pos or not mon:
        return False
    x, y = pos
    if edge == "right":
        return x >= mon["left"] + mon["width"] - 1 - margin
    if edge == "left":
        return x <= mon["left"] + margin
    if edge == "top":
        return y <= mon["top"] + margin
    if edge == "bottom":
        return y >= mon["top"] + mon["height"] - 1 - margin
    return False

def share_mouse_step(last_holder=None):
    """
    One tick of mouse sharing between the PC screen and the tablet's screen (#26).
    If the cursor is pushed against the configured edge of one display, it is moved onto
    the other one — so one mouse genuinely travels between the PC and the tablet.
    Returns the index of the display now holding the cursor (or None when idle).
    """
    if not settings.get("share_mouse", False):
        return None
    edge = settings.get("share_mouse_edge", "right")
    if edge not in MOUSE_EDGES or edge == "off":
        return None
    pos = cursor_position()
    mons = list_monitors()
    if not pos or len(mons) < 2:
        return None
    src = cursor_monitor(pos, mons)
    if not src:
        return None
    target_idx = int(settings.get("share_mouse_target", 2) or 2)
    dst = None
    for m in mons:
        if m["index"] == target_idx and m["index"] != src["index"]:
            dst = m
    if dst is None:
        for m in mons:                       # fall back to "the other display"
            if m["index"] != src["index"]:
                dst = m
                break
    if dst is None or not hit_edge(pos, src, edge):
        return src["index"]
    # keep the cursor at the same relative height/width so it feels continuous
    if edge in ("right", "left"):
        off = (pos[1] - src["top"]) / float(src["height"] or 1) * 100.0
    else:
        off = (pos[0] - src["left"]) / float(src["width"] or 1) * 100.0
    x, y = edge_target_position(dst, edge, off)
    if warp_cursor(x, y):
        log.info("Shared mouse: display %d -> display %d", src["index"], dst["index"])
        return dst["index"]
    return src["index"]

def run_mouse_share():
    """Background watcher that moves the cursor between the PC screen and the tablet (#26)."""
    last = None
    armed = True
    while True:
        try:
            if settings.get("share_mouse", False) and mouse is not None:
                pos = cursor_position()
                mons = list_monitors()
                src = cursor_monitor(pos, mons) if pos else None
                edge = settings.get("share_mouse_edge", "right")
                if src and not hit_edge(pos, src, edge, margin=3):
                    armed = True                       # left the edge: re-arm the jump
                if armed:
                    holder = share_mouse_step(last)
                    if holder is not None and src and holder != src["index"]:
                        last = holder
                        armed = False                  # do not bounce straight back
        except Exception:
            log.exception("run_mouse_share failed")
        time.sleep(0.05)

# ---------------------------------------------------------------- device types & modes (#23)
VALID_DEVICE_TYPES = ("phone", "tablet", "desktop")
VALID_MODES = ("auto", "phone", "tablet")

def detect_device_type(ua):
    """
    Classify a device from its User-Agent: 'phone', 'tablet' or 'desktop'.
    Note: iPadOS 13+ Safari claims to be a Mac, so the browser also sends its own
    detection (touch points + screen size) — see detectDevice() in the page JS.
    """
    ua = (ua or "").lower()
    if not ua:
        return "desktop"
    if "ipad" in ua or "tablet" in ua or "playbook" in ua or "silk" in ua:
        return "tablet"
    if "android" in ua:
        # Android phones carry "Mobile"; Android tablets do not.
        return "tablet" if "mobile" not in ua else "phone"
    if any(t in ua for t in ("iphone", "ipod", "windows phone", "blackberry", "bb10")):
        return "phone"
    if "mobile" in ua:
        return "phone"
    return "desktop"

def normalize_device_type(v, default=""):
    v = str(v or "").strip().lower()
    return v if v in VALID_DEVICE_TYPES else default

def normalize_mode(v, default="auto"):
    """View mode: auto (detect), phone (full remote) or tablet (screen + keyboard)."""
    v = str(v or "").strip().lower()
    return v if v in VALID_MODES else default

def effective_mode(mode, device_type):
    """Resolve 'auto' into the concrete UI this device should get."""
    mode = normalize_mode(mode)
    if mode != "auto":
        return mode
    return "tablet" if normalize_device_type(device_type) == "tablet" else "phone"

# ---------------------------------------------------------------- in-app updater (#22)
VERSION_RE = re.compile(r'^VERSION\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)

def repo_slug():
    """'owner/name' of the GitHub repo to update from. '' disables update checks."""
    slug = str(settings.get("update_repo") or GITHUB_REPO or "").strip().strip('/')
    return slug if re.match(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$', slug) else ''

def parse_version(text):
    """Extract VERSION from Python source (None if absent)."""
    m = VERSION_RE.search(text or "")
    return m.group(1).strip() if m else None

def version_tuple(v):
    return tuple(int(p) for p in re.findall(r'\d+', str(v or ""))[:4])

def is_newer_version(candidate, current=None):
    c = version_tuple(candidate)
    cur = version_tuple(current or VERSION)
    return bool(c) and c > cur

# Injectable so tests (and only tests) can serve fake responses without touching the network.
_urlopen = urllib.request.urlopen

def http_get(url, limit=MAX_UPDATE_BYTES, timeout=10):
    """Download text with a hard size cap. Raises on error / oversize / bad URL."""
    if not url.startswith("https://"):
        raise ValueError("only https:// URLs are allowed")
    req = urllib.request.Request(url, headers={"User-Agent": f"PhoneRemote/{VERSION}",
                                               "Accept": "*/*", "Cache-Control": "no-cache"})
    with _urlopen(req, timeout=timeout) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("download larger than the %d KB limit" % (limit // 1024))
    return data.decode('utf-8', errors='replace')

def raw_source_url(slug, branch='main'):
    return f"https://raw.githubusercontent.com/{slug}/{branch}/PhoneRemote.py"

def raw_main_version_url(slug, branch='main'):
    return f"https://raw.githubusercontent.com/{slug}/{branch}/VERSION"

def release_api_url(slug):
    return f"https://api.github.com/repos/{slug}/releases/latest"

def rolling_release_url(slug):
    """The rolling prerelease CI republishes on every merge to main (tag: latest-build)."""
    return f"https://api.github.com/repos/{slug}/releases/tags/latest-build"

def check_for_update(branch='main'):
    """Compare the installed version with the repo's latest VERSION. Never raises."""
    slug = repo_slug()
    info = {"ok": False, "current": VERSION, "repo": slug, "newer": False, "latest": None,
            "release_url": f"https://github.com/{slug}/releases/latest" if slug else None,
            "exe_url": None, "exe_size": None, "rolling": False,
            "frozen": bool(getattr(sys, 'frozen', False))}
    if not slug:
        info["error"] = "No update repository configured."
        return info
    try:
        latest = http_get(raw_main_version_url(slug, branch), limit=256).strip().splitlines()[0][:32]
    except Exception as e:
        log.warning("Update check failed: %s", e)
        info["error"] = f"Could not reach GitHub ({e}). Check the PC's internet connection."
        return info
    info.update(ok=True, latest=latest, branch=branch, newer=is_newer_version(latest))
    # Release assets (the built PhoneRemote.exe) — optional, best effort.
    # Prefer the ROLLING `latest-build` release: CI republishes it on every merge
    # to main, so an EXE install can always pull the newest build from GitHub
    # without anyone having to push a version tag. Tagged releases are the fallback.
    def _exe_asset(rel):
        for asset in (rel or {}).get("assets") or []:
            if str(asset.get("name", "")).lower() == "phoneremote.exe":
                return asset.get("browser_download_url"), asset.get("size")
        return None, None

    try:
        rel = json.loads(http_get(rolling_release_url(slug), limit=1024 * 1024))
        url, size = _exe_asset(rel)
        if url:
            info.update(exe_url=url, exe_size=size, rolling=True,
                        release_name=rel.get("name") or rel.get("tag_name"),
                        release_notes=(rel.get("body") or "")[:1500])
    except Exception:
        log.info("No rolling latest-build release yet (fine if you run from source).")
    if not info.get("exe_url"):
        try:
            rel = json.loads(http_get(release_api_url(slug), limit=1024 * 1024))
            url, size = _exe_asset(rel)
            info["release_name"] = rel.get("name") or rel.get("tag_name")
            info["release_notes"] = (rel.get("body") or "")[:1500]
            if url:
                info.update(exe_url=url, exe_size=size)
        except Exception:
            log.info("No GitHub release info available (fine if you run from source).")
    if info.get("exe_url"):
        info["exe_download"] = "/api/update/download-exe"
    return info

def validate_new_code(code):
    """(ok, msg) — same guards as /api/update, shared with the GitHub updater."""
    if len(code or "") < 100:
        return False, "Code too short"
    if len(code.encode('utf-8', errors='ignore')) > MAX_UPDATE_BYTES:
        return False, f"Code too large (max {MAX_UPDATE_BYTES // 1024} KB)"
    if "PhoneRemote" not in code and "VERSION" not in code:
        return False, "Does not look like PhoneRemote.py"
    return True, ""

def apply_new_source(code):
    """
    Install new PhoneRemote.py source: syntax check, timestamped backup, then swap in place.
    Returns (ok, msg). On success the caller must restart.
    """
    if isinstance(code, (bytes, bytearray)):
        try:
            code = bytes(code).decode('utf-8')
        except UnicodeDecodeError:
            return False, "Update is not valid UTF-8 text — refusing lossy conversion"
    ok, msg = validate_new_code(code)
    if not ok:
        return False, msg
    cur_py = os.path.join(APP_DIR, "PhoneRemote.py")
    new_py = os.path.join(APP_DIR, "PhoneRemote_new.py")
    try:
        fp = code_fingerprint(code)   # exact bytes that will land on disk (#29)
        _write_exact(new_py, code.encode('utf-8'))   # binary: no newline translation
        try:
            py_compile.compile(new_py, doraise=True)  # never install code that does not compile
        except Exception as e:
            os.remove(new_py)
            return False, f"Syntax error in new code: {e}"
        if os.path.exists(cur_py):
            backup = cur_py + f".bak-{datetime.datetime.now():%Y%m%d%H%M%S}"
            shutil.copy2(cur_py, backup)
            log.info("Backed up current PhoneRemote.py to %s", backup)
        os.replace(new_py, cur_py)
        log.info("Installed new PhoneRemote.py (v%s, %d bytes, %d lines, %s, sha256 %s)",
                 parse_version(code) or '?', fp['byte_length'], fp['line_count'],
                 fp['line_ending'], fp['sha256'])
        return True, "Update applied! Restarting..."
    except Exception as e:
        log.exception("apply_new_source failed")
        return False, str(e)

def restart_app(delay=1.5):
    """Start a fresh copy of this app and exit the current one (only real installs)."""
    if os.environ.get("PHONEREMOTE_NO_ADMIN") == "1":
        log.info("Restart skipped (PHONEREMOTE_NO_ADMIN=1).")
        return False
    frozen = bool(getattr(sys, 'frozen', False))
    exe = sys.executable if frozen else os.path.abspath(__file__)
    args = [] if frozen else sys.argv[1:]
    try:
        if sys.platform == "win32":
            # Windows cannot overwrite a running .exe -> detach a helper that waits for us to exit.
            bat = os.path.join(APP_DIR, "_auto_update.bat")
            with open(bat, 'w', encoding='utf-8') as f:
                f.write('@echo off\r\ntimeout /t 2 /nobreak >nul\r\n')
                f.write('start "" "%s"%s\r\n' % (exe, (" " + " ".join('"%s"' % a for a in args)) if args else ""))
                f.write('del "%~f0"\r\n')
            subprocess.Popen([bat], creationflags=0x08000000, close_fds=True)
        else:
            subprocess.Popen([sys.executable] + ([] if frozen else [exe]) + args, close_fds=True)
    except Exception:
        log.exception("restart_app failed; restart the app manually.")
        return False
    threading.Timer(delay, lambda: os._exit(0)).start()
    return True

def _refresh_helper_files(slug, branch='main'):
    """Best-effort: stage the newest GetUpdate.bat (as GetUpdate_new.bat) and VERSION
    next to the app, so the PC-side updater stays current too. A running batch file
    must not be rewritten underneath cmd.exe, hence the _new name; the new
    GetUpdate.bat installs itself as GetUpdate.bat when next run. Never raises."""
    try:
        bat = http_get(f"https://raw.githubusercontent.com/{slug}/{branch}/GetUpdate.bat", limit=64 * 1024)
        if bat.lstrip().lower().startswith("@echo off"):
            data = bat.replace("\r\n", "\n").replace("\n", "\r\n").encode('utf-8')
            _write_exact(os.path.join(APP_DIR, "GetUpdate_new.bat"), data)
            log.info("Staged newest GetUpdate.bat as GetUpdate_new.bat (run it once to activate).")
    except Exception as e:
        log.info("GetUpdate.bat refresh skipped (%s)", e)
    try:
        ver = http_get(raw_main_version_url(slug, branch), limit=256).strip().splitlines()[0][:32]
        vpath = os.path.join(APP_DIR, "VERSION")
        current = ""
        try:
            with open(vpath, encoding='utf-8') as fh:
                current = fh.read().strip()
        except Exception:
            pass
        if ver and ver != current and re.fullmatch(r"[0-9][0-9A-Za-z.\-]*", ver):
            _write_exact(vpath, (ver + "\n").encode('utf-8'))
    except Exception:
        pass

def apply_update_from_github(branch='main'):
    """Download the newest PhoneRemote.py from GitHub, verify it, install it, restart. Never raises."""
    slug = repo_slug()
    if not slug:
        return False, "No update repository configured."
    if getattr(sys, 'frozen', False):
        _refresh_helper_files(slug, branch)
        return False, "This copy is an EXE build — use Download EXE (it installs and restarts automatically)."
    try:
        code = http_get(raw_source_url(slug, branch))
    except Exception as e:
        log.warning("GitHub update download failed: %s", e)
        return False, f"Download failed ({e})."
    new_ver = parse_version(code)
    if not new_ver:
        return False, "Downloaded file has no VERSION line — refusing to install."
    if not is_newer_version(new_ver):
        _refresh_helper_files(slug, branch)
        return False, f"Already up to date (v{VERSION})."
    ok, msg = apply_new_source(code)
    _refresh_helper_files(slug, branch)
    if ok:
        log.info("Updated v%s -> v%s from GitHub.", VERSION, new_ver)
        return True, f"Updated to v{new_ver}! Restarting..."
    return False, msg

def download_release_exe(dest_dir=None):
    """Fetch PhoneRemote.exe from the latest GitHub release. Returns (ok, msg, path)."""
    slug = repo_slug()
    if not slug:
        return False, "No update repository configured.", None
    info = check_for_update()
    if not info.get("exe_url"):
        return False, "The latest release has no PhoneRemote.exe asset yet.", None
    url = info["exe_url"]
    target = os.path.join(dest_dir or APP_DIR, "PhoneRemote_new.exe")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"PhoneRemote/{VERSION}"})
        total = 0
        with _urlopen(req, timeout=30) as r, open(target, 'wb') as f:
            while True:
                chunk = r.read(256 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > 80 * 1024 * 1024:  # 80 MB sanity cap
                    raise ValueError("EXE larger than 80 MB — aborting")
                f.write(chunk)
        if total < 1024 * 1024:  # a real PyInstaller build is many MB
            raise ValueError("downloaded file is too small to be a valid EXE")
        expected = info.get("exe_size")
        if expected and total != expected:
            raise ValueError(f"downloaded EXE size mismatch ({total} != {expected} bytes) — refusing to install")
        with open(target, 'rb') as fh:
            if fh.read(2) != b'MZ':
                raise ValueError("downloaded file is not a Windows EXE (bad MZ header) — refusing to install")
    except Exception as e:
        log.exception("EXE download failed")
        try:
            os.remove(target)
        except Exception:
            pass
        return False, f"Download failed ({e}).", None
    log.info("Downloaded %s (%d bytes)", target, total)
    return True, (f"Downloaded the newest PhoneRemote.exe ({total // (1024 * 1024)} MB) from GitHub."), target

def update_exe_in_place(path):
    """Swap a downloaded EXE over the running one via a detached helper (Windows only).

    The helper waits for this process to exit, copies the new EXE over the old one,
    and only then deletes the download and relaunches. Every step is logged to
    update.log next to the EXE so a failed swap is diagnosable after the fact.
    """
    if sys.platform != "win32" or not getattr(sys, 'frozen', False):
        return False
    cur = sys.executable
    bat = os.path.join(APP_DIR, "_swap_exe.bat")
    logf = os.path.join(APP_DIR, "update.log")
    try:
        with open(bat, 'w', encoding='utf-8') as f:
            f.write('@echo off\r\n')
            f.write('timeout /t 6 /nobreak >nul\r\n')  # app exits ~4s in (lets its HTTP reply flush first)
            f.write(f'echo [%DATE% %TIME%] Swapping in new EXE... >> "{logf}"\r\n')
            f.write(f'copy /y "{path}" "{cur}" >> "{logf}" 2>&1\r\n')
            f.write('if not errorlevel 1 (\r\n')
            f.write(f'    echo [%DATE% %TIME%] Swap OK, relaunching. >> "{logf}"\r\n')
            f.write(f'    del "{path}" >> "{logf}" 2>&1\r\n')
            f.write(f'    start "" "{cur}"\r\n')
            f.write(') else (\r\n')
            f.write(f'    echo [%DATE% %TIME%] Swap FAILED (old EXE kept), relaunching old. >> "{logf}"\r\n')
            f.write(f'    start "" "{cur}"\r\n')
            f.write(')\r\n')
            f.write('del "%~f0"\r\n')
        subprocess.Popen([bat], creationflags=0x08000000, close_fds=True)
        threading.Timer(4.0, lambda: os._exit(0)).start()
        return True
    except Exception:
        log.exception("update_exe_in_place failed")
        return False

def install_downloaded_exe(path):
    """Install a downloaded PhoneRemote.exe. Returns (ok, msg).

    Frozen (running as the EXE): swap in place via the detached helper and restart.
    From source (python PhoneRemote.py): copy over the PhoneRemote.exe next to this
    file (backing up the old one) — used by GetUpdate.bat, which has already closed
    the running app, so nothing is locked.
    """
    if getattr(sys, 'frozen', False):
        if update_exe_in_place(path):
            return True, "New EXE installed — restarting..."
        return False, "Could not swap in the new EXE automatically (see update.log next to the app)."
    dest = os.path.join(APP_DIR, "PhoneRemote.exe")
    try:
        if os.path.exists(dest):
            backup = dest + f".bak-{datetime.datetime.now():%Y%m%d%H%M%S}"
            shutil.copy2(dest, backup)
            log.info("Backed up current PhoneRemote.exe to %s", backup)
        shutil.copy2(path, dest)
        os.remove(path)
        return True, f"Installed the newest PhoneRemote.exe -> {dest}"
    except Exception as e:
        log.exception("install_downloaded_exe failed")
        return False, f"Could not install the downloaded EXE: {e}"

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

# ---------------------------------------------------------------- shared frame cache (#35)
# One grab per monitor serves EVERY connected device: raw BGRA bytes are cached for
# FRAME_FRESH seconds and re-encoded per requested size/quality, with encoded
# results cached per frame. Before this, each device poll (~30/s) grabbed,
# converted, resized and JPEG-encoded the whole screen again — with two or three
# devices a small laptop melted down (lag, screen flicker, crashes).
FRAME_FRESH = 0.04  # ~25 grabs/sec/monitor max, however many devices are watching
_frame_lock = threading.Lock()
_frame_raw = {}     # mon_idx -> (seq, monotonic_ts, size, bgra bytes)
_frame_enc = {}     # (mon_idx, seq, size, qual) -> base64 JPEG str
_frame_seq = [0]

def _frame_jpeg(res=None, monitor=None):
    """
    Grab one frame as raw JPEG bytes. `res`/`monitor` let EACH device choose its own
    quality (#23), so a tablet can watch 1080p while a phone watches 480p at the same
    time. Served base64-encoded by cap_screen (JSON API) or raw by /api/frame (#37).
    """
    if not HAS_SCREEN or not settings.get("screen_mirror", True):
        return None
    try:
        res = res if res in RES_MAP else settings.get("resolution", "480p")
        size = RES_MAP.get(res, (854, 480))
        qual = RES_QUAL.get(res, 45)
        # Screen quality lets a slow Wi-Fi link stay smooth instead of flickering (#28).
        q = settings.get("screen_quality", "balanced")
        if q == "smooth":
            size = (max(320, int(size[0] * 0.6)), max(240, int(size[1] * 0.6)))
            qual = max(25, qual - 15)
        elif q == "sharp":
            qual = min(85, qual + 20)
        try:
            mon_idx = int(monitor) if monitor is not None else int(settings.get("monitor", 1))
        except (TypeError, ValueError):
            mon_idx = int(settings.get("monitor", 1))
        now = time.monotonic()
        with _frame_lock:
            raw = _frame_raw.get(mon_idx)
        if raw is None or (now - raw[1]) >= FRAME_FRESH:
            sct = _get_sct()
            monitors = sct.monitors
            if mon_idx < 1 or mon_idx >= len(monitors):
                mon_idx = 1
            img = sct.grab(monitors[mon_idx])
            with _frame_lock:
                _frame_seq[0] += 1
                raw = (_frame_seq[0], time.monotonic(), img.size, img.bgra)
                _frame_raw[mon_idx] = raw
                for k in [k for k in _frame_enc if k[0] == mon_idx]:
                    del _frame_enc[k]
        seq, _ts, isize, bgra = raw
        key = (mon_idx, seq, size, qual)
        with _frame_lock:
            hit = _frame_enc.get(key)
        if hit is not None:
            return hit
        p = Image.frombytes('RGB', isize, bgra, 'raw', 'BGRX')
        p.thumbnail(size)
        b = io.BytesIO(); p.save(b, format='JPEG', quality=qual)
        out = b.getvalue()   # raw JPEG bytes, cached (#37)
        with _frame_lock:
            _frame_enc[key] = out
        return out
    except Exception:
        log.exception("cap_screen failed")
        return None

def frame_bytes(res=None, monitor=None):
    """Raw JPEG bytes of one frame, from the same shared cache (#37)."""
    return _frame_jpeg(res, monitor)

def cap_screen(res=None, monitor=None):
    """Base64 form of one frame for the JSON /api/screen API (#23, #37)."""
    data = _frame_jpeg(res, monitor)
    return base64.b64encode(data).decode() if data is not None else None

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
        stale = [k for k, d in connected_devices.items() if now - d.get("last_seen", 0) > 600]
        for k in stale:
            connected_devices.pop(k, None)

def touch_device(ip, dev_id=None, name=None, dev_type=None, mode=None):
    """
    Record activity. Several devices can be connected simultaneously (#23), so the
    registry is keyed by device id when we have one, otherwise by IP.
    """
    key = dev_id or ip or 'unknown'
    is_new = False
    label = ""
    with device_lock:
        is_new = key not in connected_devices          # first contact from this device (#31)
        d = connected_devices.get(key) or {"ip": ip, "name": "", "type": "", "mode": "auto"}
        d["ip"] = ip or d.get("ip")
        if name:
            d["name"] = clean_device_name(name)
        if dev_type:
            d["type"] = normalize_device_type(dev_type, d.get("type") or "")
        if mode:
            d["mode"] = normalize_mode(mode, d.get("mode") or "auto")
        d["last_seen"] = time.time()
        connected_devices[key] = d
        label = d.get("name") or (d.get("type") or "").capitalize() or "Device"
    prune_devices()
    if is_new:
        # So you can SEE the moment a tablet/phone reaches the PC — and, just as
        # usefully, notice its absence when a device "won't connect" (#31).
        log.info("Device connected: %s from %s (%s)", label, ip or "?", d.get("type") or "?")

def connected_device_list():
    """Everyone currently connected — used by the Settings screen (#23)."""
    prune_devices()
    with device_lock:
        items = [{"id": k, "ip": v.get("ip"),
                  "name": v.get("name") or (v.get("type") or "").capitalize() or "Device",
                  "type": v.get("type") or "", "mode": v.get("mode") or "auto",
                  "last_seen": v.get("last_seen")} for k, v in connected_devices.items()]
    return sorted(items, key=lambda d: d.get("last_seen") or 0, reverse=True)

MANIFEST = {"name": "PC Remote", "short_name": "PC Remote", "start_url": "/",
    "display": "standalone", "background_color": "#000", "theme_color": "#00ff88",
    "orientation": "any",
    "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"}]}
# Network-first for HTML/manifest; cache only static assets (#3).
SW_JS = """const C='pcr-v__VER__';
self.addEventListener('install',e=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil((async()=>{
  // Throw away every older cache so a tablet can never keep showing an old version (#26).
  const keys=await caches.keys();
  await Promise.all(keys.filter(k=>k!==C).map(k=>caches.delete(k)));
  await clients.claim();
  const cls=await self.clients.matchAll({type:'window'});
  cls.forEach(c=>{try{c.navigate(c.url)}catch(e){}});
})()));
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
#sImg{width:100%;display:block;background:#000;transition:all .3s;object-fit:contain;touch-action:none;cursor:pointer}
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
.devRow{display:flex;align-items:center;gap:8px;background:#1a1a1a;border-radius:8px;padding:10px;margin-bottom:6px}
.devName{flex:1;font-size:13px;color:#ddd;word-break:break-word}
.devMeta{font-size:10px;color:#666;margin-top:2px}
.devRow .b{flex:0 0 auto;padding:8px 10px;font-size:11px}
.updBox{background:#0d1a12;border:1px solid #1f3d2a;border-radius:10px;padding:12px;font-size:12px;color:#aaa;line-height:1.5}
.updBox b{color:#00ff88}
.updBtns{display:flex;gap:6px;margin-top:8px;flex-wrap:wrap}
.updBtns .b{flex:1;min-width:120px}
#updStatus{font-size:12px;color:#ff9500;margin-top:8px;min-height:16px;word-break:break-word}
#updNotes{font-size:11px;color:#777;margin-top:6px;max-height:120px;overflow-y:auto;white-space:pre-wrap}
/* ---- view modes (#23): phone = full remote, tablet = screen + keyboard ---- */
.phoneOnly{}
body.mode-tablet .phoneOnly{display:none!important}
/* TABLET MODE = JUST A SCREEN (#24). No button rows, no boxes, no Send button:
   the tablet behaves like a monitor with a real keyboard attached. */
body.mode-tablet{overflow:hidden;background:#000;
  /* iPad/iPhone: no double-tap zoom, no rubber-band scrolling, and above all no
     "Save Image" callout menu when you hold a finger on the picture — that menu
     used to swallow the touch and made the tablet feel unresponsive (#27). */
  touch-action:manipulation;overscroll-behavior:none;
  user-select:none;-webkit-user-select:none;-webkit-touch-callout:none}
body.mode-tablet #sImg{-webkit-user-drag:none;-webkit-user-select:none;user-select:none;
  -webkit-touch-callout:none;touch-action:none}
/* The desktop picture IS the whole tablet screen (#27). In v6.3 it was left inside a
   58%-wide column and the rest of the screen was dead space where taps did nothing. */
body.mode-tablet .splitWrap{display:block}
body.mode-tablet .splitLeft,body.mode-tablet .splitRight{flex:none;min-width:0;width:100%}
body.mode-tablet #ctrl{display:none}
body.mode-tablet #mir{position:fixed;left:0;top:0;width:100vw;height:100vh;
  min-height:0;border:none;background:#000;z-index:1;overflow:hidden}
body.mode-tablet #sImg{width:100%;height:100%;object-fit:contain;max-height:none;display:block}
body.mode-tablet #cursorLayer{position:absolute;inset:0}
body.mode-tablet .tabs .hideInTablet{display:none}
body.mode-tablet #tabletPane{display:block}
body.mode-tablet .sec,body.mode-tablet .row,body.mode-tablet #installBox,
body.mode-tablet label,body.mode-tablet #st{display:none!important}
body.mode-tablet .tabs{display:none!important}
body.mode-tablet .tabPage{display:none!important}
/* Only the Settings page may appear in the tablet overlay — never the phone's keyboard
   tab with its text box and button grids (#26 fix). */
body.mode-tablet.settings-open .tabPage{display:none!important}
body.mode-tablet.settings-open #tab-set{display:block!important}
body.mode-tablet.settings-open #tab-kb,body.mode-tablet.settings-open #tab-pad,
body.mode-tablet.settings-open #tab-hist{display:none!important}
body.mode-tablet.settings-open #ctrl{position:fixed;inset:0;background:#000e;z-index:5;
  overflow-y:auto;padding:14px;display:block!important}
body.mode-tablet.settings-open .sec{display:block!important}
body.mode-tablet.settings-open .row{display:flex!important}
body.mode-tablet.settings-open label{display:block!important}
body.mode-tablet.settings-open .tabs{display:flex!important}
/* In tablet view Settings is the ONLY tab — no Keyboard, Touchpad or History buttons (#27) */
body.mode-tablet.settings-open .tabs .tab{display:none!important}
body.mode-tablet.settings-open .tabs .tab.setTab{display:block!important;flex:1}
body.mode-tablet.settings-open #tabletHint,body.mode-tablet.settings-open #tabletGear{display:none}
#setClose{display:none}
body.mode-tablet.settings-open #setClose{display:block!important}
body.mode-tablet .keepInTablet{display:flex!important}
/* Full screen means FULL screen: no labels, no hint bars, no status line, nothing (#27).
   Only the tap ripple stays, so you can SEE that a tap really clicked. */
body.mode-tablet #mFull,body.mode-tablet #mLbl,body.mode-tablet #mTap,
body.mode-tablet #mFps,body.mode-tablet #liveBadge,body.mode-tablet #installBox,
body.mode-tablet #tabletHint,body.mode-tablet #mouseBar,body.mode-tablet #st,
body.mode-tablet #hwBar,body.mode-tablet #kbdBar{display:none!important}
/* ...but the tap ripple stays, so a tap visibly confirms the click landed (#27) */
body.mode-tablet #tapRipple{display:block!important}
/* In tablet view there is never a text box to click into (#26) */
body.mode-tablet #t,body.mode-tablet #tab-kb,body.mode-tablet #tab-pad,
body.mode-tablet #liveBadge,body.mode-tablet #installBox{display:none!important}
#tabletHint{position:fixed;left:8px;bottom:8px;background:#000a;color:#0f8;font-size:11px;
  padding:4px 8px;border-radius:6px;z-index:3;pointer-events:none;opacity:.75}
#tabletGear{position:fixed;right:8px;bottom:8px;background:#000a;color:#888;border:1px solid #222;
  border-radius:8px;font-size:13px;padding:8px 10px;z-index:4;min-height:40px;min-width:40px;
  opacity:0;pointer-events:none;transition:opacity .25s}
body.mode-tablet.gear-show #tabletGear{opacity:1;pointer-events:auto}
#directDot{display:inline-block;width:7px;height:7px;border-radius:50%;background:#555;margin-right:5px}
#directDot.on{background:#00ff88}
/* the PC's real mouse pointer, drawn on top of the mirror so every device can see it (#26) */
#cursorLayer{position:absolute;inset:0;pointer-events:none;z-index:4}
#pcCursor{position:absolute;width:20px;height:20px;transform:translate(-3px,-3px);display:none;
  filter:drop-shadow(0 0 3px #000) drop-shadow(0 0 7px rgba(0,0,0,.85))}
#pcCursor svg{display:block}
#pcCursor.off{opacity:.35}
#mouseBar{display:none}
/* ---- THE MOUSE BALL: one mouse for the tablet and the PC at the same time (#27) ---- */
#mouseBall{position:fixed;right:20px;bottom:20px;width:84px;height:84px;border-radius:50%;
  z-index:5;display:none;touch-action:none;user-select:none;-webkit-user-select:none;
  -webkit-tap-highlight-color:transparent;
  background:radial-gradient(circle at 34% 28%,#243444,#0a1017 72%);
  border:2px solid #00ff88;box-shadow:0 6px 20px #000d}
body.ball-on #mouseBall{display:block}
/* Invisible focus target so Android delivers keystrokes to the page (#28).
   It is NOT an <input>: no on-screen keyboard ever appears, and there is nothing to click. */
#keyCatcher{position:fixed;left:0;top:0;width:1px;height:1px;opacity:0;
  border:none;outline:none;background:transparent;font-size:16px;color:transparent;
  overflow:hidden;pointer-events:none}
#ballCore{position:absolute;left:50%;top:50%;width:30px;height:30px;margin:-15px 0 0 -15px;
  border-radius:50%;pointer-events:none;
  background:radial-gradient(circle at 34% 28%,#eaf6ff,#7fb2d9 55%,#20415c);
  box-shadow:0 0 10px #00ff8866}
#mouseBall.moving #ballCore{box-shadow:0 0 16px #00ff88}
#mouseBall.pc-moved{border-color:#ffd60a;box-shadow:0 0 18px #ffd60a88}
#ballGrip{position:absolute;left:50%;top:-13px;width:46px;height:20px;margin-left:-23px;
  border-radius:10px;background:#00ff88;color:#00240f;font-size:11px;line-height:20px;
  text-align:center;pointer-events:auto;touch-action:none;box-shadow:0 2px 6px #000a}
#ballBtn{position:absolute;left:50%;bottom:-13px;width:46px;height:20px;margin-left:-23px;
  border-radius:10px;background:#1b2a38;color:#9fd;border:1px solid #2c4256;font-size:11px;
  line-height:20px;text-align:center;pointer-events:auto;touch-action:none}
#tabletPane{display:none}
#kbdBar{display:flex;gap:6px;margin-top:6px;flex-wrap:wrap}
#kbdBar .b{flex:1;min-width:64px}
#hwBar{background:#0d1a12;border:1px solid #1f3d2a;border-radius:10px;padding:10px;margin-top:8px;font-size:12px;color:#aaa}
#hwBar b{color:#00ff88}
#hwDot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#555;margin-right:6px}
#hwDot.on{background:#00ff88}
#devList2 .devRow{margin-bottom:4px}
.modeBtns{display:flex;gap:6px;margin-top:6px}
.modeBtns .b{flex:1}
.modeBtns .b.on{background:#00ff88;color:#000}
body.mode-tablet .splitWrap{display:flex;gap:12px;align-items:flex-start}
body.mode-tablet .splitLeft{flex:1 1 58%;min-width:0}
body.mode-tablet .splitRight{flex:1 1 42%;min-width:260px}
@media (max-width:820px){body.mode-tablet .splitWrap{display:block}}
</style></head><body>

<div id="pinS">
<h1>🔐 PC Remote</h1>
<p>Enter 6-digit PIN from PC<br>iPhone · Android · iPad · Tablets · Any browser</p>
<input id="pinI" type="tel" maxlength="6" placeholder="------" inputmode="numeric" autocomplete="off" aria-label="PIN">
<button id="pinB" onclick="chkPin()">CONNECT</button>
<label id="trustLbl" style="display:flex;align-items:center;gap:8px;margin-top:14px;font-size:13px;color:#aaa;text-align:left;min-height:44px">
<input type="checkbox" id="trustMe" checked style="width:22px;height:22px;flex-shrink:0"> Remember this device — no more PIN</label>
<input id="devName" maxlength="40" placeholder="Device name (e.g. My iPad)" autocomplete="off" aria-label="Device name" style="width:220px;padding:10px;border-radius:10px;border:1px solid #333;background:#111;color:#fff;font-size:14px;outline:none">
<p style="font-size:12px;color:#aaa;margin-top:14px;margin-bottom:6px">Use this device as:</p>
<div class="modeBtns" style="width:240px" id="pinModeBtns">
<button class="b gr" data-mode="phone" onclick="pickMode('phone')">📱 Phone</button>
<button class="b gr" data-mode="tablet" onclick="pickMode('tablet')">📲 Tablet</button>
</div>
<p style="font-size:11px;color:#555;margin-top:10px;max-width:300px">Trusted devices stay logged in on every browser until you remove them in ⚙️ Settings.</p>
<p id="pinE">❌ Wrong PIN!</p>
</div>

<button id="tabletGear" onclick="openSettingsTab()" aria-label="Settings">⚙</button>
<div id="pcWarn" style="display:none;position:fixed;left:10px;right:10px;top:10px;z-index:9;
  background:#2b0d0d;border:1px solid #ff3b30;border-radius:10px;padding:12px;
  font-size:13px;color:#ffd7d4"></div>
<div id="shareBanner" style="display:none;position:fixed;left:10px;right:10px;top:10px;z-index:6;
  background:#0d1a12;border:1px solid #00ff88;border-radius:10px;padding:12px;font-size:13px;color:#ddd">
<div id="shareTxt" style="word-break:break-word"></div>
<div class="row" style="margin-top:8px" id="shareBtns"></div>
</div>

<!-- THE MOUSE BALL (#27): one mouse for the tablet and the PC at the same time.
     Drag the ball = move the PC mouse. Tap it = click. Double-tap = double click.
     Hold it = right click. Two fingers = scroll. Drag the green grip = move the ball. -->
<div id="keyCatcher" tabindex="-1"></div>

<div id="mouseBall" role="button" aria-label="Mouse ball: drag to move the PC mouse, tap to click">
<div id="ballGrip" aria-label="Move the ball">✥</div>
<div id="ballCore"></div>
<div id="ballBtn" aria-label="Right click">R</div>
</div>

<div id="main">
<div class="splitWrap"><div class="splitLeft">
<div id="mir">
<div id="mLbl">🖥️ PC Screen</div>
<div id="mFps">--</div>
<button id="mFull" onclick="goFull()" aria-label="Fullscreen">⛶ Full</button>
<div id="mTap">👆 Tap to click · Drag to move</div>
<img id="sImg" src="" alt="PC screen mirror">
<div id="connOverlay" style="display:none;position:fixed;inset:0;background:rgba(10,10,16,.92);z-index:60;align-items:center;justify-content:center;padding:18px">
<div style="max-width:540px;background:#171724;color:#eee;border:2px solid #ff9f0a;border-radius:14px;padding:20px 22px;font-size:16px;line-height:1.55">
<b style="font-size:20px">📵 Can't reach the PC</b><br>
This tablet is not getting a connection to Phone Remote on the PC. It keeps retrying by itself — meanwhile check:<br><br>
1️⃣ The tablet is on the <b>exact same Wi-Fi name</b> as the PC (not a _Guest or _5G variant)<br>
2️⃣ <b>Mobile data OFF</b> on the tablet (Android often switches to mobile data when Wi-Fi has no internet — then it cannot see the PC)<br>
3️⃣ <b>VPN off</b> on the tablet<br>
4️⃣ Phone Remote is <b>open on the PC</b> — and the PC window's Firewall line should say "allowed"<br>
5️⃣ Router setting <b>"AP / client isolation"</b> must be OFF (router admin page → Wireless settings)<br><br>
Fix the item above and wait a few seconds — this panel disappears by itself when the PC is reachable again.
</div></div>
<div id="cursorLayer"><div id="pcCursor"><svg width="20" height="20" viewBox="0 0 18 18"><path d="M2 1 L2 14 L5.5 10.8 L8 16 L10.4 15 L8 9.8 L13 9.6 Z" fill="#fff" stroke="#000" stroke-width="1.6"/></svg></div></div>
<div id="noS">Screen loading...</div>
<div id="tapRipple"></div>
</div>
</div><div class="splitRight">
<div id="ctrl">

<!-- TABLET MODE (#24): the tablet IS a screen. No text box, no Send button, no key rows.
     Type on its keyboard and it goes straight to the PC, exactly like a real computer. -->
<div id="tabletPane">
<div id="mouseBar">🖱️ shared mouse</div>
<div id="tabletHint"><span id="directDot"></span><span id="tabletHintTxt">⌨️ type — it goes straight to the PC</span></div>
<div id="monBtns" class="modeBtns" style="display:none"></div>
</div>

<div class="tabs" role="tablist">
<button class="tab active hideInTablet" onclick="switchTab('kb',this)" role="tab" aria-selected="true">⌨️ Keyboard</button>
<button class="tab hideInTablet" onclick="switchTab('pad',this)" role="tab" aria-selected="false">🖱️ Touchpad</button>
<button class="tab" onclick="switchTab('hist',this)" role="tab" aria-selected="false">📜 History</button>
<button class="tab setTab" onclick="switchTab('set',this)" role="tab" aria-selected="false">⚙️ Settings</button>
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

<div class="sec phoneOnly"><button class="startB" onclick="cb('win')" aria-label="Windows Start">⊞ START / WINDOWS</button></div>
<div class="sec phoneOnly"><h3>🪟 Windows</h3><div class="gd">
<button class="b bl" onclick="cb('win_d')">⊞D Desktop</button>
<button class="b bl" onclick="cb('win_e')">⊞E Files</button>
<button class="b bl" onclick="cb('win_l')">⊞L Lock</button>
<button class="b bl" onclick="cb('win_r')">⊞R Run</button>
<button class="b bl" onclick="cb('win_tab')">⊞Tab Tasks</button>
<button class="b bl" onclick="cb('win_i')">⊞I Settings</button>
<button class="b bl" onclick="cb('win_s')">⊞⇧S Snip</button>
<button class="b bl" onclick="cb('win_a')">⊞A Notif</button>
</div></div>
<div class="sec phoneOnly"><h3>🚀 Open Apps</h3><div class="gd">
<button class="b t" onclick="la('cmd')">CMD</button>
<button class="b t" onclick="la('powershell')">PowerShell</button>
<button class="b t" onclick="la('notepad')">Notepad</button>
<button class="b t" onclick="la('calc')">Calc</button>
<button class="b t" onclick="la('mspaint')">Paint</button>
<button class="b t" onclick="la('explorer')">Files</button>
<button class="b t" onclick="la('taskmgr')">TaskMgr</button>
<button class="b t" onclick="la('chrome')">Chrome</button>
</div></div>
<div class="sec phoneOnly"><h3>🪟 Tabs</h3><div class="gd">
<button class="b p" onclick="cb('alt_tab')">Alt+Tab</button>
<button class="b p" onclick="cb('alt_f4')">Alt+F4</button>
<button class="b p" onclick="cb('ctrl_w')">Ctrl+W</button>
<button class="b p" onclick="cb('ctrl_t')">Ctrl+T</button>
</div></div>
<div class="sec phoneOnly"><h3>✏️ Edit</h3><div class="gd">
<button class="b o" onclick="cb('ctrl_c')">Copy</button>
<button class="b o" onclick="cb('ctrl_v')">Paste</button>
<button class="b o" onclick="cb('ctrl_x')">Cut</button>
<button class="b o" onclick="cb('ctrl_z')">Undo</button>
<button class="b o" onclick="cb('ctrl_y')">Redo</button>
<button class="b o" onclick="cb('ctrl_a')">SelAll</button>
<button class="b o" onclick="cb('ctrl_s')">Save</button>
<button class="b o" onclick="cb('ctrl_f')">Find</button>
</div></div>
<div class="sec phoneOnly"><h3>⬆️ Navigation</h3>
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
<div class="sec phoneOnly"><h3>🎵 Media</h3><div class="gd">
<button class="b pk" onclick="md('prev')">⏮</button>
<button class="b pk" onclick="md('play')">⏯</button>
<button class="b pk" onclick="md('next')">⏭</button>
<button class="b pk" onclick="md('mute')">🔇</button>
<button class="b pk" onclick="md('voldn')">🔉</button>
<button class="b pk" onclick="md('volup')">🔊</button>
</div></div>
<div class="sec phoneOnly"><h3>⚡ Custom</h3><div class="row">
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
<button id="setClose" class="b gr" style="width:100%;margin-bottom:10px" onclick="closeSettingsOverlay()">✕ Back to the screen</button>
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
<div class="sec"><h3>📱 This Device</h3>
<div class="updBox" id="viewInfo">detecting…</div>
<div class="modeBtns">
<button class="b gr" data-mode="auto" onclick="setMode('auto')">Auto</button>
<button class="b gr" data-mode="phone" onclick="setMode('phone')">📱 Phone</button>
<button class="b gr" data-mode="tablet" onclick="setMode('tablet')">📲 Tablet</button>
</div>
<p style="font-size:11px;color:#666;margin-top:6px">Phone view = every button. Tablet view = big screen + keyboard only (hides the phone buttons).</p>
<div class="sec" style="margin-top:10px"><h3>📺 This device's mirror quality</h3>
<div class="gd">
<button class="b bl" onclick="setLocalRes('')">Default</button>
<button class="b bl" onclick="setLocalRes('480p')">480p</button>
<button class="b bl" onclick="setLocalRes('720p')">720p</button>
<button class="b bl" onclick="setLocalRes('1080p')">1080p</button>
</div>
<p style="font-size:11px;color:#666;margin-top:4px" id="localResInfo">Uses the PC default.</p>
<p style="font-size:11px;color:#555;margin-top:2px">Each device picks its own — a tablet can watch 1080p while a phone watches 480p, at the same time.</p>
</div>
</div>
<div class="sec"><h3>🖥️ This tablet IS a PC display</h3>
<p style="font-size:11px;color:#888;margin:0 0 6px">Pick which of the PC's screens this device shows. Tapping the screen puts the mouse on <i>that</i> display, so you can drag your mouse onto the tablet and work there.</p>
<div id="monList" class="modeBtns"></div>
<p style="font-size:11px;color:#666;margin-top:6px" id="monInfo"></p>
<details style="margin-top:6px" id="vddHelp"><summary style="font-size:11px;color:#666;min-height:32px">Only one display? Make the tablet a real second screen (no extra hardware)</summary>
<p style="font-size:11px;color:#0f8"><b>You do not need to buy a monitor.</b> A small free program adds an extra screen to Windows <i>in software</i>, and your tablet shows it over the Wi‑Fi you already have.</p>
<p style="font-size:11px;color:#888"><b>1.</b> On the PC, install the free <b>Parsec VDD</b> virtual display driver (open it with the button below). A restart may be needed.</p>
<p style="font-size:11px;color:#888"><b>2.</b> Press <b>🔄 Rescan displays</b>. “Display 2” appears in the list above.</p>
<p style="font-size:11px;color:#888"><b>3.</b> Pick Display 2 — the tablet <i>is</i> that screen. Now drag any window (a browser, a folder…) off the PC screen onto the tablet, exactly like a real second monitor, and work on it with the tablet's keyboard.</p>
<p style="font-size:11px;color:#666">Everything stays on your local Wi‑Fi network.</p>
<div class="updBtns">
<button class="b g" onclick="pcHelper('virtual_display_page')">⬇️ Open the free driver page on the PC</button>
<button class="b gr" onclick="pcHelper('display_settings')">🖥️ Open Windows display settings</button>
</div>
<button class="b gr" style="width:100%;margin-top:6px" onclick="loadMonitors(true)">🔄 Rescan displays</button>
</details>
</div>
<div class="sec"><h3>🔗 Share between the PC and this device</h3>
<p style="font-size:11px;color:#888;margin:0 0 6px">Everything here stays on your own Wi‑Fi network — nothing goes to the internet.</p>
<div class="row"><input id="shareIn" placeholder="Paste a link or text to send to the other devices" aria-label="Text or link to share" style="flex:1;padding:10px;border-radius:8px;background:#1a1a1a;color:#fff;border:1px solid #444;font-size:13px;min-height:44px">
<button class="b g" onclick="sendShare()">Send</button></div>
<div class="updBtns">
<button class="b bl" onclick="pullClipboard()">📋 Get PC clipboard</button>
<button class="b gr" onclick="sendToPcClipboard()">📋 Put text on PC clipboard</button>
</div>
<p style="font-size:11px;color:#666;margin-top:6px">On the PC you can press <b>Ctrl+Alt+P</b> (or right‑click the tray icon → <i>Send clipboard to tablet</i>) and the page you just copied appears here by itself.</p>
<div class="setRow" style="margin-top:8px"><div><div class="setLabel">Open shared links automatically</div><div class="setDesc">Open the page as soon as the PC sends it</div></div>
<label class="toggle"><input type="checkbox" id="autoOpenChk" onchange="setSetting('auto_open_shared_links',this.checked)" aria-label="Open shared links automatically"><span class="slider"></span></label></div>
</div>
<div class="sec"><h3>📁 Files between the PC and this device</h3>
<div class="updBtns">
<button class="b g" onclick="document.getElementById('fileIn').click()">⬆️ Send files to the PC</button>
<button class="b bl" onclick="browseFiles('')">⬇️ Get files from the PC</button>
</div>
<input id="fileIn" type="file" multiple style="display:none" onchange="uploadFiles(this.files)">
<p style="font-size:11px;color:#666;margin-top:6px" id="fileInfo">Files you send are saved in the PC's <b>PhoneRemote</b> folder inside Downloads.</p>
<div id="fileList" style="max-height:45vh;overflow-y:auto;margin-top:6px"></div>
</div>
<div class="sec"><h3>🖥️ Picture quality</h3>
<p style="font-size:11px;color:#888;margin:0 0 4px">If the picture flickers over Wi-Fi, set this to <b>Smooth</b>:</p>
<div class="modeBtns" id="qualBtns">
<button class="b gr" data-q="smooth" onclick="setQuality('smooth')">Smooth</button>
<button class="b gr" data-q="balanced" onclick="setQuality('balanced')">Balanced</button>
<button class="b gr" data-q="sharp" onclick="setQuality('sharp')">Sharp</button>
</div>
<div class="setRow" style="margin-top:10px"><div><div class="setLabel">Show taps &amp; keys on the PC</div><div class="setDesc">Prints each one in the PC window so you can see it arriving</div></div>
<label class="toggle"><input type="checkbox" id="logInputChk" onchange="setLogInput(this.checked)" aria-label="Log taps and keys on the PC"><span class="slider"></span></label></div>
</div>
<div class="sec"><h3>📋 Code transfers (lossless)</h3>
<p style="font-size:11px;color:#888;margin:0 0 4px">Paste code — or [[PART ...]] chunks split by Telegram/phone — and it is kept <b>exactly</b>: indentation, tabs, trailing spaces, blank lines, CRLF/LF and symbols. Every part is sha256-checked, and an incomplete transfer is refused instead of being saved half-way.</p>
<input id="codeTid" placeholder="transfer_id (from the PART header)" aria-label="Code transfer id" style="width:100%;margin:6px 0;font-size:13px;padding:8px;border-radius:10px;border:1px solid #333;background:#1a1a1a;color:#fff;outline:none">
<textarea id="codePaste" rows="7" spellcheck="false" wrap="off" style="height:130px;font-size:12px;font-family:monospace" placeholder="Paste code here, or [[PART 1/3 | id=mycode | bytes=123 | sha256=...]] ... [[END_PART]]" aria-label="Paste code or code chunks"></textarea>
<div class="modeBtns" style="margin-top:8px">
<button class="b gr" onclick="codeFingerprint()">🔍 Fingerprint</button>
<button class="b gr" onclick="codeAddChunks()">🧩 Add chunk(s)</button>
<button class="b gr" onclick="codeAssemble()">✅ Assemble</button>
<button class="b gr" onclick="codeCopyResult()">📄 Copy result</button>
</div>
<div id="codePrint" style="font-size:11px;color:#7fb2d9;margin-top:6px;font-family:monospace;word-break:break-all"></div>
<div id="codeStatus" style="font-size:11px;color:#aaa;margin-top:4px"></div>
<textarea id="codeResult" rows="7" readonly spellcheck="false" wrap="off" style="height:130px;font-size:12px;font-family:monospace;margin-top:6px" placeholder="Assembled code appears here, byte-for-byte" aria-label="Assembled code"></textarea>
</div>
<div class="sec"><h3>🖱️ The mouse ball</h3>
<div class="setRow"><div><div class="setLabel">Show the mouse ball</div><div class="setDesc">One mouse for this tablet and the PC at the same time</div></div>
<label class="toggle"><input type="checkbox" id="ballEnable" onchange="setBall(this.checked)" aria-label="Show the mouse ball"><span class="slider"></span></label></div>
<p style="font-size:11px;color:#888;margin:2px 0 4px">Speed of the ball:</p>
<div class="modeBtns" id="ballSpeedBtns">
<button class="b gr" data-sp="slow" onclick="setBallSpeed('slow')">Slow</button>
<button class="b gr" data-sp="normal" onclick="setBallSpeed('normal')">Normal</button>
<button class="b gr" data-sp="fast" onclick="setBallSpeed('fast')">Fast</button>
</div>
<p style="font-size:11px;color:#888;margin-top:8px">Drag the ball to move the PC mouse · tap it to click · double-tap to double-click · hold it to right-click · two fingers to scroll · drag the green ✥ grip to move the ball out of the way. The PC's own mouse keeps working the whole time — the ball flashes yellow when it moves.</p>
</div>
<div class="sec"><h3>🖱️ Share the mouse between the PC and the tablet</h3>
<div class="setRow"><div><div class="setLabel">Shared mouse</div><div class="setDesc">Push the cursor to the screen edge and it continues onto the tablet</div></div>
<label class="toggle"><input type="checkbox" id="msEnable" onchange="setMouseShare()" aria-label="Share the mouse between the PC and the tablet"><span class="slider"></span></label></div>
<p style="font-size:11px;color:#888;margin:0 0 4px">Edge that moves the mouse across:</p>
<div class="modeBtns" id="msEdgeBtns">
<button class="b gr" data-edge="right" onclick="setMsEdge('right')">Right</button>
<button class="b gr" data-edge="left" onclick="setMsEdge('left')">Left</button>
<button class="b gr" data-edge="top" onclick="setMsEdge('top')">Top</button>
<button class="b gr" data-edge="bottom" onclick="setMsEdge('bottom')">Bottom</button>
</div>
<p style="font-size:11px;color:#666;margin-top:6px" id="msInfo"></p>
<p style="font-size:11px;color:#888;margin-top:4px">The PC's real mouse pointer is now drawn on this screen, so you can always see where it is — and dragging on the tablet moves it.</p>
</div>
<div class="sec"><h3>🟢 Connected right now</h3>
<div id="devList2"></div>
<button class="b gr" style="width:100%;margin-top:6px" onclick="loadConnected()">🔄 Refresh</button>
</div>
<div class="sec"><h3>🔑 Trusted Devices (auto-login)</h3>
<p style="font-size:11px;color:#888;margin:0 0 6px">Trusted devices open the remote instantly — no PIN, on any browser, even from another network. Remove one to lock it out.</p>
<div id="devList"></div>
<div class="updBtns">
<button class="b bl" onclick="trustThis()">✔ Trust this device</button>
<button class="b pk" onclick="forgetThisDevice()">🚪 Forget this device</button>
</div>
<button class="b gr" style="width:100%;margin-top:6px" onclick="revokeAllDevices()">🚫 Remove ALL trusted devices</button>
</div>
<div class="sec"><h3>🔄 Update System</h3>
<div class="updBox" id="updInfo">Installed: <b>v__VERSION__</b> · Checking GitHub…</div>
<div class="updBtns">
<button class="b g" onclick="checkUpdate(true)">🔎 Check for updates</button>
<button class="b o" id="updNowBtn" onclick="updateFromGithub()" style="display:none">⬇️ Update now</button>
<button class="b bl" id="exeBtn" onclick="downloadExe()" style="display:none">💾 Download EXE</button>
</div>
<p id="updStatus"></p>
<div id="updNotes"></div>
<div class="row" style="margin-top:8px">
<input id="repoIn" placeholder="GitHub repo (owner/name)" aria-label="Update repository" style="flex:1;padding:10px;border-radius:8px;background:#1a1a1a;color:#fff;border:1px solid #444;font-size:13px;min-height:44px">
<button class="b gr" onclick="saveRepo()">Save</button>
</div>
<details style="margin-top:10px"><summary style="font-size:11px;color:#666;min-height:32px">Advanced: paste code manually</summary>
<p style="font-size:11px;color:#888">Paste new Python code below and tap Apply. App will update and restart. No CMD needed.</p>
<textarea id="updateCode" placeholder="Paste new PhoneRemote.py code here..." style="height:120px;font-size:12px;font-family:monospace"></textarea>
<div class="row">
<button class="b g" onclick="applyUpdate()">Apply Update</button>
<button class="b gr" onclick="document.getElementById('updateCode').value=''">Clear</button>
</div>
<p id="updateStatus" style="font-size:11px;color:#ff9500;margin-top:4px"></p>
</details>
</div>
</div>

<p class="st" id="st">Connected ✓</p>
</div></div></div></div>

<!-- FULLSCREEN MIRROR -->
<div id="fullScreen">
<div id="fsLbl">🖥️ Full Screen · Tap to click · Drag to move · Pinch to zoom</div>
<button id="fsClose" onclick="closeFull()">✕ Close</button>
<img id="fsImg" src="" alt="PC screen fullscreen">
</div>

<script>
let ok=false,ls='',lt=null,scrT=null,deferredPrompt=null,fc=0,ft=Date.now(),isFull=false,fsT=null;
let mirrorMon=null;   // geometry of the PC display currently on screen (#24)
let deviceKey=localStorage.getItem('pcr_device_key')||'';
let deviceId=localStorage.getItem('pcr_device_id')||'';
let deviceName=localStorage.getItem('pcr_device_name')||'';
// --- device kind + view mode (#23): a tablet gets screen + keyboard, a phone gets every button
let deviceKind=localStorage.getItem('pcr_device_kind')||'';        // phone | tablet | desktop
let viewMode=localStorage.getItem('pcr_view_mode')||'auto';        // auto | phone | tablet
let viewKind='phone';                                              // the UI actually applied
let localRes=localStorage.getItem('pcr_res')||'';                 // this device's own mirror quality
let monExplicit=!!localStorage.getItem('pcr_monitor'); // did the user PICK a display? (#37)
let localMon=parseInt(localStorage.getItem('pcr_monitor')||'1',10)||1; // which PC display this device IS (#24)
// Session token survives browser restarts when this device is trusted (#21).
let authToken=(localStorage.getItem('pcr_token')||sessionStorage.getItem('pcr_token')||'');
function saveAuth(tok){
    authToken=tok||'';
    try{sessionStorage.setItem('pcr_token',authToken)}catch(e){}
    try{if(authToken)localStorage.setItem('pcr_token',authToken)}catch(e){}
}
function saveDevice(key,id,name){
    if(key){deviceKey=key;localStorage.setItem('pcr_device_key',key)}
    if(id){deviceId=id;localStorage.setItem('pcr_device_id',id)}
    if(name){deviceName=name;localStorage.setItem('pcr_device_name',name)}
}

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

function authBody(extra){
    const b=extra||{};
    if(deviceKey)b.device_key=deviceKey;
    b.device_type=deviceKind||detectDevice();
    b.mode=viewMode;
    return b;
}
let gearT=null;
// --- keep the page focusable so a real keyboard always reaches the PC (#28)
function focusKeys(){
    if(!ok)return;
    if(document.body.classList.contains('settings-open'))return;
    const a=document.activeElement;
    if(a&&(a.tagName==='INPUT'||a.tagName==='TEXTAREA'))return;   // never steal from a real box
    const k=document.getElementById('keyCatcher');
    if(k&&k.focus){try{k.focus({preventScroll:true})}catch(err){try{k.focus()}catch(e2){}}}
}
document.addEventListener('pointerdown',()=>{setTimeout(focusKeys,0)},true);
document.addEventListener('pointerup',()=>{setTimeout(focusKeys,0)},true);   // refocus after every tap (#32)
document.addEventListener('touchend',()=>{setTimeout(focusKeys,0)},true);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)setTimeout(focusKeys,50)});
window.addEventListener('focus',()=>setTimeout(focusKeys,50));
setTimeout(focusKeys,300);
function flashGear(){
    document.body.classList.add('gear-show');
    clearTimeout(gearT);
    gearT=setTimeout(()=>document.body.classList.remove('gear-show'),3000);
}
// Tablet view is full screen: the ⚙ button fades away and comes back when you want it.
document.addEventListener('pointerdown',e=>{
    if(!ok||viewKind!=='tablet')return;
    if(e.clientX>window.innerWidth-110&&e.clientY>window.innerHeight-110)flashGear();
},true);
function pickMode(m){
    viewMode=m;localStorage.setItem('pcr_view_mode',m);
    document.querySelectorAll('#pinModeBtns .b').forEach(x=>x.classList.toggle('on',x.dataset.mode===m));
}
function paintModeBtns(){
    document.querySelectorAll('#pinModeBtns .b').forEach(x=>x.classList.toggle('on',x.dataset.mode===viewMode));
    document.querySelectorAll('.modeBtns .b').forEach(x=>x.classList.toggle('on',x.dataset.mode===viewMode));
}
paintModeBtns();
function chkPin(){
    const remember=document.getElementById('trustMe').checked;
    const name=document.getElementById('devName').value.trim();
    fetch('/api/pin',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify(authBody({pin:document.getElementById('pinI').value,remember:remember,device_name:name}))})
    .then(r=>r.json()).then(d=>{
        if(d.ok){saveAuth(d.token);saveDevice(d.device_key,d.device_id,d.device_name);if(d.device_type){deviceKind=d.device_type;localStorage.setItem('pcr_device_kind',deviceKind)}goMain();}
        else{document.getElementById('pinE').innerText=d.error||'❌ Wrong PIN!';document.getElementById('pinE').style.display='block';document.getElementById('pinI').value=''}
    })
    .catch(()=>{document.getElementById('pinE').innerText='Cannot reach PC';document.getElementById('pinE').style.display='block'})
}
document.getElementById('pinI').addEventListener('keyup',e=>{if(e.key==='Enter')chkPin()});
if(deviceName)document.getElementById('devName').value=deviceName;
// Auto-login: trusted device key, or same network as the PC (#21).
deviceKind=deviceKind||detectDevice();
fetch('/api/checklocal?device_type='+encodeURIComponent(deviceKind)+'&mode='+encodeURIComponent(viewMode),
      {headers:deviceKey?{'X-Device-Key':deviceKey}:{}}).then(r=>r.json()).then(d=>{
    if(d.device_type){deviceKind=d.device_type;localStorage.setItem('pcr_device_kind',deviceKind)}
    if(d.mode&&viewMode==='auto'){viewMode=d.mode;localStorage.setItem('pcr_view_mode',viewMode)}
    if(d.trusted||d.local){saveAuth(d.token);if(d.device)saveDevice(null,null,d.device);goMain()}
    else applyView();
}).catch(()=>{});

// --- What am I? (#23) UA first, then real capabilities: iPadOS Safari claims to be a Mac.
function detectDevice(){
    const ua=navigator.userAgent||'';
    let kind='desktop';
    if(/iPad|Tablet|PlayBook|Silk/i.test(ua))kind='tablet';
    else if(/Android/i.test(ua))kind=/Mobile/i.test(ua)?'phone':'tablet';
    else if(/iPhone|iPod|Windows Phone/i.test(ua))kind='phone';
    else if(/Mobile/i.test(ua))kind='phone';
    else if(/Macintosh/i.test(ua)&&(navigator.maxTouchPoints||0)>1)kind='tablet'; // iPadOS desktop mode
    else if((navigator.maxTouchPoints||0)>1&&Math.min(screen.width,screen.height)>=700)kind='tablet';
    return kind;
}
function effectiveView(){
    if(viewMode==='phone'||viewMode==='tablet')return viewMode;
    return (deviceKind||detectDevice())==='tablet'?'tablet':'phone';
}
function applyView(){
    viewKind=effectiveView();
    document.body.classList.toggle('mode-tablet',viewKind==='tablet');
    document.body.classList.toggle('mode-phone',viewKind!=='tablet');
    if(viewKind!=='tablet')document.body.classList.remove('settings-open');
    const v=document.getElementById('viewInfo');
    if(v)v.innerText=(deviceKind||'?')+' · '+viewKind+' view'+(viewKind==='tablet'?' · display '+localMon:'');
    document.querySelectorAll('.modeBtns .b').forEach(x=>x.classList.toggle('on',x.dataset.mode===viewMode));
    updateTabletHint();
    applyBall();                                   // show/hide the mouse ball for this view (#27)
    if(typeof restartScreenLoop==='function')restartScreenLoop();   // faster in tablet view (#28)
    if(viewKind==='tablet')flashGear();else document.body.classList.remove('gear-show');
    if(viewKind!=='tablet'){
        const kbTab=document.querySelector('.tab.hideInTablet');
        if(kbTab&&document.querySelectorAll('.tabPage.active').length===0)switchTab('kb',kbTab);
    }
}
function updateTabletHint(){
    const dot=document.getElementById('directDot'), txt=document.getElementById('tabletHintTxt');
    if(!dot||!txt)return;
    dot.className=(viewKind==='tablet'&&ok)?'on':'';
    txt.innerText='\u2328\ufe0f type — it goes straight to the PC \u00b7 display '+localMon;
}
function openSettingsTab(){
    const b=document.querySelectorAll('.tab')[3];
    if(viewKind==='tablet'){
        document.body.classList.add('settings-open');   // overlay, so the screen stays clean (#24)
    }
    if(b)switchTab('set',b);
}
function closeSettingsOverlay(){document.body.classList.remove('settings-open')}
function switchToPhoneView(){setMode('phone');const kbTab=document.querySelector('.tab.hideInTablet');if(kbTab)switchTab('kb',kbTab)}
function afterModeChange(){
    applyBall();
    if(viewKind==='tablet')flashGear();else document.body.classList.remove('gear-show');
    restartScreenLoop();
}
function setMode(m){
    viewMode=m;localStorage.setItem('pcr_view_mode',m);
    applyView();
    P('/api/device',{device_type:deviceKind,mode:m}).then(r=>r.json()).then(d=>{
        document.getElementById('st').innerText='View: '+(d.view||m);
    }).catch(()=>{});
}

function goMain(){
    ok=true;document.getElementById('pinS').style.display='none';document.getElementById('main').style.display='block';
    if(!deviceKind){deviceKind=detectDevice();localStorage.setItem('pcr_device_kind',deviceKind)}
    applyView();startScr();applyBall();
}
function forgetThisDevice(){
    fetch('/api/trust',{method:'POST',headers:authHeaders(),body:JSON.stringify({action:'revoke',id:deviceId,device_key:deviceKey})})
    .then(r=>r.json()).then(()=>{localStorage.removeItem('pcr_device_key');localStorage.removeItem('pcr_device_id');localStorage.removeItem('pcr_device_name');localStorage.removeItem('pcr_token');location.reload()})
    .catch(()=>{localStorage.clear();location.reload()});
}

function authHeaders(){return {'Content-Type':'application/json','X-Auth-Token':authToken}}
function P(u,d){if(!ok)return Promise.reject();return fetch(u,{method:'POST',headers:authHeaders(),body:JSON.stringify(d)}).then(r=>{
    if(r.status===401){location.reload();throw new Error('unauthorized')}
    if(r.status===503){r.json().then(j=>showPcWarning(j.error||'This PC cannot be controlled yet.')).catch(()=>{})}
    return r}).catch(()=>{const st=document.getElementById('st');if(st)st.innerText='⚠️ Lost!'})}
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

function esc(s){const d=document.createElement('div');d.textContent=(s==null?'':String(s));return d.innerHTML.replace(/"/g,'&quot;').replace(/'/g,'&#39;')}
function escJs(s){return esc(String(s==null?'':s).replace(/\\/g,'\\\\').replace(/'/g,"\\'").replace(/\r/g,'\\r').replace(/\n/g,'\\n'))}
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
    {key:'trust_devices',label:'Trusted-Device Auto-Login',desc:'Remembered devices skip the PIN'},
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
        document.getElementById('connInfo').innerHTML=`Status: <b style="color:#00ff88">${esc(d.connection||'--')}</b><br>PC IPs:<br>${ips}<br>Devices: ${esc(String(d.devices||0))}<br>Version: ${esc(d.version||'--')}`;
        document.getElementById('resInfo').innerText='Current: '+(d.resolution||'480p');
        if(d.qr){document.getElementById('qrBox').innerHTML=`<img src="${d.qr}" alt="QR code" style="width:180px;height:180px;border-radius:8px">`}
        if(d.update_repo!==undefined)document.getElementById('repoIn').value=d.update_repo;
        window._frozen=!!d.frozen;window._ver=d.version;
        renderDevices(d.trusted_devices||[],d.current_device,d.trusted_here);
        checkUpdate(false);
        loadConnected();
        loadMonitors();
        loadMouseShare();
        loadQuality();
        applyView();
        applyBall();
        paintBallUi();
        if(viewKind==='tablet')flashGear();
        const ao=document.getElementById('autoOpenChk');
        if(ao)ao.checked=!!d.auto_open_shared_links;
        const lr=document.getElementById('localResInfo');
        if(lr)lr.innerText=localRes?('This device: '+localRes):'Uses the PC default ('+(d.resolution||'480p')+').';
    }).catch(()=>{});
}
function fmtDate(ts){if(!ts)return 'never';try{return new Date(ts*1000).toLocaleString()}catch(e){return '--'}}
function renderDevices(list,currentId,here){
    const c=document.getElementById('devList');
    if(!list.length){c.innerHTML='<p style="font-size:12px;color:#555">No trusted devices yet. Tick “Remember this device” when you enter the PIN.</p>';return}
    c.innerHTML=list.map(d=>`<div class="devRow"><div class="devName">${esc(d.name||'Device')}${d.id===currentId?' <span style="color:#00ff88">(this device)</span>':''}<div class="devMeta">Last seen: ${esc(fmtDate(d.last_seen))}</div></div>
    <button class="b gr" onclick="renameDevice('${escJs(d.id)}')" aria-label="Rename device">✎</button>
    <button class="b pk" onclick="revokeDevice('${escJs(d.id)}')" aria-label="Remove device">✕</button></div>`).join('');
}
function loadDevices(){P('/api/trust',{action:'list'}).then(r=>r.json()).then(d=>renderDevices(d.devices||[],d.current_id,!!d.current_id)).catch(()=>{})}
function trustThis(){
    const n=prompt('Name this device (e.g. My iPhone)',deviceName||'My device');
    if(n===null)return;
    P('/api/trust',{action:'add',name:n}).then(r=>r.json()).then(d=>{
        if(d.device_key)saveDevice(d.device_key,d.device_id,d.device_name);
        document.getElementById('st').innerText='Device trusted ✓';loadDevices();
    }).catch(()=>{});
}
function renameDevice(id){
    const n=prompt('New name for this device','');
    if(!n)return;
    P('/api/trust',{action:'rename',id:id,name:n}).then(r=>r.json()).then(()=>loadDevices()).catch(()=>{});
}
function revokeDevice(id){
    if(!confirm('Remove this trusted device? It will need the PIN again.'))return;
    P('/api/trust',{action:'revoke',id:id}).then(r=>r.json()).then(d=>{
        if(id===deviceId){localStorage.removeItem('pcr_device_key');localStorage.removeItem('pcr_device_id');deviceKey='';deviceId=''}
        renderDevices(d.devices||[],deviceId,!!deviceId);
    }).catch(()=>{});
}
function revokeAllDevices(){
    if(!confirm('Remove ALL trusted devices? Every device will need the PIN again.'))return;
    P('/api/trust',{action:'revokeall'}).then(r=>r.json()).then(d=>{
        localStorage.removeItem('pcr_device_key');localStorage.removeItem('pcr_device_id');
        deviceKey='';deviceId='';renderDevices(d.devices||[],null,false);
    }).catch(()=>{});
}
function saveRepo(){
    const v=document.getElementById('repoIn').value.trim();
    P('/api/setting',{key:'update_repo',value:v}).then(r=>r.json()).then(d=>{
        document.getElementById('updStatus').innerText=d.ok?'Update source saved.':(d.error||'Could not save');
        if(d.ok)checkUpdate(true);
    }).catch(()=>{});
}
// --- Update system (#22)
function checkUpdate(loud){
    const box=document.getElementById('updInfo'), st=document.getElementById('updStatus');
    if(loud)st.innerText='Checking GitHub…';
    G('/api/update/check').then(r=>r.json()).then(d=>{
        window._upd=d;
        document.getElementById('updNowBtn').style.display='none';
        document.getElementById('exeBtn').style.display='none';
        document.getElementById('updNotes').innerText='';
        if(!d.ok){
            box.innerHTML=`Installed: <b>v${esc(d.current||window._ver||'?')}</b> · ${esc(d.error||'Could not check')}`;
            if(loud)st.innerText='';
            return;
        }
        let html=`Installed: <b>v${esc(d.current)}</b> · Latest on GitHub: <b>v${esc(d.latest)}</b>`;
        if(d.newer){
            html+=`<br>⬆️ <b style="color:#ff9500">Update available!</b>`;
            document.getElementById('updNowBtn').style.display='block';
        }else{html+='<br>✅ You are up to date.'}
        if(d.frozen)html+='<br>Running as <b>PhoneRemote.exe</b> — updates install by downloading the new EXE.';
        box.innerHTML=html;
        if(d.release_notes)document.getElementById('updNotes').innerText=d.release_notes;
        if(d.exe_url)document.getElementById('exeBtn').style.display='block';
        if(loud)st.innerText=d.newer?'Update available!':'Up to date.';
    }).catch(()=>{box.innerHTML='Could not reach GitHub (is the PC online?)';if(loud)st.innerText=''});
}
function updateFromGithub(){
    if(!confirm('Download the new version from GitHub and restart the app?'))return;
    const st=document.getElementById('updStatus');
    st.innerText='Downloading and installing… (this can take a few seconds)';
    P('/api/update/github',{}).then(r=>r.json()).then(d=>{
        st.innerText=d.msg||'Done';
        if(d.ok)setTimeout(()=>location.reload(),6000);
    }).catch(()=>{st.innerText='Update failed'});
}
function downloadExe(){
    const inst=window._frozen&&confirm('This copy is PhoneRemote.exe. Download AND install the new EXE and restart?');
    const st=document.getElementById('updStatus');
    st.innerText='Downloading PhoneRemote.exe from GitHub…';
    P('/api/update/download-exe',{install:inst}).then(r=>r.json()).then(d=>{
        st.innerText=d.msg||(d.ok?'Done':'Download failed');
        if(d.replaced)setTimeout(()=>location.reload(),8000);
    }).catch(()=>{st.innerText='Download failed'});
}
// --- which PC display this device IS (#24) ---
function loadMonitors(force){
    G('/api/monitors'+(force?'?force=1':'')).then(r=>r.json()).then(d=>{
        const c=document.getElementById('monList'), info=document.getElementById('monInfo'), mb=document.getElementById('monBtns');
        if(!c)return;
        const mons=d.monitors||[];
        if(!mons.length){c.innerHTML='';if(mb)mb.style.display='none';if(info)info.innerText='No displays found.';return}
        if(!mons.some(m=>m.index===localMon))localMon=mons[0].index;
        if(!monExplicit&&viewKind==='tablet'&&mons.length>1)localMon=mons[mons.length-1].index;   // a tablet becomes the extra screen by default (#37); an explicit pick always wins
        c.innerHTML=mons.map(m=>`<button class="b ${m.index===localMon?'g':'gr'}" onclick="setMonitor(${m.index})">${esc(m.name)}${m.primary?' ★':''}</button>`).join('');
        if(mb){mb.style.display=mons.length>1?'flex':'none';mb.innerHTML=mons.map(m=>`<button class="b ${m.index===localMon?'g':'gr'}" onclick="setMonitor(${m.index})">${esc(m.name)}${m.primary?' ★':''}</button>`).join('');}
        const m=mons.find(x=>x.index===localMon)||mons[0];
        if(info)info.innerText=`Showing ${m.name} (${m.width}×${m.height})`+
            (mons.length<2?' — only one display on the PC right now.':' — if both screens show the same picture, press Win+P on the PC and choose Extend.') ;
        updateTabletHint();
    }).catch(()=>{});
}
// --- picture quality + input logging (#28)
let screenQuality=(localStorage.getItem('pcr_quality')||'balanced');
function setQuality(q){
    screenQuality=q;localStorage.setItem('pcr_quality',q);
    saveSetting('screen_quality',q);paintQuality();
}
function setLogInput(on){saveSetting('log_input',!!on)}
function paintQuality(){
    document.querySelectorAll('#qualBtns .b').forEach(b=>b.classList.toggle('on',b.dataset.q===screenQuality));
}
function loadQuality(){
    G('/api/settings').then(r=>r.json()).then(d=>{
        if(d.screen_quality){screenQuality=d.screen_quality;localStorage.setItem('pcr_quality',d.screen_quality)}
        const c=document.getElementById('logInputChk');if(c)c.checked=(d.log_input!==false);
        paintQuality();
    }).catch(()=>{});
}
// --- lossless code transfer (#29): exact bytes in, sha256-checked assembly out
function codeMsg(t){const e=document.getElementById('codeStatus');if(e)e.innerText=t}
function codePrint(d){const e=document.getElementById('codePrint');if(e)e.innerText='sha256 '+(d.sha256||'?')+' · '+(d.byte_length!==undefined?d.byte_length:'?')+' bytes · '+(d.line_count!==undefined?d.line_count:'?')+' lines · '+(d.line_ending||'')}
function codeFingerprint(){
    const t=document.getElementById('codePaste').value;
    P('/api/code/fingerprint',{text:t}).then(r=>r.json()).then(d=>{
        if(d.ok){codePrint(d);codeMsg('✅ Fingerprint of the paste above. Same sha256 from the sender = identical bytes.')}
        else codeMsg('⚠ '+(d.error||'fingerprint failed'));
    }).catch(()=>codeMsg('⚠ fingerprint failed'));
}
function codeAddChunks(){
    const t=document.getElementById('codePaste').value;
    P('/api/code/chunk',{text:t}).then(r=>r.json()).then(d=>{
        if(d.ok){
            const vs=d.transfers||[d];
            codeMsg('✅ Stored: '+vs.map(v=>v.transfer_id+' — received ['+v.received.join(', ')+']'+((v.missing&&v.missing.length)?', missing ['+v.missing.join(', ')+']':' — COMPLETE, press Assemble')).join(' · '));
            const idf=document.getElementById('codeTid');if(idf&&vs[0])idf.value=vs[0].transfer_id;
        }else codeMsg('⚠ '+(d.error||'add failed'));
    }).catch(()=>codeMsg('⚠ add failed'));
}
function codeAssemble(){
    const idEl=document.getElementById('codeTid');
    const id=(idEl.value||'').trim();
    if(!id){codeMsg('Type the transfer_id first (from the [[PART]] header)');return}
    P('/api/code/assemble',{transfer_id:id}).then(r=>r.json()).then(d=>{
        if(d.ok){
            document.getElementById('codeResult').value=d.code;
            codePrint(d);
            codeMsg('✅ Assembled byte-for-byte. The sha256 above must match the sender\'s.');
        }else codeMsg('⚠ '+(d.error||'assemble failed'));
    }).catch(()=>codeMsg('⚠ assemble failed'));
}
function codeCopyResult(){
    const e=document.getElementById('codeResult');const v=e.value;if(!v)return;
    const done=()=>codeMsg('✅ Copied exact assembled code');
    if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(v).then(done,()=>codeMsg('⚠ Browser blocked copy — long-press the result to copy'))}
    else{e.select();try{document.execCommand('copy')}catch(err){}done()}
}
// --- sharing the mouse between the PC and the tablet (#26)
let msState={enabled:false,edge:'right',can_share:false};
function loadMouseShare(){
    G('/api/mouseshare').then(r=>r.json()).then(d=>{
        msState=d;
        const c=document.getElementById('msEnable');if(c)c.checked=!!d.enabled;
        document.querySelectorAll('#msEdgeBtns .b').forEach(b=>b.classList.toggle('on',b.dataset.edge===d.edge));
        const i=document.getElementById('msInfo');
        if(i)i.innerText=d.can_share
            ?(d.enabled?'On — push the mouse to the '+d.edge+' edge of one screen and it appears on the other.':'Off. Pick the edge where the two screens touch.')
            :'Windows only has one display, so there is nowhere for the mouse to travel yet. See “This tablet IS a PC display” above.';
    }).catch(()=>{});
}
function setMouseShare(){
    const on=document.getElementById('msEnable').checked;
    P('/api/mouseshare',{enabled:on,edge:msState.edge,target:localMon}).then(r=>r.json()).then(d=>{
        document.getElementById('st').innerText=d.enabled?'🖱️ Shared mouse on':'🖱️ Shared mouse off';
        loadMouseShare();
    }).catch(()=>{});
}
function setMsEdge(e){
    msState.edge=e;
    P('/api/mouseshare',{edge:e,enabled:msState.enabled,target:localMon}).then(()=>loadMouseShare()).catch(()=>{});
}
function pcHelper(app){
    P('/api/launch',{app:app}).then(r=>r.json()).then(d=>{
        document.getElementById('st').innerText=d.ok?'Opened on the PC':(d.error||'Could not open it');
        const i=document.getElementById('monInfo');
        if(i&&d.ok)i.innerText='Opened on the PC — follow the steps, then press “Rescan displays”.';
    }).catch(()=>{});
}
function setMonitor(i){
    localMon=parseInt(i,10)||1;monExplicit=true;localStorage.setItem('pcr_monitor',String(localMon));
    loadMonitors();updateTabletHint();
    P('/api/device',{device_type:deviceKind,mode:viewMode,monitor:localMon}).then(r=>r.json()).then(()=>{
        document.getElementById('st').innerText='This device is Display '+localMon;
    }).catch(()=>{});
}
// ================= sharing + files, PC <-> device over the local network (#25)
let lastShareTs=0, shareSeen={};
function pollInbox(){
    if(!ok)return;
    G('/api/inbox?since='+lastShareTs).then(r=>r.json()).then(d=>{
        (d.items||[]).forEach(showShare);
        if(d.auto_open)window._autoOpen=true;
    }).catch(()=>{});
}
function showShare(it){
    if(!it||shareSeen[it.id])return;
    shareSeen[it.id]=1;
    if(it.ts>lastShareTs)lastShareTs=it.ts;
    const box=document.getElementById('shareBanner'), txt=document.getElementById('shareTxt'), btns=document.getElementById('shareBtns');
    if(!box)return;
    if(it.type==='url'){
        const u=/^https?:\/\//i.test(it.value)?it.value:'https://'+it.value;
        txt.innerHTML='🔗 <b>From the PC:</b> '+esc(it.value);
        btns.innerHTML=`<a class="b g" style="flex:2;text-decoration:none;line-height:34px" href="${esc(u)}" target="_blank" rel="noopener">Open on this device</a>
        <button class="b gr" onclick="copyText('${escJs(it.value)}')">Copy</button>
        <button class="b gr" onclick="dismissShare('${escJs(it.id)}')">✕</button>`;
        if(window._autoOpen){try{window.open(u,'_blank','noopener')}catch(e){}}
    }else if(it.type==='file'){
        const link='/api/files/download?path='+encodeURIComponent(it.value);
        txt.innerHTML='📁 <b>File from the PC:</b> '+esc(it.name||it.value)+(it.size?' ('+esc(hsz(it.size))+')':'');
        btns.innerHTML=`<a class="b g" style="flex:2;text-decoration:none;line-height:34px" href="${link}" download>Download</a>
        <button class="b gr" onclick="dismissShare('${escJs(it.id)}')">✕</button>`;
    }else{
        txt.innerHTML='📋 <b>From the PC:</b> '+esc(it.value.slice(0,400));
        btns.innerHTML=`<button class="b g" style="flex:2" onclick="copyText(${esc(JSON.stringify(it.value))})">Copy</button>
        <button class="b gr" onclick="dismissShare('${escJs(it.id)}')">✕</button>`;
    }
    box.style.display='block';
    if(it.type!=='file'){try{navigator.clipboard&&navigator.clipboard.writeText(it.value)}catch(e){}}
}
function dismissShare(id){
    document.getElementById('shareBanner').style.display='none';
    P('/api/inbox/ack',{id:id}).catch(()=>{});
}
function copyText(t){
    try{navigator.clipboard.writeText(t);document.getElementById('shareTxt').innerHTML='✅ Copied'}catch(e){}
}
function hsz(n){const u=['B','KB','MB','GB'];let i=0;n=Number(n)||0;while(n>=1024&&i<3){n/=1024;i++}return (i?n.toFixed(1):n)+' '+u[i]}
function sendShare(){
    const v=document.getElementById('shareIn').value.trim();
    if(!v)return;
    const type=/^(https?:\/\/|www\.)\S+$/i.test(v)?'url':'text';
    P('/api/share',{type:type,value:v,source:deviceName||'device'}).then(r=>r.json()).then(d=>{
        if(d.ok){document.getElementById('shareIn').value='';document.getElementById('st').innerText='Sent to the other devices'}
    }).catch(()=>{});
}
function pullClipboard(){
    G('/api/clipboard').then(r=>r.json()).then(d=>{
        if(!d.ok||!d.text){document.getElementById('fileInfo').innerText='The PC clipboard is empty.';return}
        showShare({id:'local'+Date.now(),type:d.is_url?'url':'clipboard',value:d.text,ts:Date.now()/1000});
    }).catch(()=>{});
}
function sendToPcClipboard(){
    const v=document.getElementById('shareIn').value.trim()||document.getElementById('t').value;
    if(!v){document.getElementById('fileInfo').innerText='Type something in the box first.';return}
    P('/api/clipboard',{text:v}).then(r=>r.json()).then(d=>{
        document.getElementById('fileInfo').innerText=d.ok?'✅ Copied to the PC clipboard.':'Could not set the clipboard.';
    }).catch(()=>{});
}
function uploadFiles(files){
    if(!files||!files.length)return;
    const info=document.getElementById('fileInfo');
    const fd=new FormData();
    for(let i=0;i<files.length;i++)fd.append('file',files[i]);
    info.innerText='Sending '+files.length+' file(s)…';
    fetch('/api/files/upload',{method:'POST',headers:{'X-Auth-Token':authToken},body:fd})
    .then(r=>r.json()).then(d=>{
        info.innerText=d.ok?('✅ '+d.msg):('⚠️ '+(d.error||'Upload failed'));
        document.getElementById('fileIn').value='';
    }).catch(()=>{info.innerText='⚠️ Upload failed'});
}
function browseFiles(path){
    const c=document.getElementById('fileList');
    c.innerHTML='<p style="font-size:12px;color:#666">Loading…</p>';
    G('/api/files?path='+encodeURIComponent(path||'')).then(r=>r.json()).then(d=>{
        if(!d.ok){c.innerHTML='<p style="font-size:12px;color:#ff3b30">'+esc(d.error||'Not allowed')+'</p>';return}
        let h='<div class="updBtns">';
        if(d.path)h+=`<button class="b gr" onclick="browseFiles('${escJs(d.parent)}')">⬆️ Up</button>`;
        h+=`<button class="b gr" onclick="browseFiles('')">🏠 Home</button></div>`;
        h+='<p style="font-size:11px;color:#666;word-break:break-all">\uD83D\uDCC1 /'+esc(d.path)+'</p>';
        if(!d.items.length)h+='<p style="font-size:12px;color:#555">Empty folder</p>';
        h+=d.items.map(f=>{
            const full=(d.path?d.path+'/':'')+f.name;
            if(f.dir)return `<div class="devRow"><div class="devName">📁 ${esc(f.name)}</div><button class="b bl" onclick="browseFiles('${escJs(full)}')">Open</button></div>`;
            return `<div class="devRow"><div class="devName">📄 ${esc(f.name)}<div class="devMeta">${esc(hsz(f.size))}</div></div>
            <a class="b g" style="text-decoration:none;line-height:34px" href="/api/files/download?path=${encodeURIComponent(full)}" download>Save</a>
            <button class="b bl" onclick="offerFile('${escJs(full)}','${escJs(f.name)}')">Send</button></div>`;
        }).join('');
        c.innerHTML=h;
    }).catch(()=>{c.innerHTML='<p style="font-size:12px;color:#ff3b30">Could not read the PC</p>'});
}
function offerFile(path,name){
    P('/api/files/send',{path:path}).then(r=>r.json()).then(d=>{
        document.getElementById('fileInfo').innerText=d.ok?('✅ '+name+' offered to your devices'):('⚠️ '+(d.error||'Failed'));
    }).catch(()=>{});
}
function setLocalRes(r){
    localRes=r;localStorage.setItem('pcr_res',r);
    const i=document.getElementById('localResInfo');
    if(i)i.innerText=r?('This device: '+r):'Uses the PC default.';
    document.getElementById('st').innerText='Quality: '+(r||'default');
}
function loadConnected(){
    G('/api/devices').then(r=>r.json()).then(d=>{
        const c=document.getElementById('devList2');
        if(!c)return;
        const list=d.devices||[];
        if(!list.length){c.innerHTML='<p style="font-size:12px;color:#555">No devices connected.</p>';return}
        c.innerHTML=list.map(v=>`<div class="devRow"><div class="devName">${esc(v.name||v.ip||'Device')}${v.id&&v.id===deviceId?' <span style="color:#00ff88">(this device)</span>':''}<div class="devMeta">${esc(v.type||'unknown')} · ${esc(v.mode||'auto')} view · ${esc(v.ip||'')}</div></div></div>`).join('');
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

function screenUrl(){
    const q=[];
    if(localRes)q.push('res='+encodeURIComponent(localRes));
    if(viewKind==='tablet')q.push('monitor='+localMon);   // the tablet shows THAT display (#24)
    return '/api/screen'+(q.length?'?'+q.join('&'):'');
}
function frameUrl(){
    const q=[];
    if(localRes)q.push('res='+encodeURIComponent(localRes));
    if(viewKind==='tablet')q.push('monitor='+localMon);   // the tablet shows THAT display (#24)
    return '/api/frame'+(q.length?'?'+q.join('&'):'');   // binary JPEG frames (#37)
}
// --- Physical keyboard capture (tablet mode) (#23) ---
// Printable characters are batched into one /api/type call; special keys go through /api/key
// and modifier combos through /api/custom, so typing feels native on a real keyboard.
const HW_KEYS={
    'Enter':'enter','Backspace':'backspace','Tab':'tab','Escape':'esc',' ':'space',
    'ArrowUp':'up','ArrowDown':'down','ArrowLeft':'left','ArrowRight':'right',
    'Delete':'delete','Home':'home','End':'end','PageUp':'pgup','PageDown':'pgdn','Insert':'insert',
    'F1':'f1','F2':'f2','F3':'f3','F4':'f4','F5':'f5','F6':'f6','F7':'f7','F8':'f8',
    'F9':'f9','F10':'f10','F11':'f11','F12':'f12'
};
let hwBuf='',hwT=null;
function hwFlush(){
    if(!hwBuf)return;
    const text=hwBuf;hwBuf='';
    // raw:true -> typed as real keystrokes on the PC. No box, no Send button (#24).
    P('/api/type',{text:text,raw:true}).then(()=>{
        const t=document.getElementById('tabletHintTxt');
        if(t)t.innerText='\u2328\ufe0f '+text.slice(-24);
    }).catch(()=>{});
}
function hwSendChar(ch){hwBuf+=ch;clearTimeout(hwT);hwT=setTimeout(hwFlush,60)}
function hwActive(){
    // Tablet mode IS a keyboard attached to the PC — always direct, nothing to switch on (#24).
    if(!ok||viewKind!=='tablet')return false;
    if(document.body.classList.contains('settings-open'))return false;
    const a=document.activeElement;
    if(a&&(a.tagName==='TEXTAREA'||a.tagName==='INPUT'))return false;
    return true;
}
let sawRealKey=false, kbOffered=false;
function onHardwareKey(e){
    if(e._pcrHardwareKey)return;                    // window + document both see it: once only (#28)
    e._pcrHardwareKey=true;
    // A real key press means this device has a physical keyboard -> it should behave
    // like a computer, not like the phone remote (#26).
    if(ok&&e.isTrusted&&!sawRealKey&&viewMode!=='tablet'){
        sawRealKey=true;
        if((navigator.maxTouchPoints||0)>0&&!kbOffered){
            kbOffered=true;
            setMode('tablet');
            document.getElementById('st').innerText='⌨️ Keyboard found — switched to tablet view';
        }
    }
    if(!hwActive())return;
    const mod=e.ctrlKey||e.altKey||e.metaKey;
    if(mod&&e.key.length===1){
        e.preventDefault();hwFlush();
        const keys=[];
        if(e.ctrlKey)keys.push('ctrl');
        if(e.altKey)keys.push('alt');
        if(e.metaKey)keys.push('win');
        if(e.shiftKey)keys.push('shift');
        keys.push(e.key.toLowerCase());
        P('/api/custom',{keys:keys}).then(()=>{document.getElementById('st').innerText=keys.join('+')}).catch(()=>{});
        return;
    }
    if(HW_KEYS[e.key]){
        e.preventDefault();hwFlush();
        P('/api/key',{key:HW_KEYS[e.key]}).then(()=>{document.getElementById('st').innerText='⌨️ '+e.key}).catch(()=>{});
        return;
    }
    if(e.key.length===1&&!e.metaKey&&!e.ctrlKey&&!e.altKey){
        e.preventDefault();hwSendChar(e.key);
    }
}
// Capture on window: Android only reliably delivers physical-keyboard events to the
// focused target, so we listen in the capture phase on window AND document (#28).
window.addEventListener('keydown',onHardwareKey,true);
document.addEventListener('keydown',onHardwareKey,true);
// Tab / Backspace / Space / arrows must never drive the browser instead of the PC (#28).
window.addEventListener('keydown',e=>{
    if(!hwActive())return;
    if(HW_KEYS[e.key]&&e.key!=='Escape')e.preventDefault();
},true);
window.addEventListener('blur',hwFlush);
function sendT2(){
    const v=document.getElementById('t2').value;if(!v)return;
    P('/api/type',{text:v}).then(()=>{document.getElementById('st').innerText='Sent!';document.getElementById('t2').value=''});
}
function sendCtrlAltDel(){P('/api/combo',{combo:'ctrl_shift_esc'}).then(()=>document.getElementById('st').innerText='Task Manager')}
// ---- the PC's real mouse pointer, drawn over the mirror (#26)
// The picture alone has no pointer in it, so without this you cannot see the PC mouse.
function drawPcCursor(c){
    const cur=document.getElementById('pcCursor'), img=document.getElementById('sImg');
    if(!cur||!img)return;
    if(!c||!c.visible){cur.style.display='none';return}
    const r=img.getBoundingClientRect(), box=img.parentElement.getBoundingClientRect();
    const natW=img.naturalWidth||r.width, natH=img.naturalHeight||r.height;
    const scale=Math.min(r.width/natW,r.height/natH);
    const dispW=natW*scale, dispH=natH*scale;
    const offX=(r.width-dispW)/2, offY=(r.height-dispH)/2;
    // pct_x/pct_y are percentages of the mirrored display, so letterbox first
    const px=offX+(c.pct_x/100)*dispW+(r.left-box.left);
    const py=offY+(c.pct_y/100)*dispH+(r.top-box.top);
    cur.style.display='block';
    cur.style.left=px+'px';
    cur.style.top=py+'px';
    cur.className=c.in_view?'':'off';   // dimmed when the mouse is on another display
}
let lastPcCursor=null, pcPulseT=null, pcWarned=false;
function showPcWarning(msg){
    const w=document.getElementById('pcWarn');
    if(!w||pcWarned)return;
    pcWarned=true;
    w.innerText='\u26A0\uFE0F '+msg;
    w.style.display='block';
}
function hidePcWarning(){
    const w=document.getElementById('pcWarn');
    if(w)w.style.display='none';
    pcWarned=false;
}
function pollCursor(){
    if(!ok)return;
    if(viewKind!=='tablet'&&!ballOn)return;
    G('/api/cursor?monitor='+localMon).then(r=>r.json()).then(d=>{
        if(!d.cursor)return;
        if(d.mouse===false)showPcWarning('This PC cannot be controlled yet \u2014 the input driver is missing on the PC.');
        else if(d.mouse===true&&pcWarned)hidePcWarning();
        if(viewKind==='tablet')drawPcCursor(d.cursor);
        // The PC's own mouse moved -> flash the ball. This is the "at the same time" part:
        // the tablet's ball and the PC's real mouse drive one and the same cursor (#27).
        if(lastPcCursor&&d.cursor.visible&&(d.cursor.x!==lastPcCursor.x||d.cursor.y!==lastPcCursor.y)){
            const b=document.getElementById('mouseBall');
            if(b){
                b.classList.add('pc-moved');
                clearTimeout(pcPulseT);
                pcPulseT=setTimeout(()=>b.classList.remove('pc-moved'),260);
            }
        }
        lastPcCursor=d.cursor.visible?{x:d.cursor.x,y:d.cursor.y}:null;
    }).catch(()=>{});
}
// ---- stale cached page guard: if the PC runs a newer version, reload (#26)
const PAGE_VERSION="__VERSION__";
function checkPageVersion(){
    fetch('/api/version',{cache:'no-store'}).then(r=>r.json()).then(d=>{
        if(d.version&&PAGE_VERSION&&d.version!==PAGE_VERSION){
            try{if('caches' in window)caches.keys().then(ks=>ks.forEach(k=>caches.delete(k)))}catch(e){}
            location.reload(true);
        }
    }).catch(()=>{});
}
setTimeout(checkPageVersion,1500);
// --- the next frame is requested only after the previous one has arrived (#28).
// A fixed timer let slow Wi-Fi pile requests on top of each other, so frames arrived
// out of order and the picture flickered. This can never overlap.
let scrBusy=false, scrTimer=null, scrGen=0, scrSeq=0;
let scrFail=0;   // consecutive failed screen fetches -> "Can't reach the PC" panel (#36)
function frameGap(){return viewKind==='tablet'?30:350}   // tight: onload gate already prevents overlap (#32)
function restartScreenLoop(){
    scrGen++;scrSeq++;                            // drop any frame still in flight (#28, #30)
    clearInterval(scrT);scrT=null;
    clearTimeout(scrTimer);scrTimer=null;
    scrBusy=false;
    if(ok)rScr();
}
function startScr(){restartScreenLoop();
    setTimeout(focusKeys,50);                      // page is focused before the first key (#28)
    setInterval(pollInbox,2500);pollInbox();
    setInterval(pollCursor,180)}
function rScr(){
    if(!ok)return;
    if(scrBusy)return;                              // never two frames in flight (#28)
    scrBusy=true;
    const gen=scrGen, seq=++scrSeq;                 // this frame's identity (#30)
    let settled=false;
    const done=()=>{if(settled||gen!==scrGen)return;settled=true;scrBusy=false;
        clearTimeout(scrTimer);scrTimer=setTimeout(rScr,frameGap())};
    clearTimeout(scrTimer);
    scrTimer=setTimeout(done,4000);                // safety net if a frame/onload never arrives
    fetch(frameUrl(),{headers:{'X-Auth-Token':authToken},cache:'no-store'}).then(r=>{
        if(r.status===503){   // PC reachable, mirror just off/unavailable: #noS message, not the conn panel (#37)
            if(gen!==scrGen||seq!==scrSeq)return 'stale';
            scrFail=0;const _o=document.getElementById('connOverlay');if(_o)_o.style.display='none';
            document.getElementById('sImg').style.display='none';
            document.getElementById('noS').style.display='block';
            done();return 'handled';
        }
        if(!r.ok)throw new Error('frame '+r.status);
        return r.blob();
    }).then(blob=>{
        if(!blob||blob==='stale'||blob==='handled')return;
        if(gen!==scrGen||seq!==scrSeq)return;      // stale frame (monitor/res changed): drop it (#30)
        if(scrFail>0){scrFail=0;const _o=document.getElementById('connOverlay');if(_o)_o.style.display='none';}  // PC reachable again (#36)
        // Render ONLY after the new frame has actually loaded (#30): decode into a
        // scratch Image first, swap it in on onload, and only then request the next
        // frame. A slow decode can therefore never stack overlapping frames/flicker.
        // Transport is binary JPEG (#37): no base64/JSON decode per frame.
        const url=URL.createObjectURL(blob);
        const pre=new Image();
        pre.onload=()=>{
            if(settled||gen!==scrGen||seq!==scrSeq){URL.revokeObjectURL(url);return;}   // superseded while decoding: drop
            const old=document.getElementById('sImg').src;
            document.getElementById('sImg').src=url;
            document.getElementById('sImg').style.display='block';
            document.getElementById('noS').style.display='none';
            if(isFull)document.getElementById('fsImg').src=url;
            if(old&&old.indexOf('blob:')===0)URL.revokeObjectURL(old);
            G('/api/cursor?monitor='+localMon).then(r=>r.json()).then(cd=>{if(cd.cursor)drawPcCursor(cd.cursor)}).catch(()=>{});   // PC mouse overlay rides its own tiny call (#37)
            fc++;const now=Date.now();
            if(now-ft>3000){document.getElementById('mFps').innerText=(fc/((now-ft)/1000)).toFixed(1)+' fps';fc=0;ft=now}
            done();                                        // next frame starts only now (#30)
        };
        pre.onerror=()=>{URL.revokeObjectURL(url);done()};   // undecodable frame: skip, keep looping
        pre.src=url;
    }).catch(()=>{
        scrFail++;                              // PC unreachable: say so instead of freezing silently (#36)
        if(scrFail>=3){const _o=document.getElementById('connOverlay');if(_o)_o.style.display='flex';}
        done();
    });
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
    let downX=0,downY=0,downT=0,moved=false,lastX=0,lastY=0,pinchD=0,held=false;
    let holdTimer=null, fallbackTap=null, lastPointerUpT=0;
    // A tap must click — always, in every view, wherever you touch the picture (#27).
    function tapClick(clientX, clientY){
        const c=imgTapCoords(imgEl,clientX,clientY);
        const body={x:c.x,y:c.y,button:'left'};
        if(viewKind==='tablet')body.monitor=localMon;
        P('/api/click',body);
        showRipple(imgEl,clientX,clientY);
        const st=document.getElementById('st');if(st)st.innerText='\uD83D\uDC46 Clicked';
    }
    imgEl.addEventListener('pointerdown',e=>{
        if(e.pointerType==='touch'&&e.isPrimary===false){pinchD=0;held=false;clearTimeout(holdTimer);return}
        try{imgEl.setPointerCapture(e.pointerId)}catch(err){}
        downX=e.clientX;downY=e.clientY;downT=Date.now();moved=false;held=false;
        lastX=e.clientX;lastY=e.clientY;
        clearTimeout(fallbackTap);
        // press and hold the picture = right click
        clearTimeout(holdTimer);
        holdTimer=setTimeout(()=>{
            if(!moved){
                held=true;
                const c=imgTapCoords(imgEl,e.clientX,e.clientY);
                const body={x:c.x,y:c.y,button:'right'};
                if(viewKind==='tablet')body.monitor=localMon;
                P('/api/click',body);
                if(navigator.vibrate)navigator.vibrate(25);
            }
        },550);
    });
    let pendDx=0,pendDy=0,moveFlushT=null;
    function moveFlush(){
        moveFlushT=null;
        if(!pendDx&&!pendDy)return;
        const body={dx:parseFloat(pendDx.toFixed(2)),dy:parseFloat(pendDy.toFixed(2))};
        if(viewKind==='tablet')body.monitor=localMon;
        pendDx=0;pendDy=0;
        P('/api/move',body);
    }
    imgEl.addEventListener('pointermove',e=>{
        if(!downT)return;
        const dx=e.clientX-lastX, dy=e.clientY-lastY;
        if(Math.abs(e.clientX-downX)+Math.abs(e.clientY-downY)>18){moved=true;clearTimeout(holdTimer)}
        if(moved){
            // Drag = move the real mouse (relative), coalesced to ~30 sends/sec (#35):
            // pointermove can fire 60-120x/sec and every one used to be its own POST.
            // In tablet mode it is scaled to the display on screen (#24).
            const r=imgEl.getBoundingClientRect();
            pendDx+=dx/r.width*100; pendDy+=dy/r.height*100;
            if(!moveFlushT)moveFlushT=setTimeout(moveFlush,33);
        }
        lastX=e.clientX;lastY=e.clientY;
    });
    imgEl.addEventListener('pointerup',e=>{
        clearTimeout(holdTimer);
        moveFlush();
        if(!downT)return;
        const dt=Date.now()-downT;
        if(!moved&&!held&&dt<800){
            tapClick(e.clientX,e.clientY);          // land on the tablet's own display (#24)
        }
        lastPointerUpT=Date.now();                  // so the touch fallback never double-fires (#27)
        downT=0;
    });
    function resetDrag(){                 // a yanked capture must never leave a stuck drag (#28)
        clearTimeout(holdTimer);clearTimeout(fallbackTap);clearTimeout(moveFlushT);moveFlushT=null;pendDx=0;pendDy=0;
        downT=0;moved=false;held=false;pinchD=0;
        try{imgEl.style.cursor='pointer'}catch(err){}
    }
    imgEl.addEventListener('pointercancel',resetDrag);
    imgEl.addEventListener('lostpointercapture',resetDrag);
    // Belt and braces: some tablets deliver a touch without any pointer events at all.
    // Only used when pointerup never happened — otherwise every tap would click twice (#27).
    imgEl.addEventListener('touchend',e=>{
        if(moved||held||downT)return;
        if(Date.now()-lastPointerUpT<800)return;    // pointer events already handled this tap
        const t=e.changedTouches&&e.changedTouches[0];
        if(!t)return;
        tapClick(t.clientX,t.clientY);
    },{passive:true});
    imgEl.addEventListener('dblclick',e=>{
        const c=imgTapCoords(imgEl,e.clientX,e.clientY);
        const body={x:c.x,y:c.y,button:'double'};
        if(viewKind==='tablet')body.monitor=localMon;
        P('/api/click',body);
    });
    imgEl.addEventListener('contextmenu',e=>{
        e.preventDefault();
        const c=imgTapCoords(imgEl,e.clientX,e.clientY);
        const body={x:c.x,y:c.y,button:'right'};
        if(viewKind==='tablet')body.monitor=localMon;
        P('/api/click',body);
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
// ================= THE MOUSE BALL: one mouse, tablet + PC at the same time (#27) =================
// It drives the very same PC cursor the PC's own mouse drives, so both work together
// with nothing to switch. The PC cursor is drawn live on this screen, and the ball
// flashes yellow whenever the PC's real mouse moves — you can see both at once.
const BALL_GAIN={slow:1.4,normal:2.4,fast:4.0};
let ballOn=(localStorage.getItem('pcr_ball')!=='0'), ballSpeed=(localStorage.getItem('pcr_ball_speed')||'normal');
function applyBall(){
    document.body.classList.toggle('ball-on',ballOn&&ok);
}
function saveSetting(key,value){
    return P('/api/setting',{key:key,value:value}).catch(()=>{});
}
function setBall(on){ballOn=!!on;localStorage.setItem('pcr_ball',on?'1':'0');applyBall();
    saveSetting('mouse_ball',!!on);paintBallUi()}
function setBallSpeed(sp){ballSpeed=sp;localStorage.setItem('pcr_ball_speed',sp);
    saveSetting('ball_speed',sp);paintBallUi()}
function paintBallUi(){
    const c=document.getElementById('ballEnable');if(c)c.checked=ballOn;
    document.querySelectorAll('#ballSpeedBtns .b').forEach(b=>b.classList.toggle('on',b.dataset.sp===ballSpeed));
}
(function(){
    const ball=document.getElementById('mouseBall');
    if(!ball)return;
    let mode=null, sx=0, sy=0, lastX=0, lastY=0, moved=false, downT=0;
    let holdT=null, holdFired=false, tapT=null, lastTap=0, grip=false;
    let twoTouch=false, pinchY=0;

    function gain(){return BALL_GAIN[ballSpeed]||BALL_GAIN.normal}
    function movePcMouse(dxPx,dyPx){
        // Finger travel -> PC mouse travel, in percent of the display on screen.
        const img=document.getElementById('sImg');
        const r=img.getBoundingClientRect();
        const w=r.width||window.innerWidth, h=r.height||window.innerHeight;
        const g=gain();
        P('/api/move',{dx:parseFloat((dxPx/w*100*g).toFixed(3)),
                       dy:parseFloat((dyPx/h*100*g).toFixed(3)),
                       monitor:(viewKind==='tablet'?localMon:undefined)});
    }
    function clickPc(btn){P('/api/click',{button:btn}).then(()=>{
        const st=document.getElementById('st');if(st)st.innerText='🖱️ '+btn;
    }).catch(()=>{})}

    ball.addEventListener('pointerdown',e=>{
        if(e.pointerType==='touch'&&e.isPrimary===false){twoTouch=true;pinchY=e.clientY;clearTimeout(holdT);return}
        grip=(e.target.id==='ballGrip');
        if(e.target.id==='ballBtn'){clickPc('right');return}
        ball.setPointerCapture(e.pointerId);
        mode='ball';sx=e.clientX;sy=e.clientY;lastX=e.clientX;lastY=e.clientY;
        downT=Date.now();moved=false;holdFired=false;
        ball.classList.add('moving');
        if(!grip){
            clearTimeout(holdT);
            holdT=setTimeout(()=>{holdFired=true;clickPc('right');
                if(navigator.vibrate)navigator.vibrate(25)},550);   // hold = right click
        }
        e.preventDefault();
    });
    ball.addEventListener('pointermove',e=>{
        if(twoTouch){                                   // two fingers on the ball = scroll
            const dy=e.clientY-pinchY;pinchY=e.clientY;
            if(Math.abs(dy)>1)P('/api/scroll',{dy:parseFloat((dy/3).toFixed(1))});
            e.preventDefault();return;
        }
        if(mode!=='ball')return;
        const dx=e.clientX-lastX, dy=e.clientY-lastY;
        if(Math.abs(e.clientX-sx)+Math.abs(e.clientY-sy)>6){moved=true;clearTimeout(holdT)}
        if(grip){                                       // the grip repositions the ball itself
            const r=ball.getBoundingClientRect();
            const nx=Math.max(4,Math.min(window.innerWidth-r.width-4,r.left+dx));
            const ny=Math.max(4,Math.min(window.innerHeight-r.height-4,r.top+dy));
            ball.style.left=nx+'px';ball.style.top=ny+'px';ball.style.right='auto';ball.style.bottom='auto';
            try{localStorage.setItem('pcr_ball_pos',JSON.stringify({x:nx,y:ny}))}catch(err){}
        }else if(moved){
            movePcMouse(dx,dy);                          // drag the ball = move the PC mouse
        }
        lastX=e.clientX;lastY=e.clientY;
        e.preventDefault();
    });
    ball.addEventListener('pointerup',e=>{
        clearTimeout(holdT);
        ball.classList.remove('moving');
        if(twoTouch){twoTouch=false;mode=null;return}
        if(mode!=='ball')return;
        const wasGrip=grip;
        mode=null;
        if(wasGrip)return;
        if(moved||holdFired)return;
        const now=Date.now();
        if(now-lastTap<300){                             // double tap = double click
            clearTimeout(tapT);lastTap=0;clickPc('double');return;
        }
        lastTap=now;
        clearTimeout(tapT);
        tapT=setTimeout(()=>{clickPc('left')},260);      // single tap = click (where the mouse is)
        e.preventDefault();
    });
    function ballReset(){clearTimeout(holdT);clearTimeout(tapT);
        ball.classList.remove('moving');mode=null;twoTouch=false}
    ball.addEventListener('pointercancel',ballReset);
    ball.addEventListener('lostpointercapture',ballReset);
    // restore where the user left the ball
    try{
        const pos=JSON.parse(localStorage.getItem('pcr_ball_pos')||'null');
        if(pos&&typeof pos.x==='number'){
            ball.style.left=pos.x+'px';ball.style.top=pos.y+'px';ball.style.right='auto';ball.style.bottom='auto';
        }
    }catch(err){}
})();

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
    function padReset(){down=false;dot.style.display='none';moved=false}   // never stick (#28)
    pad.addEventListener('pointercancel',padReset);
    pad.addEventListener('lostpointercapture',padReset);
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
    # Note: merely loading the login page does not add a device to "connected right now" (#23);
    # a device is listed once it has actually authenticated.
    resp = app.response_class(render_template_string(HTML.replace("__VERSION__", VERSION)),
                              mimetype="text/html")
    # Never let a browser keep an old copy of the app (#28). Over plain HTTP on a local
    # address a service worker cannot register, so these headers are what actually stop
    # the tablet from showing a stale version.
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    return resp

@app.route("/manifest.json")
def manifest():
    return jsonify(MANIFEST)

@app.route("/sw.js")
def sw():
    # The cache name carries the version, so each release starts from a clean cache (#26).
    return app.response_class(SW_JS.replace("__VER__", VERSION), mimetype='application/javascript')

@app.route("/icon-192.png")
def icon():
    if ICON_BYTES:
        return send_file(io.BytesIO(ICON_BYTES), mimetype='image/png')
    return '', 404

@app.route("/api/checklocal")
def api_checklocal():
    ip = request.remote_addr or 'unknown'
    body_type = request.args.get("device_type")
    body_mode = request.args.get("mode")
    dev = trusted_device_from_key(request_device_key())
    if dev:
        # Trusted device (#21): logs straight in — no PIN, works over the internet too.
        mark_trusted_seen(dev, ip)
        dtype = normalize_device_type(body_type) or dev.get("type") or detect_device_type(request.headers.get('User-Agent', ''))
        mode = dev.get("mode") or normalize_mode(body_mode)
        return jsonify(local=is_local_client(), trusted=True, device=dev.get("name"),
                       device_id=dev.get("id"), device_type=dtype, mode=mode,
                       view=effective_mode(mode, dtype), token=issue_token(dev))
    ua_type = normalize_device_type(body_type) or detect_device_type(request.headers.get('User-Agent', ''))
    local = is_local_client() and settings.get("allow_local", True)
    if local:
        sess = {"id": None, "name": None, "type": ua_type, "mode": normalize_mode(body_mode)}
        return jsonify(local=True, trusted=False, device_type=ua_type,
                       mode=sess["mode"], view=effective_mode(body_mode, ua_type),
                       token=issue_token(sess))
    # Remote + not trusted yet: still tell the page what it is and which view to use (#23).
    return jsonify(local=False, trusted=False, device_type=ua_type,
                   mode=normalize_mode(body_mode), view=effective_mode(body_mode, ua_type))

def _auth_response(ip, d, trusted_ok):
    """Build the login response: session token, plus a device key when 'remember this device' is on."""
    ua = request.headers.get('User-Agent', '')
    dtype = normalize_device_type(d.get("device_type")) or detect_device_type(ua)
    mode = normalize_mode(d.get("mode"))
    dev, raw = None, None
    if trusted_ok and settings.get("trust_devices", True) and not d.get("device_key"):
        raw = trust_device(d.get("device_name"), ua, dtype, mode)
        dev = trusted_device_from_key(raw)
    payload = {"ok": True, "token": issue_token(dev or {"id": None, "name": d.get("device_name"),
                                                          "type": dtype, "mode": mode}),
               "trusted": bool(trusted_ok), "device_type": dtype, "mode": mode,
               "view": effective_mode(mode, dtype)}
    if dev:
        payload["device_key"] = raw
        payload["device_id"] = dev.get("id")
        payload["device_name"] = dev.get("name")
        payload["device_type"] = dev.get("type") or dtype
        payload["mode"] = dev.get("mode") or mode
        payload["view"] = effective_mode(payload["mode"], payload["device_type"])
    touch_device(ip, payload.get("device_id"), payload.get("device_name") or d.get("device_name"), dtype, mode)
    resp = jsonify(payload)
    if raw:
        set_device_cookie(resp, raw)
        log.info("Trusted device added: %s (%s, %s view)", payload.get("device_name"),
                 payload["device_type"], payload["view"])
    return resp

@app.route("/api/pin", methods=["POST"])
def api_pin():
    ip = request.remote_addr or 'unknown'
    d = get_json_safe()
    # 1) Trusted device (#21): no PIN needed. Checked before rate limiting on purpose.
    dev = trusted_device_from_key(request_device_key(d))
    if dev:
        mark_trusted_seen(dev, ip)
        record_pin_success(ip)
        log.info("Trusted device login: %s from %s", dev.get("name"), ip)
        dtype = dev.get("type") or detect_device_type(request.headers.get('User-Agent', ''))
        mode = dev.get("mode") or "auto"
        return jsonify(ok=True, token=issue_token(dev), trusted=True,
                       device_name=dev.get("name"), device_id=dev.get("id"),
                       device_type=dtype, mode=mode, view=effective_mode(mode, dtype))
    if pin_rate_limited(ip):
        log.warning("PIN rate-limited for %s", ip)
        return jsonify(ok=False, error="Too many attempts. Try again in a minute."), 429
    # 2) Local auto-connect still issues a token (no PIN needed on your own Wi-Fi/hotspot).
    if is_local_client() and settings.get("allow_local", True):
        record_pin_success(ip)
        return _auth_response(ip, d, d.get("remember", True))
    # 3) PIN (remote users).
    if settings.get("allow_remote", True) and hmac.compare_digest(str(d.get("pin", "")).encode('utf-8'),
                                                                 str(PIN).encode('utf-8')):
        record_pin_success(ip)
        log.info("PIN auth success from %s", ip)
        return _auth_response(ip, d, d.get("remember", True))
    record_pin_failure(ip)
    log.warning("PIN auth failed from %s", ip)
    return jsonify(ok=False, error="Wrong PIN!")

@app.route("/api/trust", methods=["POST"])
@require_auth
def api_trust():
    """Trusted-device management: list / add / rename / revoke / revokeall (#21)."""
    d = get_json_safe()
    action = d.get("action", "list")
    if action == "add":
        raw = trust_device(d.get("name"), request.headers.get('User-Agent', ''))
        dev = trusted_device_from_key(raw)
        resp = jsonify(ok=True, device_key=raw, device_id=dev.get("id"),
                       device_name=dev.get("name"), devices=public_trusted_devices())
        set_device_cookie(resp, raw)
        log.info("Trusted device added: %s", dev.get("name"))
        return resp
    if action == "rename":
        ok = rename_trusted_device(d.get("id"), d.get("name"))
        return jsonify(ok=ok, devices=public_trusted_devices())
    if action == "revoke":
        ok = revoke_trusted_device(d.get("id"))
        resp = jsonify(ok=ok, devices=public_trusted_devices())
        me = trusted_device_from_key(request_device_key(d))
        if not me and request.cookies.get(DEVICE_COOKIE):
            resp.delete_cookie(DEVICE_COOKIE, path='/')  # revoked this very browser
        return resp
    if action == "revokeall":
        revoke_all_trusted_devices()
        resp = jsonify(ok=True, devices=[])
        resp.delete_cookie(DEVICE_COOKIE, path='/')
        log.info("All trusted devices revoked")
        return resp
    me = trusted_device_from_key(request_device_key(d))
    return jsonify(ok=True, devices=public_trusted_devices(), trust_devices=settings.get("trust_devices", True),
                   current_id=me.get("id") if me else None)

@app.route("/api/devices")
@require_auth
def api_devices():
    """Every device connected right now — a phone and a tablet can be on at the same time (#23)."""
    items = connected_device_list()
    return jsonify(count=len(items), status=connection_status, trusted=len(_trusted_list()),
                   devices=items)

@app.route("/api/device", methods=["GET", "POST"])
@require_auth
def api_device():
    """
    This device's own preferences (#23): what it is (phone/tablet/desktop) and which view
    it wants (auto/phone/tablet). Stored on the trusted-device record when there is one.
    """
    d = get_json_safe() if request.method == "POST" else {}
    ip = request.remote_addr or 'unknown'
    sess = current_session() or {}
    dev = trusted_device_from_key(request_device_key(d))
    if dev is None and sess.get("device_id"):
        dev = find_trusted_device(sess.get("device_id"))
    ua = request.headers.get('User-Agent', '')
    dtype_in, mode_in = d.get("device_type"), d.get("mode")
    mon_in = d.get("monitor")
    if request.method == "POST":
        dtype = normalize_device_type(dtype_in) or (dev.get("type") if dev else "") or detect_device_type(ua)
        mode = normalize_mode(mode_in)
        monitor = None
        if mon_in is not None:
            try:
                monitor = get_monitor(mon_in)["index"]
            except Exception:
                monitor = None
        if dev:
            set_trusted_device_prefs(dev.get("id"), dtype, mode, monitor)
        # remember it on the session too, so the connected-devices list stays right
        sess["device_id"] = (dev or {}).get("id") or sess.get("device_id")
        sess["name"] = (dev or {}).get("name") or d.get("device_name") or sess.get("name")
        sess["type"], sess["mode"] = dtype, mode
        if monitor is not None:
            sess["monitor"] = monitor
        touch_device(ip, sess.get("device_id") or ("s:" + get_auth_token()[:8]),
                     sess.get("name"), dtype, mode)
        log.info("Device prefs: %s (%s) -> %s view", (dev or {}).get("name") or ip, dtype, effective_mode(mode, dtype))
        return jsonify(ok=True, device_type=dtype, mode=mode, view=effective_mode(mode, dtype),
                       device_id=(dev or {}).get("id"), name=(dev or {}).get("name"),
                       monitor=monitor if monitor is not None else (dev or {}).get("monitor"))
    dtype = normalize_device_type(request.args.get("device_type")) or (dev.get("type") if dev else "") or detect_device_type(ua)
    mode = (dev.get("mode") if dev else None) or normalize_mode(request.args.get("mode"))
    return jsonify(ok=True, device_type=dtype, mode=mode, view=effective_mode(mode, dtype),
                   device_id=(dev or {}).get("id"), name=(dev or {}).get("name"),
                   monitor=(dev or {}).get("monitor"), monitors=list_monitors(),
                   resolutions=list(RES_MAP.keys()))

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
            qr.add_data(f"http://{SERVER_IP}:{SERVER_PORT}")
            qr.make(fit=True)
            buf = io.BytesIO()
            qr.make_image(fill_color="black", back_color="white").save(buf, format='PNG')
            qr_data_url = 'data:image/png;base64,' + base64.b64encode(buf.getvalue()).decode()
        except Exception:
            log.exception("QR generation failed")
    # Never expose device-key hashes (#21) or the PIN itself: an authenticated
    # device must not be able to read the credential other devices log in with.
    safe = {k: v for k, v in settings.items() if k not in ("trusted_devices", "pin")}
    me = trusted_device_from_key(request_device_key())
    return jsonify(**safe, connection=connection_status, ip=SERVER_IP,
                   ips=SERVER_IPS, devices=n, version=VERSION, qr=qr_data_url,
                   trusted_devices=public_trusted_devices(), trusted=len(_trusted_list()),
                   current_device=me.get("id") if me else None, trusted_here=bool(me),
                   frozen=bool(getattr(sys, 'frozen', False)))

@app.route("/api/setting", methods=["POST"])
@require_auth
def api_setting():
    d = get_json_safe()
    k, v = d.get("key", ""), d.get("value")
    if not isinstance(k, str):
        return jsonify(ok=False, error="Invalid setting key"), 400
    # Never allow changing the PIN via settings (#5).
    if k == "pin":
        return jsonify(ok=False, error="PIN cannot be changed via settings"), 403
    # The mouse-ball options must always be writable, even for a settings file created by an
    # older version that does not contain them yet (#27).
    if k == "mouse_ball":
        settings["mouse_ball"] = bool(v); save_settings(settings)
        return jsonify(ok=True, key=k, value=settings[k])
    if k == "log_input":
        settings["log_input"] = bool(v); save_settings(settings)
        return jsonify(ok=True, key=k, value=settings[k])
    if k == "screen_quality":
        v = str(v).lower()
        if v not in ("smooth", "balanced", "sharp"):
            return jsonify(ok=False, error="Quality must be smooth, balanced or sharp"), 400
        settings["screen_quality"] = v; save_settings(settings)
        return jsonify(ok=True, key=k, value=settings[k])
    if k == "ball_speed":
        v = str(v).lower()
        if v not in ("slow", "normal", "fast"):
            return jsonify(ok=False, error="Speed must be slow, normal or fast"), 400
        settings["ball_speed"] = v; save_settings(settings)
        return jsonify(ok=True, key=k, value=settings[k])
    if k in settings and v is not None:
        # Validate resolution / monitor / update repo.
        if k == "resolution" and (not isinstance(v, str) or v not in RES_MAP):
            return jsonify(ok=False, error="Invalid resolution"), 400
        if k == "monitor":
            try:
                v = int(v)
            except Exception:
                return jsonify(ok=False, error="Invalid monitor"), 400
        if k == "update_repo":
            v = str(v).strip().strip('/')
            if v and not re.match(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$', v):
                return jsonify(ok=False, error="Use the form owner/repo (or leave empty)"), 400
        settings[k] = v
        save_settings(settings)
        if k == "auto_start":
            set_auto_start(v)
    return jsonify(ok=True)

# ---------------- sharing: websites, text and clipboard between PC and tablet (#25)
@app.route("/api/clipboard", methods=["GET", "POST"])
@require_auth
def api_clipboard():
    """Read the PC clipboard, or put text on it (and optionally paste) (#25)."""
    if request.method == "POST":
        d = get_json_safe()
        text = str(d.get("text", ""))[:MAX_SHARE_LEN]
        if not text:
            return jsonify(ok=False, error="Nothing to send"), 400
        ok = pc_clipboard_set(text)
        if d.get("paste"):
            try:
                instant_paste(text)
            except Exception:
                log.exception("clipboard paste failed")
        save_history(text[:200], "clipboard")
        return jsonify(ok=ok, msg="Copied to the PC clipboard")
    text = pc_clipboard_get()
    return jsonify(ok=True, text=text, is_url=looks_like_url(text))

@app.route("/api/share", methods=["POST"])
@require_auth
def api_share():
    """
    Queue something for the other devices (#25). Used from the PC (hotkey/tray/CLI) and
    from a device that wants to hand a link or text to the others.
    """
    d = get_json_safe()
    kind = d.get("type") or ("url" if looks_like_url(d.get("value")) else "text")
    item = add_share(kind, d.get("value"), name=d.get("name"), source=d.get("source", "device"))
    if not item:
        return jsonify(ok=False, error="Nothing to share"), 400
    return jsonify(ok=True, item=item)

@app.route("/api/share/clipboard", methods=["POST"])
@require_auth
def api_share_clipboard():
    """Send whatever is on the PC clipboard (usually a copied web address) to the tablet (#25)."""
    item = share_pc_clipboard()
    if not item:
        return jsonify(ok=False, error="The PC clipboard is empty"), 400
    return jsonify(ok=True, item=item)

@app.route("/api/inbox")
@require_auth
def api_inbox():
    """Things pushed from the PC that this device has not seen yet (#25)."""
    try:
        since = float(request.args.get("since", 0) or 0)
    except (TypeError, ValueError):
        since = 0
    return jsonify(ok=True, items=pending_shares(since), auto_open=settings.get("auto_open_shared_links", False))

@app.route("/api/inbox/ack", methods=["POST"])
@require_auth
def api_inbox_ack():
    d = get_json_safe()
    if d.get("all"):
        clear_share(clear_all=True)
        return jsonify(ok=True, items=[])
    clear_share(d.get("id"))
    return jsonify(ok=True)

# ---------------- files: transfer between the PC and the tablet (#25)
@app.route("/api/files")
@require_auth
def api_files():
    """Browse the PC's home folder from the tablet (#25)."""
    listing = list_directory(request.args.get("path", ""))
    if listing is None:
        return jsonify(ok=False, error="Folder not found or not allowed"), 404
    return jsonify(ok=True, **listing, inbox=inbox_dir(), home=home_root())

@app.route("/api/files/download")
@require_auth
def api_files_download():
    """Download a file from the PC onto the tablet (#25)."""
    path = safe_path(request.args.get("path", ""))
    if not path or not os.path.isfile(path):
        return jsonify(ok=False, error="File not found or not allowed"), 404
    if os.path.getsize(path) > MAX_FILE_BYTES:
        return jsonify(ok=False, error="File is larger than %s" % human_size(MAX_FILE_BYTES)), 400
    log.info("File sent to a device: %s", path)
    return send_file(path, as_attachment=True, download_name=os.path.basename(path))

@app.route("/api/files/upload", methods=["POST"])
@require_auth
def api_files_upload():
    """Files sent from the tablet are saved on the PC (#25)."""
    files = request.files.getlist("file") or ([request.files["file"]] if "file" in request.files else [])
    if not files:
        return jsonify(ok=False, error="No file received"), 400
    saved = []
    for f in files[:20]:
        try:
            f.seek(0, os.SEEK_END); size = f.tell(); f.seek(0)
            if size > MAX_FILE_BYTES:
                return jsonify(ok=False, error="%s is larger than %s" % (f.filename, human_size(MAX_FILE_BYTES))), 400
            dest, real_size = save_uploaded_file(f)
            saved.append({"name": os.path.basename(dest), "path": dest, "size": real_size})
            log.info("File received from a device: %s (%s)", dest, human_size(real_size))
            save_history(os.path.basename(dest), "file in")
        except Exception:
            log.exception("upload failed")
            return jsonify(ok=False, error="Could not save the file"), 500
    return jsonify(ok=True, saved=saved, folder=inbox_dir(),
                   msg="Saved %d file(s) to %s" % (len(saved), inbox_dir()))

@app.route("/api/files/send", methods=["POST"])
@require_auth
def api_files_send():
    """Offer a PC file to the connected devices, ready to download (#25)."""
    path = safe_path(get_json_safe().get("path", ""))
    if not path or not os.path.isfile(path):
        return jsonify(ok=False, error="File not found or not allowed"), 404
    item = add_share("file", os.path.relpath(path, home_root()).replace("\\", "/"),
                     name=os.path.basename(path), size=os.path.getsize(path))
    if not item:
        return jsonify(ok=False, error="Could not queue that file"), 400
    return jsonify(ok=True, item=item)

# ===== lossless code transfer routes (#29): exact bytes, sha256-verified, refuse partials =====
@app.route("/api/code/fingerprint", methods=["POST"])
@require_auth
def api_code_fingerprint():
    """Fingerprint pasted code exactly as received: sha256/byte_length/line_count/line_ending."""
    d = get_json_safe()
    try:
        if 'data_b64' in d:
            raw, err = _chunk_bytes(d.get('data_b64'), 'b64')
        elif isinstance(d.get('text'), str) or isinstance(d.get('code'), str):
            raw, err = _chunk_bytes(d.get('text') if isinstance(d.get('text'), str) else d.get('code'), 'raw')
        else:
            return jsonify(ok=False, error="Send {\"text\": ...} or {\"data_b64\": ...}"), 400
    except Exception:
        log.exception("api_code_fingerprint failed")
        return jsonify(ok=False, error="Malformed fingerprint payload"), 400
    if err:
        return jsonify(ok=False, error=err), 400
    if len(raw) > MAX_CODE_BYTES:
        return jsonify(ok=False, error="Code too large (%d bytes, max %d)" % (len(raw), MAX_CODE_BYTES)), 413
    return jsonify(ok=True, **code_fingerprint(raw))

@app.route("/api/code/chunk", methods=["POST"])
@require_auth
def api_code_chunk():
    """
    Accept one chunk (JSON), a list {chunks:[...]}, or pasted Telegram-style
    [[PART ...]]...[[END_PART]] envelope text {text:...}. Every chunk is
    sha256/byte-length verified before storage; conflicts are refused (#29).
    """
    d = get_json_safe()
    try:
        envelope = d.get('text') if isinstance(d.get('text'), str) else d.get('envelope')
        if isinstance(envelope, str):
            specs, errs = parse_code_envelope(envelope)
            if errs:
                return jsonify(ok=False, error="; ".join(errs)), 400
            if not specs:
                return jsonify(ok=False, error="No [[PART ...]] blocks found in the paste — "
                             "check the header and the [[END_PART]] marker"), 400
            from_envelope = True
        elif isinstance(d.get('chunks'), list) and d.get('chunks'):
            specs = d['chunks']
            from_envelope = False
        else:
            specs = [d]
            from_envelope = False
        chunks = []
        for spec in specs:
            if not isinstance(spec, dict):
                return jsonify(ok=False, error="Each chunk must be a JSON object"), 400
            c, err, status = _normalize_code_chunk(spec)
            if err:
                return jsonify(ok=False, error=err), status
            chunks.append(c)
        views, err, status = _store_code_chunks(chunks)
        if err:
            return jsonify(ok=False, error=err), status
    except Exception:
        log.exception("api_code_chunk failed")
        return jsonify(ok=False, error="Malformed code-chunk payload"), 400
    log_input("code-chunk", chunks[0]['transfer_id'] + " part " + str(chunks[0]['index']))
    if len(chunks) == 1 and not from_envelope:
        v = views[0]
        return jsonify(ok=True, **v, index=chunks[0]['index'],
                       chunk_sha256=chunks[0]['sha256'], chunk_byte_length=chunks[0]['byte_length'])
    return jsonify(ok=True, transfers=views,
                   chunks=[{"transfer_id": c['transfer_id'], "index": c['index'], "total": c['total']} for c in chunks])

@app.route("/api/code/status", methods=["POST"])
@require_auth
def api_code_status():
    """Which parts of a transfer are here, and exactly which are missing (#29)."""
    d = get_json_safe()
    tid = str(d.get('transfer_id') or d.get('id') or '').strip()
    with _code_transfers_lock:
        view = _transfer_view(tid) if _TRANSFER_ID_RE.match(tid) else None
    if not view:
        return jsonify(ok=False, transfer_id=tid, error="Unknown transfer_id %r" % tid), 404
    return jsonify(ok=True, **view)

@app.route("/api/code/assemble", methods=["POST"])
@require_auth
def api_code_assemble():
    """
    Assemble a complete transfer byte-for-byte and return it with its fingerprint.
    Incomplete or checksum-mismatched transfers are refused (parts are kept) (#29).
    """
    d = get_json_safe()
    try:
        payload, status = _assemble_code_transfer(d.get('transfer_id') or d.get('id'),
                                                  d.get('total_sha256') or d.get('overall_sha256'))
    except Exception:
        log.exception("api_code_assemble failed")
        return jsonify(ok=False, error="Malformed assemble payload"), 400
    if payload.get('ok'):
        log_input("code-assembled", str(payload.get('transfer_id')))
    return jsonify(payload), status

@app.route("/api/type", methods=["POST"])
@require_auth
def api_type():
    """
    raw=true -> typed as real keystrokes (tablet mode: writing is direct, #24).
    otherwise -> pasted in one go (fast for long text from the phone).
    """
    d = get_json_safe()
    t = d.get("text", "")
    if not isinstance(t, str):
        return jsonify(ok=False, error="Field 'text' must be a string"), 400
    if t:
        log_input("type", f"{len(t)} chars")
        if d.get("raw"):
            try:
                type_direct(t)
            except Exception:
                log.exception("type_direct failed; falling back to paste")
                instant_paste(t)
        else:
            instant_paste(t)
        if not d.get("raw"):
            save_history(t, "typed")
    return jsonify(ok=True)

@app.route("/api/key", methods=["POST"])
@require_auth
def api_key():
    k = get_json_safe().get("key", "")
    if not isinstance(k, str) or k not in SK:
        return jsonify(ok=False, error="Unknown key"), 400
    log_input("key", k)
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
    if not isinstance(c, str) or c not in CB:
        return jsonify(ok=False, error="Unknown combo"), 400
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
    if not isinstance(a, str):
        return jsonify(ok=False, error="Field 'app' must be a string"), 400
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
    if not isinstance(m, str) or m not in MK:
        return jsonify(ok=False, error="Unknown media action"), 400
    try:
        kb.press(MK[m]); kb.release(MK[m])
    except Exception:
        log.exception("api_media failed")
    return jsonify(ok=True)

@app.route("/api/custom", methods=["POST"])
@require_auth
def api_custom():
    mm = {'ctrl': Key.ctrl, 'alt': Key.alt, 'win': Key.cmd, 'shift': Key.shift}
    keys_in = get_json_safe().get("keys", [])
    if not isinstance(keys_in, list) or any(not isinstance(k, str) for k in keys_in):
        return jsonify(ok=False, error="Field 'keys' must be a list of strings"), 400
    rs = []
    for k in keys_in:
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
    if mouse is None:
        # Never pretend the click landed — say why nothing happened (#27).
        return jsonify(ok=False, error=INPUT_HELP), 503
    try:
        log_input("click", str(d.get("button", "left")))
        btn = d.get("button", "left")
        if "x" in d and "y" in d:
            if d.get("monitor") is not None:
                # Tablet mode: the tap is a point on THAT display, wherever it sits on the
                # Windows desktop — so the mouse genuinely moves onto the tablet's screen (#24).
                x, y = map_pct_to_monitor(d.get("x", 0), d.get("y", 0), get_monitor(d.get("monitor")))
            else:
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
    if mouse is None:
        return jsonify(ok=False, error=INPUT_HELP), 503
    try:
        log_input("move")
        cx, cy = mouse.position
        if d.get("monitor") is not None:
            mon = get_monitor(d.get("monitor"))
            area = desktop_bounds()
        else:
            mon = {"width": SRES[0], "height": SRES[1]}
            area = {"left": 0, "top": 0, "width": SRES[0], "height": SRES[1]}
        dx = float(d.get("dx", 0)) / 100 * mon["width"]
        dy = float(d.get("dy", 0)) / 100 * mon["height"]
        nx = max(area["left"], min(int(cx + dx), area["left"] + area["width"] - 1))
        ny = max(area["top"], min(int(cy + dy), area["top"] + area["height"] - 1))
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
    """Optional ?res=720p&monitor=1 — per-device quality, never changes global settings (#23)."""
    res = request.args.get("res")
    mon = request.args.get("monitor")
    if res is not None and res not in RES_MAP:
        res = None
    if mon is not None:
        try:
            mon = int(mon)
        except (TypeError, ValueError):
            mon = None
    return jsonify(**screen_frame(res, mon))

@app.route("/api/frame")
@require_auth
def api_frame():
    """Raw JPEG frame (binary) from the shared cache — no base64/JSON overhead (#37)."""
    res = request.args.get("res")
    mon = request.args.get("monitor")
    if res is not None and res not in RES_MAP:
        res = None
    if mon is not None:
        try:
            mon = int(mon)
        except (TypeError, ValueError):
            mon = None
    data = frame_bytes(res, mon)
    if data is None:
        return "screen unavailable", 503, {"X-Screen-Off": "1", "Cache-Control": "no-store"}
    resp = app.make_response(data)
    resp.mimetype = "image/jpeg"
    resp.headers["Cache-Control"] = "no-store"
    return resp

@app.route("/api/cursor")
@require_auth
def api_cursor():
    """Where the PC mouse is right now, so any device can show it and take over (#26)."""
    mon = request.args.get("monitor")
    try:
        mon = int(mon) if mon is not None else None
    except (TypeError, ValueError):
        mon = None
    return jsonify(ok=True, cursor=cursor_state(mon), mouse=mouse is not None,
                   sharing=settings.get("share_mouse", False), edge=settings.get("share_mouse_edge", "right"))

@app.route("/api/mouseshare", methods=["GET", "POST"])
@require_auth
def api_mouse_share():
    """Turn mouse sharing between the PC screen and the tablet on/off (#26)."""
    if request.method == "POST":
        d = get_json_safe()
        if "enabled" in d:
            settings["share_mouse"] = bool(d.get("enabled"))
        edge = d.get("edge")
        if edge is not None:
            edge = str(edge).lower()
            if edge not in MOUSE_EDGES:
                return jsonify(ok=False, error="Edge must be right, left, top or bottom"), 400
            settings["share_mouse_edge"] = edge
        if d.get("target") is not None:
            try:
                settings["share_mouse_target"] = int(d.get("target"))
            except (TypeError, ValueError):
                return jsonify(ok=False, error="Invalid target display"), 400
        save_settings(settings)
        log.info("Mouse sharing: %s (edge=%s, target=%s)", settings.get("share_mouse"),
                 settings.get("share_mouse_edge"), settings.get("share_mouse_target"))
    mons = list_monitors()
    return jsonify(ok=True, enabled=settings.get("share_mouse", False),
                   edge=settings.get("share_mouse_edge", "right"),
                   target=settings.get("share_mouse_target", 2),
                   can_share=len(mons) > 1, monitors=mons)

@app.route("/api/version")
def api_version():
    """Used by the page to notice it is running an out-of-date cached copy (#26)."""
    r = jsonify(version=VERSION)
    r.headers["Cache-Control"] = "no-store, max-age=0"
    return r

@app.route("/api/monitors")
@require_auth
def api_monitors():
    """The PC's displays — the tablet picks which one it IS (#24)."""
    return jsonify(ok=True, monitors=list_monitors(force=request.args.get("force") in ("1", "true")),
                   current=settings.get("monitor", 1), resolutions=list(RES_MAP.keys()))

@app.route("/api/update", methods=["POST"])
@require_auth
def api_update():
    """Manual update: paste new PhoneRemote.py code (#12)."""
    code = get_json_safe().get("code", "")
    ok, msg = apply_new_source(code)
    if not ok:
        return jsonify(ok=False, msg=msg)
    restart_app()
    return jsonify(ok=True, msg=msg)

@app.route("/api/update/check")
@require_auth
def api_update_check():
    """Ask GitHub whether a newer version exists (#22)."""
    return jsonify(check_for_update())

@app.route("/api/update/github", methods=["POST"])
@require_auth
def api_update_github():
    """One-click update: pull the newest PhoneRemote.py from GitHub, install, restart (#22)."""
    ok, msg = apply_update_from_github()
    if ok:
        restart_app()
    return jsonify(ok=ok, msg=msg, current=VERSION)

@app.route("/api/update/download-exe", methods=["POST"])
@require_auth
def api_update_download_exe():
    """Download the PhoneRemote.exe built by GitHub Actions for the latest release (#22)."""
    ok, msg, path = download_release_exe()
    replaced = False
    if ok and get_json_safe().get("install") and path:
        replaced, msg = install_downloaded_exe(path)
        if not replaced:
            return jsonify(ok=False, msg=msg, path=path, restarted=False)
    return jsonify(ok=ok, msg=msg, path=path, restarted=replaced)

@app.route("/api/update/exe")
@require_auth
def api_update_exe_info():
    """Where to get / build the EXE (#22)."""
    slug = repo_slug()
    return jsonify(frozen=bool(getattr(sys, 'frozen', False)), version=VERSION, repo=slug,
                   release_url=f"https://github.com/{slug}/releases/latest" if slug else None,
                   build_hint="Run BuildEXE.bat on the PC to build PhoneRemote.exe locally.")

def run_flask(host='0.0.0.0', port=5000):
    try:
        from werkzeug.serving import make_server
        log.info("Flask starting on %s:%s", host, port)
        srv = make_server(host, port, app, threaded=True)
        srv.serve_forever()
    except Exception:
        log.exception("Flask failed to start (port %s in use?)", port)

def run_share_hotkey():
    """
    Ctrl+Alt+P on the PC sends whatever is on the clipboard (a web address you just copied)
    straight to the tablet, where it opens — so you can pull a page from the PC to the tablet
    without touching the tablet (#25).
    """
    if not HAS_INPUT or not settings.get("share_hotkey", True):
        return
    try:
        from pynput import keyboard as pynput_kb
        def _send():
            item = share_pc_clipboard()
            if item:
                log.info("Clipboard pushed to devices via hotkey (%s)", item["type"])
        with pynput_kb.GlobalHotKeys({"<ctrl>+<alt>+p": _send}) as h:
            h.join()
    except Exception:
        log.exception("Share hotkey unavailable (continuing without it)")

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
        def on_send_clipboard(i, _):
            item = share_pc_clipboard()
            log.info("Tray: clipboard %s", "sent to devices" if item else "was empty")
        menu = pystray.Menu(
            pystray.MenuItem("Open", on_open),
            pystray.MenuItem("Send clipboard to tablet", on_send_clipboard),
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
    p.add_argument('--check-update', action='store_true', help='Check GitHub for a newer version and exit')
    p.add_argument('--update', action='store_true', help='Download the newest version from GitHub, install it and exit')
    p.add_argument('--update-exe', action='store_true', help='Download the newest PhoneRemote.exe from GitHub and install it, then exit')
    p.add_argument('--list-devices', action='store_true', help='List trusted devices and exit')
    p.add_argument('--forget-device', default=None, metavar='ID', help='Revoke a trusted device by id (or "all")')
    p.add_argument('--send', default=None, metavar='URL_OR_TEXT', help='Send a link or text to connected devices and exit')
    p.add_argument('--send-clipboard', action='store_true', help='Send the PC clipboard to connected devices and exit')
    p.add_argument('--send-file', default=None, metavar='PATH', help='Offer a file to connected devices and exit')
    return p.parse_args(argv)

def run_cli_command(args):
    """Maintenance commands that run and exit (no server).
    Returns True (handled, succeeded), False (handled, FAILED — CLI exits 1, which is
    what GetUpdate.bat checks) or None (nothing to do, start the app normally)."""
    if args.list_devices:
        devs = public_trusted_devices()
        if not devs:
            print("No trusted devices.")
        for d in devs:
            print(f"{d['id']}  {d['name']:<24} last seen: {datetime.datetime.fromtimestamp(d['last_seen']):%Y-%m-%d %H:%M}"
                  if d.get('last_seen') else f"{d['id']}  {d['name']}")
        return True
    if args.forget_device:
        if args.forget_device.lower() == 'all':
            revoke_all_trusted_devices()
            print("All trusted devices removed. Every device will need the PIN again.")
        else:
            ok = revoke_trusted_device(args.forget_device)
            print("Removed." if ok else "No trusted device with that id (use --list-devices).")
        return True
    if args.send:
        kind = "url" if looks_like_url(args.send) else "text"
        item = add_share(kind, args.send, source="pc")
        print("Sent to connected devices:", item["value"] if item else "nothing to send")
        return True
    if args.send_clipboard:
        item = share_pc_clipboard()
        print("Sent clipboard to connected devices." if item else "The PC clipboard is empty.")
        return True
    if args.send_file:
        path = safe_path(args.send_file)
        if not path or not os.path.isfile(path):
            print("File not found (must be inside your home folder):", args.send_file)
            return False
        add_share("file", os.path.relpath(path, home_root()).replace("\\", "/"),
                  name=os.path.basename(path), size=os.path.getsize(path))
        print("Offered to connected devices:", os.path.basename(path))
        return True
    if args.check_update:
        info = check_for_update()
        if not info.get("ok"):
            print("Update check failed:", info.get("error"))
            return False
        print(f"Installed: v{info['current']}   Latest: v{info['latest']}")
        print("Update available! Run: python PhoneRemote.py --update" if info["newer"] else "Already up to date.")
        if info.get("exe_url"):
            print("EXE download:", info["exe_url"])
        if info.get("release_url"):
            print("Releases:", info["release_url"])
        return True
    if args.update:
        ok, msg = apply_update_from_github()
        print(msg)
        if not ok and getattr(sys, 'frozen', False):
            print("Tip: from the EXE use --update-exe (or Settings > Update System > Download EXE).")
        # "Already up to date" is success for scripting purposes (GetUpdate.bat relies on it).
        return True if (ok or "Already up to date" in msg) else False
    if args.update_exe:
        ok, msg, path = download_release_exe()
        print(msg)
        if not ok:
            return False
        ok, msg = install_downloaded_exe(path)
        print(msg)
        return ok
    return None

def keep_displays_awake():
    """While a device is watching, stop Windows powering displays off (#37).

    Virtual displays (VDD) can blank on idle power timeouts mid-session; holding a
    display-required state only while someone is connected avoids that without
    keeping the laptop awake forever. Windows-only; a no-op everywhere else.
    """
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ES_CONTINUOUS, ES_SYSTEM_REQUIRED, ES_DISPLAY_REQUIRED = 0x80000000, 0x00000001, 0x00000002
        kern = ctypes.windll.kernel32
        while True:
            with device_lock:
                watching = len(connected_devices) > 0
            if watching:
                kern.SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED)
            else:
                kern.SetThreadExecutionState(ES_CONTINUOUS)
            time.sleep(15)
    except Exception:
        return

def main():
    global SERVER_IP, SERVER_IPS, SERVER_PORT, PIN
    log.info("Phone Remote v%s starting (admin=%s).", VERSION, _is_admin())
    args = parse_args()
    cli_result = run_cli_command(args)
    if cli_result is not None:
        sys.exit(0 if cli_result else 1)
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

    SERVER_PORT = args.port
    SERVER_IPS = get_all_ips()
    SERVER_IP = SERVER_IPS[0] if SERVER_IPS else '127.0.0.1'
    urls = [f"http://{ip}:{args.port}" for ip in SERVER_IPS]
    log.info("Phone Remote v%s starting. URLs: %s", VERSION, urls)

    already = running_version(args.port)
    if already:
        msg = ("Phone Remote v%s is ALREADY running on port %s. Two copies cannot share "
               "one port, so this copy will not start. Fix: right-click the running "
               "copy's tray icon (near the clock) -> Quit, delete/ignore any extra "
               "PhoneRemote.exe copies so only ONE remains, then start this one (v%s)."
               % (already, args.port, VERSION))
        log.error(msg)
        print(msg)
        _warn_user("Phone Remote is already running", msg)
        return

    threading.Thread(target=monitor_connection, daemon=True).start()
    threading.Thread(target=keep_displays_awake, daemon=True).start()
    threading.Thread(target=run_share_hotkey, daemon=True).start()
    threading.Thread(target=run_mouse_share, daemon=True).start()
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
    root.geometry("440x700")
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
    tk.Label(pf, text="(new devices only)", font=("Arial", 9), bg='#1a1a2e', fg='#666').pack()
    trusted_lbl = tk.Label(pf, text="", font=("Arial", 9, "bold"), bg='#1a1a2e', fg='#00ff88')
    trusted_lbl.pack(pady=(2, 0))
    tk.Label(root, text="✅ Local = auto-connect · No PIN needed", font=("Arial", 10, "bold"), bg='#111', fg='#30d158').pack(pady=(4, 2))
    _fw = firewall_rule_exists()   # why a same-Wi-Fi tablet might be blocked (#36)
    if _fw is True:
        tk.Label(root, text="🛡️ Firewall: allowed — tablets can connect", font=("Arial", 10, "bold"), bg='#111', fg='#30d158').pack(pady=(1, 1))
    elif _fw is False:
        tk.Label(root, text="⚠️ Firewall: NOT allowed — tablets may be blocked!\nRight-click PhoneRemote.exe → Run as administrator → Yes (once)", font=("Arial", 10, "bold"), bg='#111', fg='#ff9f0a').pack(pady=(1, 1))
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
    # QR codes (#33): scan with the tablet camera instead of typing the http address
    # every time the network/IP changes. One per address (max 2) — the label under each
    # QR shows which network's address it is (hotspot vs Wi-Fi router).
    if HAS_QR and urls:
        try:
            import qrcode as _qr
            tk.Label(root, text="📷 Scan with tablet camera — no typing!", font=("Arial", 11, "bold"), bg='#111', fg='#00ff88').pack(pady=(10, 2))
            qrow = tk.Frame(root, bg='#111')
            qrow.pack(pady=2)
            root._qr_imgs = []
            for url in urls[:2]:
                cell = tk.Frame(qrow, bg='#111')
                cell.pack(side='left', padx=12)
                qr = _qr.QRCode(box_size=4, border=2)
                qr.add_data(url)
                qr.make(fit=True)
                buf = io.BytesIO()
                qr.make_image(fill_color="black", back_color="white").save(buf, format='PNG')
                img = tk.PhotoImage(data=buf.getvalue())
                root._qr_imgs.append(img)   # keep a reference or Tk garbage-collects it
                tk.Label(cell, image=img, bg='#111').pack()
                tk.Label(cell, text=url, font=("Arial", 8), bg='#111', fg='#888').pack(pady=(2, 0))
        except Exception:
            log.exception("Tray QR display failed (the addresses above still work)")
    tk.Label(root, text="✅ iPhone  ✅ Android  ✅ iPad  ✅ Tablets  ✅ Any browser", font=("Arial", 9), bg='#111', fg='#666').pack(pady=2)
    sl = tk.Label(root, text="🟢 Starting...", font=("Arial", 9), bg='#111', fg='#30d158')
    sl.pack(pady=2)
    tk.Label(root, text=f"📁 {HISTORY_FILE}", font=("Arial", 7), bg='#111', fg='#333').pack()
    tk.Label(root, text=f"Update: python PhoneRemote.py --update  ·  v{VERSION}", font=("Arial", 8), bg='#111', fg='#444').pack(side='bottom', pady=(2, 0))
    tk.Label(root, text="Close = tray · Right-click tray to quit", font=("Arial", 8), bg='#111', fg='#444').pack(side='bottom', pady=4)

    def us():
        while True:
            time.sleep(3)
            try:
                prune_devices()
                with device_lock:
                    n = len(connected_devices)
                ic = {"internet": "🌐", "local": "📶", "offline": "⏳", "starting": "🔄"}
                nt = len(_trusted_list())
                trusted_lbl.config(text=f"🔑 {nt} trusted device(s) auto-login" if nt else "🔑 No trusted devices yet")
                sl.config(text=f"{ic.get(connection_status,'❓')} {connection_status.upper()} · {settings.get('resolution','480p')} · {n} online · v{VERSION}")
            except Exception:
                break
    threading.Thread(target=us, daemon=True).start()
    root.mainloop()

if __name__ == '__main__':
    try:
        main()
    except SystemExit:
        raise
    except Exception as _exc:   # never die silently in the no-console build (#34)
        _startup_fatal(_exc)
        if not getattr(sys, 'frozen', False):
            raise
        sys.exit(1)
