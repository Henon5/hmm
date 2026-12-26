#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PhoneRemote9 — tablet as a REAL second screen over LAN. No internet, ever.
Single file. Stdlib HTTP server; optional deps: mss+pillow (screen), pynput (input),
pyaudio (loopback audio). Run: python PhoneRemote9.py [--allow-local]

Security defaults (learned from reviewing the first v9 draft):
- Auto-login only from loopback unless --allow-local is passed; PIN otherwise.
- Host header validated (DNS-rebinding defence); strict JSON/query validation (400, never a dropped 500).
- Screen capture runs in ONE thread per (display, quality); handlers only read the latest frame.
  Each capture thread owns its mss handle; threads are validated, capped by real displays, and exit when idle.
- The file browser is jailed to HOME with fully-resolved symlink checks; there is no "open file on PC" endpoint.
"""
import argparse
import hashlib
import hmac
import io
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlparse, parse_qs

VERSION = "9.0.0"
HOME = os.path.realpath(os.path.expanduser("~"))
MAX_BODY = 1_000_000


def app_data_dir():
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA") or os.path.join(HOME, "AppData", "Local")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config")
    return os.path.join(base, "PhoneRemote9")


def default_settings_path():
    return os.environ.get("PHONEREMOTE9_SETTINGS_FILE") or os.path.join(app_data_dir(), "PhoneRemote9_settings.json")


LOG_FILE = os.path.join(app_data_dir(), "PhoneRemote9.log")


def log(m):
    line = f"[{time.strftime('%H:%M:%S')}] {m}"
    print(line, flush=True)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def _atomic_write_json(path, data):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    tmp = path + f".tmp{os.getpid()}-{threading.get_ident()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.flush()
        try:
            os.fsync(f.fileno())
        except Exception:
            pass
    os.replace(tmp, path)


# ================= pure logic (unit-tested) =================
def detect_device(ua, touch, w, h):
    ua = (ua or "").lower()
    if "ipad" in ua:
        return "tablet"
    if "macintosh" in ua and touch and touch >= 5:
        return "tablet"  # iPadOS "desktop site"
    if "android" in ua:
        return "phone" if "mobile" in ua else "tablet"
    if "iphone" in ua or "mobile" in ua:
        return "phone"
    if touch and touch > 1 and min(w or 0, h or 0) >= 700:
        return "tablet"
    return "desktop"


def default_display(device, n):  # tablets become the virtual Display 2; phones mirror PC
    return n if (device == "tablet" and n > 1) else 1


def clamp(v, lo, hi):
    return max(lo, min(hi, v))


def map_point(fx, fy, mon):  # fraction of image -> absolute OS px on that display
    if fx != fx:  # NaN guard
        fx = 0.5
    if fy != fy:
        fy = 0.5
    return (int(round(mon["left"] + clamp(fx, 0, 1) * mon["width"])),
            int(round(mon["top"] + clamp(fy, 0, 1) * mon["height"])))


OPP = {"R": "L", "L": "R", "B": "T", "T": "B"}


class EdgeSharer:  # anti-oscillation mouse teleporter between displays
    def __init__(self, mons, edge_px=8, cooldown=0.4, allowed=None, enabled=False):
        self.edge_px, self.cooldown = edge_px, cooldown
        self.lock = threading.Lock()
        self.last = 0.0
        self.enabled = False
        self.allowed = set()
        self.configure(enabled, allowed)
        self.mons = []
        self.set_monitors(mons)

    def configure(self, enabled, allowed=None):
        """allowed: a side letter ('R'), an iterable of letters, or None (default 'R' when enabled).
        A single letter means that boundary orientation (both crossing directions between
        horizontally/vertically adjacent displays), so the mouse can also come back."""
        with self.lock:
            self.enabled = bool(enabled)
            if not self.enabled:
                self.allowed = set()
            elif isinstance(allowed, str):
                self.allowed = {allowed, OPP[allowed]}
            elif allowed:
                self.allowed = set(allowed)
            else:
                self.allowed = {"R", "L"}

    def set_monitors(self, mons):
        ms = sorted((dict(m) for m in mons), key=lambda m: (m["left"], m["top"]))
        with self.lock:
            self.mons = ms
            self._arm()

    def _arm(self):
        self.armed = {(s, i) for i in range(len(self.mons)) for s in "RLBT"}

    @staticmethod
    def _at(mons, x, y):
        for i, m in enumerate(mons):
            if m["left"] <= x < m["left"] + m["width"] and m["top"] <= y < m["top"] + m["height"]:
                return i
        return None

    @staticmethod
    def _neighbor(mons, mi, side):
        m = mons[mi]
        best = None
        for j, n in enumerate(mons):
            if j == mi:
                continue
            vov = not (n["top"] + n["height"] <= m["top"] or n["top"] >= m["top"] + m["height"])
            hov = not (n["left"] + n["width"] <= m["left"] or n["left"] >= m["left"] + m["width"])
            if side == "R" and vov and n["left"] >= m["left"] + m["width"] - 1:
                c = n["left"]
            elif side == "L" and vov and n["left"] + n["width"] <= m["left"] + 1:
                c = -n["left"]
            elif side == "B" and hov and n["top"] >= m["top"] + m["height"] - 1:
                c = n["top"]
            elif side == "T" and hov and n["top"] + n["height"] <= m["top"] + 1:
                c = -n["top"]
            else:
                continue
            if best is None or c < best[0]:
                best = (c, j)
        return best[1] if best else None

    def update(self, x, y, now=None):
        now = time.time() if now is None else now
        with self.lock:
            if not self.enabled or not self.allowed:
                return None
            if now - self.last < self.cooldown:
                return None
            mons = self.mons  # snapshot: set_monitors swaps the list atomically under the lock
            mi = self._at(mons, x, y)
            if mi is None:
                self._arm()
                return None
            m = mons[mi]
            in_band = False
            for side, cond in (("R", x >= m["left"] + m["width"] - self.edge_px),
                               ("L", x <= m["left"] + self.edge_px - 1),
                               ("B", y >= m["top"] + m["height"] - self.edge_px),
                               ("T", y <= m["top"] + self.edge_px - 1)):
                if not cond:
                    continue
                in_band = True
                if side not in self.allowed or (side, mi) not in self.armed:
                    continue
                nj = self._neighbor(mons, mi, side)
                if nj is None:
                    continue
                n = mons[nj]
                if side in "RL":
                    ny = clamp(n["top"] + (y - m["top"]) / max(1, m["height"]) * n["height"],
                               n["top"], n["top"] + n["height"] - 1)
                    nx = n["left"] + 1 if side == "R" else n["left"] + n["width"] - 2
                else:
                    nx = clamp(n["left"] + (x - m["left"]) / max(1, m["width"]) * n["width"],
                               n["left"], n["left"] + n["width"] - 1)
                    ny = n["top"] + 1 if side == "B" else n["top"] + n["height"] - 2
                self.last = now
                self.armed.discard((side, mi))
                self.armed.discard((OPP[side], nj))
                return (int(nx), int(ny))
            if not in_band:
                self._arm()
            return None


class Auth:
    def __init__(self, pin, allow_local=False, ttl=12 * 3600, trusted=None, lockout=None,
                 on_trusted_change=None, on_lockout_change=None):
        self.pin, self.allow_local, self.ttl = str(pin), bool(allow_local), ttl
        self.sessions, self.trusted, self.rl = {}, {}, {}
        # RLock: change notifications (which persist state) fire while the lock is held.
        self.lock = threading.RLock()
        self.on_trusted_change = on_trusted_change
        self.on_lockout_change = on_lockout_change
        now = time.time()
        if isinstance(trusted, dict):
            for h, v in trusted.items():
                if isinstance(h, str) and isinstance(v, dict):
                    self.trusted[h] = {"created": float(v.get("created", now) or now),
                                       "last": float(v.get("last", now) or now)}
        if isinstance(lockout, dict):
            for ip, v in lockout.items():
                if isinstance(ip, str) and isinstance(v, dict):
                    until = float(v.get("until", 0) or 0)
                    if until > now or int(v.get("f", 0) or 0) > 0:
                        self.rl[ip] = {"f": int(v.get("f", 0) or 0), "until": until}

    @staticmethod
    def is_private(ip):
        try:
            return ipaddress.ip_address((ip or "").split("%")[0]).is_private
        except ValueError:
            return False

    @staticmethod
    def is_loopback(ip):
        try:
            return ipaddress.ip_address((ip or "").split("%")[0]).is_loopback
        except ValueError:
            return False

    def _notify_trusted(self):
        if self.on_trusted_change:
            try:
                self.on_trusted_change({h: dict(v) for h, v in self.trusted.items()})
            except Exception:
                log("trusted-device persist failed:\n" + traceback.format_exc())

    def _notify_lockout(self):
        if self.on_lockout_change:
            try:
                self.on_lockout_change({ip: dict(v) for ip, v in self.rl.items()})
            except Exception:
                log("pin-lockout persist failed:\n" + traceback.format_exc())

    def pin_attempt(self, ip, pin, now=None):
        now = time.time() if now is None else now
        with self.lock:
            r = self.rl.get(ip)
            if r and now < r["until"]:
                return False, "locked"
            if hmac.compare_digest(str(pin), self.pin):
                if self.rl.pop(ip, None) is not None:
                    changed = True
                else:
                    changed = False
                if changed:
                    self._notify_lockout()
                return True, ""
            r = self.rl.setdefault(ip, {"f": 0, "until": 0.0})
            r["f"] += 1
            if r["f"] >= 5:
                r["until"] = now + 60
                r["f"] = 0
                self._notify_lockout()
                return False, "locked"
            self._notify_lockout()
            return False, "bad"

    def issue(self, ip, ua="", touch=0, w=0, h=0, key=None, nd=1, now=None):
        now = time.time() if now is None else now
        tok = secrets.token_hex(32)
        dev = detect_device(ua, touch, w, h)
        with self.lock:
            if len(self.sessions) > 256:  # opportunistically purge expired sessions
                for t in [t for t, s in self.sessions.items() if now - s["created"] > self.ttl]:
                    del self.sessions[t]
            self.sessions[tok] = {"ip": ip, "device": dev,
                                  "view": "tablet" if dev == "tablet" else "phone",
                                  "display": default_display(dev, nd), "quality": "720p", "fps": 24,
                                  "created": now, "last": now}
            if key:
                hh = hashlib.sha256(key.encode()).hexdigest()
                self.trusted[hh] = {"created": now, "last": now}
                self._notify_trusted()
        return tok

    def verify(self, tok, now=None):
        if not tok:
            return None
        now = time.time() if now is None else now
        with self.lock:
            s = self.sessions.get(tok)
            if not s:
                return None
            if now - s["created"] > self.ttl:
                del self.sessions[tok]
                return None
            s["last"] = now
            return dict(s)

    def check_device(self, key):
        if not key:
            return False
        with self.lock:
            h = hashlib.sha256(key.encode()).hexdigest()
            if h in self.trusted:
                self.trusted[h]["last"] = time.time()
                self._notify_trusted()
                return True
            return False

    def revoke_trusted(self, h):
        with self.lock:
            existed = self.trusted.pop(h, None) is not None
            if existed:
                self._notify_trusted()
            return existed

    def revoke_all_trusted(self):
        with self.lock:
            n = len(self.trusted)
            self.trusted.clear()
            if n:
                self._notify_trusted()
            return n

    def trusted_list(self):
        with self.lock:
            return [{"hash": h, "created": v["created"], "last": v["last"]}
                    for h, v in sorted(self.trusted.items(), key=lambda kv: kv[1]["created"])]


# ================= settings =================
def _normalize_settings(s):
    if not isinstance(s, dict):
        s = {}
    pin = str(s.get("pin", ""))
    generated = False
    if not re.fullmatch(r"[0-9]{6}", pin):
        s["pin"] = f"{secrets.randbelow(1000000):06d}"
        generated = True
    s["allow_local"] = s.get("allow_local") is True
    sm = s.get("shared_mouse")
    if not isinstance(sm, dict):
        sm = {}
    sm["enabled"] = sm.get("enabled") is True
    if sm.get("edge") not in ("right", "left", "top", "bottom"):
        sm["edge"] = "right"
    s["shared_mouse"] = sm
    ah = s.get("allowed_hosts")
    s["allowed_hosts"] = [str(x).lower() for x in ah if isinstance(x, str)] if isinstance(ah, list) else []
    if not isinstance(s.get("trusted_devices"), dict):
        s["trusted_devices"] = {}
    if not isinstance(s.get("pin_lockout"), dict):
        s["pin_lockout"] = {}
    return s, generated


def load_settings(path=None):
    path = path or default_settings_path()
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            raw = {}
    except Exception:
        raw = {}
    s, generated = _normalize_settings(raw)
    if generated:  # persist a freshly minted PIN immediately so it survives restart
        try:
            _atomic_write_json(path, s)
        except Exception:
            pass
    return s


def save_settings(s, path=None):
    path = path or default_settings_path()
    _atomic_write_json(path, s)
    return True


# ================= screen capture (shared, thread-owned) =================
QUAL = {"480p": (480, 55), "720p": (720, 65), "768p": (768, 70), "1080p": (1080, 80)}
_FALLBACK_MON = [{"left": 0, "top": 0, "width": 1920, "height": 1080}]


def _real_monitors():
    try:
        import mss
        with mss.mss() as sct:
            mons = [dict(m) for m in sct.monitors[1:]]
        return mons or []
    except Exception as e:
        log(f"mss unavailable ({e}) — pip install mss pillow")
        return []


def _real_grab(mon, h, jq, handle):
    """Capture one JPEG. `handle` is an mss instance OWNED by the calling thread."""
    if handle is None:
        import mss
        handle = mss.mss()
    from PIL import Image
    shot = handle.grab(mon)
    img = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
    if img.height > h:
        img = img.resize((max(1, int(img.width * h / img.height)), h), Image.BILINEAR)
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=jq)
    return buf.getvalue(), handle


class CaptureEngine:
    """ONE capture thread per (display, quality). HTTP handlers NEVER capture;
    they only read the latest atomically-swapped frame (seq, ts, jpeg bytes).
    N devices watching the same display+quality = ONE capture (multi-device sharing).
    Threads validate their key, are joined by viewers, and exit when idle."""

    def __init__(self, monitors=None, grab_once=None, idle_timeout=15.0):
        self.cond = threading.Condition()
        self._fixed_monitors = monitors is not None
        if monitors:
            self.monitors = [dict(m) for m in monitors]
            self.ok = True
        else:
            mons = _real_monitors()
            self.monitors = mons or [dict(m) for m in _FALLBACK_MON]
            self.ok = bool(mons)
        self.frames = {}    # (disp, quality) -> (seq, ts, jpeg bytes)
        self.threads = {}   # key -> {"thread", "stop", "viewers", "last_release"}
        self._grab_once = grab_once or _real_grab
        self.idle_timeout = idle_timeout

    def monitors_snapshot(self):
        with self.cond:
            return [dict(m) for m in self.monitors]

    def monitor_at(self, n):
        with self.cond:
            mons = list(self.monitors)
        return dict(mons[max(0, min(int(n) - 1, len(mons) - 1))])

    def _validate(self, disp, quality):
        if isinstance(disp, bool) or not isinstance(disp, int):
            raise ValueError("display must be an integer")
        if quality not in QUAL:
            raise ValueError("unknown quality")
        with self.cond:
            n = len(self.monitors)
        if not 1 <= disp <= n:
            raise ValueError(f"display out of range 1..{n}")
        return (disp, quality)

    def acquire(self, disp, quality):
        key = self._validate(disp, quality)
        with self.cond:
            ent = self.threads.get(key)
            if ent is None:
                stop = threading.Event()
                ent = {"stop": stop, "viewers": 1, "last_release": time.time(),
                       "thread": threading.Thread(target=self._loop, args=(key, stop),
                                                  daemon=True, name=f"capture-{key[0]}-{key[1]}")}
                self.threads[key] = ent
                ent["thread"].start()
            else:
                ent["viewers"] += 1
                ent["last_release"] = time.time()
        return key

    def release(self, key):
        with self.cond:
            ent = self.threads.get(key)
            if ent:
                ent["viewers"] = max(0, ent["viewers"] - 1)
                ent["last_release"] = time.time()

    def latest(self, key):
        with self.cond:
            return self.frames.get(key)

    def wait_new(self, key, after_seq=-1, timeout=0.0):
        """Wait until a frame with seq > after_seq exists; return it or None on timeout."""
        deadline = time.time() + max(0.0, timeout)
        with self.cond:
            while True:
                f = self.frames.get(key)
                if f and f[0] > after_seq:
                    return f
                rem = deadline - time.time()
                if rem <= 0:
                    return None
                self.cond.wait(rem)

    def thread_count(self):
        with self.cond:
            return len(self.threads)

    def rescan(self):
        if not self._fixed_monitors:
            mons = _real_monitors()
            if mons:
                with self.cond:
                    self.monitors = mons
                    self.frames = {}  # never serve a frame from the pre-rescan topology
                    self.ok = True
                    self.cond.notify_all()
                log("displays: " + ", ".join(
                    f"D{i + 1}={m['width']}x{m['height']}@({m['left']},{m['top']})"
                    for i, m in enumerate(mons)))
        else:
            with self.cond:
                self.frames = {}
                self.cond.notify_all()
        return self.monitors_snapshot()

    def stop_all(self):
        with self.cond:
            ents = list(self.threads.values())
        for ent in ents:
            ent["stop"].set()
        for ent in ents:
            ent["thread"].join(timeout=2)

    def _loop(self, key, stop):
        disp, quality = key
        h, jq = QUAL[quality]
        handle, misses, seq = None, 0, 0
        try:
            while not stop.is_set():
                with self.cond:
                    ent = self.threads.get(key)
                    gone = disp > len(self.monitors)
                    idle = (ent is not None and ent["viewers"] == 0
                            and time.time() - ent["last_release"] > self.idle_timeout)
                if ent is None or gone or idle:
                    break
                mon = self.monitor_at(disp)
                try:
                    data, handle = self._grab_once(mon, h, jq, handle)
                    seq += 1
                    with self.cond:
                        self.frames[key] = (seq, time.time(), data)
                        self.cond.notify_all()
                    misses = 0
                except Exception as e:
                    misses += 1
                    if handle is not None:  # handle may be poisoned; recreate next round
                        try:
                            handle.close()
                        except Exception:
                            pass
                        handle = None
                    with self.cond:
                        self.frames.pop(key, None)  # NEVER serve stale/partial frames
                        self.cond.notify_all()
                    if misses == 1:
                        log(f"capture failed on display {disp}: {e} — clearing frame")
                    if misses % 10 == 0:
                        self.rescan()  # display topology changed?
                    stop.wait(0.5)
                    continue
                stop.wait(1.0 / 24.0)
        finally:
            if handle is not None:
                try:
                    handle.close()
                except Exception:
                    pass
            with self.cond:
                ent = self.threads.get(key)
                if ent is not None and ent["stop"] is stop:
                    del self.threads[key]
                self.frames.pop(key, None)
                self.cond.notify_all()


# ================= audio (WASAPI loopback, optional, fan-out) =================
class AudioDevice:
    """Lazy-opened WASAPI loopback reader. Reopens after device changes/failures."""

    def __init__(self):
        self.ok = False
        self.pa = None
        self.stream = None
        self.rate, self.ch = 44100, 2
        self._lock = threading.Lock()
        self._next_try = 0.0

    def ensure_open(self):
        if self.stream is not None:
            self.ok = True
            return True
        if time.time() < self._next_try:
            return False
        with self._lock:
            if self.stream is not None:
                self.ok = True
                return True
            try:
                import pyaudio
                if self.pa is None:
                    self.pa = pyaudio.PyAudio()
                lb = self.pa.get_default_wasapi_loopback()
                self.rate = int(lb["defaultSampleRate"])
                self.ch = int(lb["maxInputChannels"]) or 2
                self.stream = self.pa.open(format=pyaudio.paInt16, channels=self.ch, rate=self.rate,
                                           input=True, input_device_index=lb["index"],
                                           frames_per_buffer=1024)
                self.ok = True
                self._next_try = 0.0
                log(f"audio loopback: {self.rate} Hz, {self.ch} ch")
                return True
            except Exception as e:
                self.ok = False
                self._next_try = time.time() + 5
                log(f"audio unavailable ({e}) — pip install pyaudio; enable 'Stereo Mix' or use WASAPI loopback")
                return False

    def read_chunk(self):  # one chunk of raw PCM int16, or None
        if not self.ensure_open():
            return None
        try:
            return self.stream.read(1024, exception_on_overflow=False)
        except Exception:
            try:
                self.stream.close()
            except Exception:
                pass
            self.stream = None
            self.ok = False
            return None

    def close(self):
        try:
            if self.stream is not None:
                self.stream.close()
        except Exception:
            pass
        self.stream = None
        self.ok = False


class _Subscription:
    def __init__(self, broadcaster, last):
        self.b, self.last = broadcaster, last

    def next_chunk(self, timeout=2.0):
        b = self.b
        deadline = time.time() + timeout
        with b.cond:
            while True:
                for seq, data in b.chunks:
                    if seq > self.last:
                        self.last = seq
                        return data
                if b.stop.is_set():
                    return None
                rem = deadline - time.time()
                if rem <= 0:
                    return None
                b.cond.wait(rem)


class ChunkBroadcaster:
    """ONE reader thread on the audio device; every subscriber gets every chunk."""

    def __init__(self, read_chunk, max_chunks=96):
        self._read = read_chunk
        self.max = max_chunks
        self.cond = threading.Condition()
        self.chunks = []  # [(seq, bytes)] ring, oldest dropped
        self.seq = 0
        self.thread = None
        self.stop = threading.Event()

    def start(self):
        if self.thread is not None and self.thread.is_alive():
            return
        self.stop.clear()
        self.thread = threading.Thread(target=self._loop, daemon=True, name="audio-fanout")
        self.thread.start()

    def _loop(self):
        while not self.stop.is_set():
            try:
                chunk = self._read()
            except Exception:
                chunk = None
            if chunk:
                with self.cond:
                    self.seq += 1
                    self.chunks.append((self.seq, chunk))
                    del self.chunks[:-self.max]
                    self.cond.notify_all()
            else:
                self.stop.wait(0.02)

    def subscribe(self):
        with self.cond:
            sub = _Subscription(self, self.seq)  # live edge: only chunks from now on
        self.start()
        return sub

    def close(self):
        self.stop.set()
        with self.cond:
            self.cond.notify_all()


# ================= input =================
MODS = {"ctrl", "control", "alt", "shift", "win", "cmd", "meta"}
KEYMAP = {"ctrl": "ctrl", "control": "ctrl", "alt": "alt", "shift": "shift", "win": "cmd", "cmd": "cmd", "meta": "cmd",
          "enter": "enter", "return": "enter", "tab": "tab", "esc": "esc", "escape": "esc", "backspace": "backspace",
          "delete": "delete", "del": "delete", "space": "space", "up": "up", "down": "down", "left": "left",
          "right": "right", "home": "home", "end": "end", "pageup": "page_up", "pagedown": "page_down",
          "insert": "insert", "playpause": "media_play_pause", "nexttrack": "media_next_track",
          "prevtrack": "media_previous_track", "volumemute": "media_volume_mute",
          "volumeup": "media_volume_up", "volumedown": "media_volume_down"}


class Input:
    def __init__(self):
        self.ok = False
        self.lock = threading.RLock()  # serializes whole gestures (move+click, combos, typing)
        try:
            from pynput.mouse import Controller as MC, Button
            from pynput.keyboard import Controller as KC, Key
            self.mouse, self.kb, self.Button, self.Key = MC(), KC(), Button, Key
            self.ok = True
        except Exception as e:
            log(f"input driver missing ({e}) — pip install pynput (run as normal user is fine)")

    def _key(self, name):
        n = KEYMAP.get(str(name).lower())
        if n is None and re.fullmatch(r"f([1-9]|1[0-2])", str(name).lower()):
            n = str(name).lower()
        return getattr(self.Key, n, None) if n else None

    def position(self):
        return self.mouse.position if self.ok else (0, 0)

    def move(self, x, y):
        with self.lock:
            self.mouse.position = (int(x), int(y))

    def move_rel(self, dx, dy, speed=1.6):
        with self.lock:
            x, y = self.mouse.position
            self.mouse.position = (int(x + dx * speed), int(y + dy * speed))

    def click(self, b="left", n=1):
        with self.lock:
            self.mouse.click(self.Button.left if b == "left" else self.Button.right, n)

    def scroll(self, dy):
        with self.lock:
            self.mouse.scroll(0, int(dy))

    def combo(self, keys):
        with self.lock:
            mods, others = [], []
            for k in keys:
                (mods if str(k).lower() in MODS else others).append(str(k).lower())
            modkeys = [m for m in (self._key(k) for k in mods) if m]
            unknown = [k for k in mods if self._key(k) is None]
            if unknown:
                raise ValueError(f"unknown modifier(s): {','.join(unknown)}")
            for m in modkeys:
                self.kb.press(m)
            try:
                for o in others:
                    ko = self._key(o)
                    if ko is not None:
                        self.kb.press(ko)
                        self.kb.release(ko)
                    elif len(o) == 1:
                        self.kb.press(o)
                        self.kb.release(o)
                    else:
                        raise ValueError(f"unknown key: {o}")
            finally:
                for m in reversed(modkeys):
                    self.kb.release(m)

    def type_text(self, text):
        with self.lock:
            for ch in str(text)[:4000]:
                if ch == "\n":
                    self.kb.press(self.Key.enter)
                    self.kb.release(self.Key.enter)
                else:
                    self.kb.type(ch)


# ================= file system (home-dir jailed, fully resolved) =================
def safe_path(p):
    if not isinstance(p, str):
        return None
    rel = unquote(p).replace("\\", "/").lstrip("/")
    root = os.path.realpath(HOME)
    target = os.path.realpath(os.path.join(root, rel)) if rel else root
    return target if (target == root or target.startswith(root + os.sep)) else None


def list_dir(p):
    p = safe_path(p)
    if not p or not os.path.isdir(p):
        return None
    out = []
    try:
        for name in sorted(os.listdir(p)):
            fp = os.path.join(p, name)
            try:
                out.append({"name": name, "dir": os.path.isdir(fp),
                            "size": 0 if os.path.isdir(fp) else os.path.getsize(fp)})
            except OSError:
                pass
    except OSError:
        return None
    return out


def _download_header(path):
    base = os.path.basename(path)
    ascii_name = re.sub(r"[^A-Za-z0-9._-]", "_", base) or "file"
    return f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{quote(base, safe="")}'


# ================= app state =================
EDGE_BY_NAME = {"right": "R", "left": "L", "top": "T", "bottom": "B"}


class State:
    def __init__(self, settings_file=None, allow_local=None, settings=None, grab_once=None,
                 monitors=None, input_obj=None, audio_obj=None, idle_timeout=15.0):
        global LOG_FILE
        self.settings_file = settings_file or default_settings_path()
        self._save_lock = threading.RLock()
        if settings is None:
            self.settings = load_settings(self.settings_file)
        else:
            self.settings, _ = _normalize_settings(settings)
        if allow_local is not None:
            self.settings["allow_local"] = bool(allow_local)
        LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(self.settings_file)), "PhoneRemote9.log")
        self.auth = Auth(self.settings["pin"], allow_local=self.settings["allow_local"],
                         trusted=self.settings.get("trusted_devices"),
                         lockout=self.settings.get("pin_lockout"),
                         on_trusted_change=self._on_trusted, on_lockout_change=self._on_lockout)
        self.capture = CaptureEngine(monitors=monitors, grab_once=grab_once, idle_timeout=idle_timeout)
        self.input = input_obj if input_obj is not None else Input()
        self.audio = audio_obj if audio_obj is not None else AudioDevice()
        self.broadcaster = ChunkBroadcaster(self.audio.read_chunk)
        sm = self.settings["shared_mouse"]
        self.sharer = EdgeSharer(self.capture.monitors_snapshot(),
                                 allowed=EDGE_BY_NAME.get(sm["edge"], "R") if sm["enabled"] else None,
                                 enabled=sm["enabled"])
        self.bind_host = "0.0.0.0"
        self.local_names = set()

    def save(self):
        with self._save_lock:
            # Snapshot without the auth lock: save() runs inside auth callbacks (auth lock
            # held) and from handlers holding _save_lock — one lock order only, please.
            self.settings["trusted_devices"] = {h: dict(v) for h, v in list(self.auth.trusted.items())}
            try:
                save_settings(self.settings, self.settings_file)
                return True
            except Exception:
                log("settings save failed:\n" + traceback.format_exc())
                return False

    def _on_trusted(self, trusted):
        self.settings["trusted_devices"] = trusted
        self.save()

    def _on_lockout(self, rl):
        self.settings["pin_lockout"] = rl
        self.save()

    def rescan(self):
        mons = self.capture.rescan()
        self.sharer.set_monitors(mons)
        return mons

    def allowed_host_names(self):
        names = {"127.0.0.1", "localhost", "::1"}
        names |= {n.lower() for n in self.local_names}
        names |= {h.lower() for h in self.settings.get("allowed_hosts", [])}
        if self.bind_host not in ("0.0.0.0", ""):
            names.add(self.bind_host.lower())
        return names

    def close(self):
        try:
            self.capture.stop_all()
        finally:
            self.broadcaster.close()
            close = getattr(self.audio, "close", None)
            if close:
                close()


def pub(s):
    return {k: s[k] for k in ("device", "view", "display", "quality", "fps")}


# ================= HTTP =================
class H(BaseHTTPRequestHandler):
    server_version = "PhoneRemote/" + VERSION

    def log_message(self, *a):
        pass

    @property
    def S(self):
        return self.server.state

    def _ip(self):
        return self.client_address[0]

    def _send(self, code, body=b"", ctype="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _json(self, o, code=200, extra=None):
        self._send(code, json.dumps(o), "application/json", extra)

    def _err(self, code, msg):
        self._json({"ok": False, "error": msg}, code)

    def _cookies(self):
        out = {}
        for p in self.headers.get("Cookie", "").split(";"):
            if "=" in p:
                k, v = p.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def _tok(self, q):
        return q.get("token", [""])[0] or self.headers.get("X-Token", "")

    def _sess(self, q):
        return self.S.auth.verify(self._tok(q))

    def _host_ok(self):
        host = self.headers.get("Host", "")
        if not host:
            return Auth.is_loopback(self._ip())
        if host.startswith("["):
            name = host[1:].split("]")[0]
        else:
            name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        return name.strip().lower() in self.S.allowed_host_names()

    def _body(self):
        """Return (dict, None) or (None, (code, msg)) — never raises, never returns a non-dict."""
        raw = self.headers.get("Content-Length")
        if raw is None:
            return {}, None
        try:
            n = int(raw)
        except ValueError:
            return None, (400, "invalid Content-Length")
        if n < 0:
            return None, (400, "invalid Content-Length")
        if n > MAX_BODY:
            return None, (413, "request body too large")
        try:
            obj = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return None, (400, "invalid JSON body")
        if not isinstance(obj, dict):
            return None, (400, "JSON body must be an object")
        return obj, None

    def _int_query(self, q, name, default, lo, hi):
        raw = q.get(name, [None])[0]
        if raw is None:
            return default, None
        try:
            v = int(raw)
        except (TypeError, ValueError):
            return None, f"invalid {name}"
        if not lo <= v <= hi:
            return None, f"{name} out of range"
        return v, None

    @staticmethod
    def _int_field(body, name, default, lo, hi):
        v = body.get(name, default)
        if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
            return None
        return v

    @staticmethod
    def _num_field(body, name, default=0.5):
        v = body.get(name, default)
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            return None
        f = float(v)
        return f if math.isfinite(f) else None

    def _mon_list(self):
        return [{"index": i + 1, **m, "primary": i == 0} for i, m in enumerate(self.S.capture.monitors_snapshot())]

    # ---------- GET ----------
    def do_GET(self):
        try:
            self._get()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            log("GET failed:\n" + traceback.format_exc())
            try:
                self._err(500, "internal error")
            except Exception:
                pass

    def _get(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        p = u.path
        if not self._host_ok():
            return self._err(403, "bad Host header")
        if p == "/":
            return self._send(200, PAGE.replace("__VERSION__", VERSION))
        if p == "/api/ping":
            return self._json({"ok": True, "version": VERSION})
        if p == "/api/whoami":
            return self._whoami(q)
        s = self._sess(q)
        if p.startswith("/api/") or p in ("/stream", "/audio"):
            if not s:
                return self._err(401, "unauthorized")
        if p == "/api/info":
            return self._json({"ok": True, "session": pub(s), "displays": self._mon_list(),
                               "input_ok": self.S.input.ok, "screen_ok": self.S.capture.ok,
                               "audio_ok": bool(getattr(self.S.audio, "ok", False)),
                               "shared_mouse": self.S.settings.get("shared_mouse"), "version": VERSION})
        if p == "/api/mouse":
            x, y = self.S.input.position() if self.S.input.ok else (0, 0)
            return self._json({"ok": True, "x": x, "y": y, "displays": self._mon_list()})
        if p == "/api/screen":  # single frame fallback
            dv, err = self._display_quality(q, s)
            if err:
                return self._err(400, err)
            key = self.S.capture.acquire(*dv)
            try:
                f = self.S.capture.wait_new(key, -1, timeout=2.0)
            finally:
                self.S.capture.release(key)
            if f is None:
                return self._send(503, "screen unavailable — pip install mss pillow", "text/plain")
            return self._send(200, f[2], "image/jpeg")
        if p == "/stream":  # MJPEG: one connection, server pushes the latest shared frames
            return self._stream(q, s)
        if p == "/audio":  # raw PCM int16 fan-out; client plays via Web Audio
            return self._audio_stream(q)
        if p == "/api/files":  # list a folder inside home only
            entries = list_dir(q.get("path", [""])[0])
            if entries is None:
                return self._err(403, "forbidden or not a folder")
            return self._json({"ok": True, "path": q.get("path", [""])[0], "entries": entries})
        if p == "/api/file":  # download a file to the tablet
            fp = safe_path(q.get("path", [""])[0])
            if not fp or not os.path.isfile(fp):
                return self._err(404, "not found")
            size = os.path.getsize(fp)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", _download_header(fp))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            try:
                with open(fp, "rb") as fh:
                    while True:
                        b = fh.read(65536)
                        if not b:
                            break
                        self.wfile.write(b)
            except Exception:
                pass
            return
        if p == "/api/trusted":
            return self._json({"ok": True, "devices": self.S.auth.trusted_list()})
        return self._err(404, "not found")

    def _display_quality(self, q, s):
        """Validate display/quality; explicit requests are exact, session default clamps after unplug."""
        n = len(self.S.capture.monitors_snapshot())
        dv, err = self._int_query(q, "display", s["display"], 1, 9999)
        if err:
            return None, err
        if "display" in q and dv > n:
            return None, "display out of range"
        if dv > n:
            dv = n
        qq = q.get("quality", [s["quality"]])[0]
        if qq not in QUAL:
            return None, "unknown quality"
        return (dv, qq), None

    def _stream(self, q, s):
        dv, err = self._display_quality(q, s)
        if err:
            return self._err(400, err)
        fps, err = self._int_query(q, "fps", s.get("fps", 24), 5, 30)
        if err:
            return self._err(400, err)
        tok = self._tok(q)
        key = self.S.capture.acquire(*dv)
        self.send_response(200)
        self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        last_seq, last_check, idle_since = -1, 0.0, time.time()
        try:
            while True:
                now = time.time()
                if now - last_check > 2:  # sessions expire even on long-lived streams
                    last_check = now
                    if not self.S.auth.verify(tok):
                        break
                f = self.S.capture.wait_new(key, last_seq, timeout=1.0)
                if f is None:
                    if time.time() - idle_since > 10:
                        break
                    continue
                idle_since = time.time()
                last_seq = f[0]
                self.wfile.write(b"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: "
                                 + str(len(f[2])).encode() + b"\r\n\r\n" + f[2] + b"\r\n")
                self.wfile.flush()
        except Exception:
            pass
        finally:
            self.S.capture.release(key)
        return

    def _audio_stream(self, q):
        ensure = getattr(self.S.audio, "ensure_open", None)
        if ensure is not None and not ensure():
            return self._send(503, "audio unavailable — pip install pyaudio", "text/plain")
        tok = self._tok(q)
        sub = self.S.broadcaster.subscribe()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Audio-Rate", str(getattr(self.S.audio, "rate", 44100)))
        self.send_header("X-Audio-Ch", str(getattr(self.S.audio, "ch", 2)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        last_check = 0.0
        try:
            while True:
                now = time.time()
                if now - last_check > 2:
                    last_check = now
                    if not self.S.auth.verify(tok):
                        break
                chunk = sub.next_chunk(timeout=1.0)
                if chunk:
                    self.wfile.write(chunk)
                    self.wfile.flush()
        except Exception:
            pass
        return

    def _whoami(self, q):
        ip = self._ip()
        ua = self.headers.get("User-Agent", "")
        touch, e1 = self._int_query(q, "touch", 0, 0, 100)
        w, e2 = self._int_query(q, "w", 0, 0, 20000)
        h, e3 = self._int_query(q, "h", 0, 0, 20000)
        if e1 or e2 or e3:
            return self._err(400, "invalid whoami parameters")
        tok = self._tok(q)
        s = self.S.auth.verify(tok)
        nd = len(self.S.capture.monitors_snapshot())
        if not s and (Auth.is_loopback(ip) or (self.S.auth.allow_local and Auth.is_private(ip))):
            tok = self.S.auth.issue(ip, ua, touch, w, h, nd=nd)
            s = self.S.auth.verify(tok)
            log(f"connected ({'loopback' if Auth.is_loopback(ip) else 'LAN'} auto): {ip} -> "
                f"{s['device']} view, display {s['display']}")
        if not s:
            dk = self._cookies().get("pcr_device")
            if dk and self.S.auth.check_device(dk):
                tok = self.S.auth.issue(ip, ua, touch, w, h, nd=nd)
                s = self.S.auth.verify(tok)
                log(f"connected (trusted device): {ip} -> {s['device']} view, display {s['display']}")
        if s:
            return self._json({"ok": True, "token": tok, "session": pub(s), "displays": self._mon_list(),
                               "input_ok": self.S.input.ok, "screen_ok": self.S.capture.ok,
                               "audio_ok": bool(getattr(self.S.audio, "ok", False)),
                               "shared_mouse": self.S.settings.get("shared_mouse")})
        return self._json({"ok": False, "need_pin": True})

    # ---------- POST ----------
    def do_POST(self):
        try:
            self._post()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            log("POST failed:\n" + traceback.format_exc())
            try:
                self._err(500, "internal error")
            except Exception:
                pass

    def _post(self):
        if not self._host_ok():
            return self._err(403, "bad Host header")
        u = urlparse(self.path)
        q = parse_qs(u.query)
        p = u.path
        body, err = self._body()
        if err:
            return self._err(err[0], err[1])
        if p == "/api/pin":
            return self._pin(body)
        s = self._sess(q)
        if not s:
            return self._err(401, "unauthorized")
        if p == "/api/input":
            return self._input(s, body)
        if p == "/api/setopt":
            return self._setopt(q, s, body)
        if p == "/api/setshared":
            return self._setshared(body)
        if p == "/api/rescan":
            self.S.rescan()
            return self._json({"ok": True, "displays": self._mon_list()})
        if p == "/api/trusted/revoke":
            hh = body.get("hash")
            if not isinstance(hh, str) or not re.fullmatch(r"[0-9a-f]{64}", hh or ""):
                return self._err(400, "invalid device hash")
            return self._json({"ok": self.S.auth.revoke_trusted(hh)})
        if p == "/api/trusted/revoke_all":
            return self._json({"ok": True, "revoked": self.S.auth.revoke_all_trusted()})
        return self._err(404, "not found")

    def _pin(self, body):
        pin = body.get("pin")
        if not isinstance(pin, str):
            return self._err(400, "Field 'pin' must be a string")
        touch = self._int_field(body, "touch", 0, 0, 100)
        w = self._int_field(body, "w", 0, 0, 20000)
        h = self._int_field(body, "h", 0, 0, 20000)
        if touch is None or w is None or h is None:
            return self._err(400, "invalid device parameters")
        ip = self._ip()
        ok, why = self.S.auth.pin_attempt(ip, pin)
        if not ok:
            return self._err(429 if why == "locked" else 403, why)
        dk = secrets.token_hex(32) if body.get("remember") is True else None
        tok = self.S.auth.issue(ip, self.headers.get("User-Agent", ""), touch, w, h, key=dk,
                                nd=len(self.S.capture.monitors_snapshot()))
        extra = {"Set-Cookie": f"pcr_device={dk}; HttpOnly; Path=/; Max-Age=31536000; SameSite=Lax"} if dk else {}
        s = self.S.auth.verify(tok)
        log(f"connected (PIN): {ip} -> {s['device']} view, display {s['display']}")
        return self._json({"ok": True, "token": tok, "session": pub(s)}, extra=extra)

    def _setopt(self, q, s, body):
        st = self.S
        with st.auth.lock:
            sess = st.auth.sessions.get(self._tok(q))
            if sess is None:
                return self._err(401, "unauthorized")
            if "view" in body:
                if body["view"] not in ("phone", "tablet"):
                    return self._err(400, "invalid view")
                sess["view"] = body["view"]
            if "display" in body:
                dv = body["display"]
                if isinstance(dv, bool) or not isinstance(dv, int) or not 1 <= dv <= len(st.capture.monitors_snapshot()):
                    return self._err(400, "invalid display")
                sess["display"] = dv
            if "quality" in body:
                if body["quality"] not in QUAL:
                    return self._err(400, "invalid quality")
                sess["quality"] = body["quality"]
            if "fps" in body:
                fv = body["fps"]
                if isinstance(fv, bool) or not isinstance(fv, int) or not 5 <= fv <= 30:
                    return self._err(400, "invalid fps")
                sess["fps"] = fv
            return self._json({"ok": True, "session": pub(sess)})

    def _setshared(self, body):
        enabled = body.get("enabled")
        if enabled is not None and not isinstance(enabled, bool):
            return self._err(400, "Field 'enabled' must be a boolean")
        edge = body.get("edge")
        if edge is not None and edge not in EDGE_BY_NAME:
            return self._err(400, "invalid edge")
        with self.S._save_lock:
            sm = self.S.settings.setdefault("shared_mouse", {"enabled": False, "edge": "right"})
            if enabled is not None:
                sm["enabled"] = enabled
            if edge is not None:
                sm["edge"] = edge
            self.S.save()
        self.S.sharer.configure(sm["enabled"], EDGE_BY_NAME.get(sm["edge"], "R"))
        return self._json({"ok": True, "shared_mouse": dict(sm)})

    def _input(self, s, body):
        if not self.S.input.ok:
            return self._err(503, "input driver missing")
        t = body.get("type")
        INP = self.S.input
        lock = getattr(INP, "lock", None) or threading.RLock()
        try:
            if t == "mouse":
                act = body.get("action")
                if act == "move_rel":
                    dx = self._num_field(body, "dx", 0)
                    dy = self._num_field(body, "dy", 0)
                    if dx is None or dy is None:
                        return self._err(400, "invalid dx/dy")
                    with lock:
                        INP.move_rel(dx, dy)
                    return self._json({"ok": True})
                if act not in ("move", "click", "rclick", "dclick", "scroll"):
                    return self._err(400, "unknown mouse action")
                fx = self._num_field(body, "x")
                fy = self._num_field(body, "y")
                if fx is None or fy is None:
                    return self._err(400, "invalid x/y")
                mon = self.S.capture.monitor_at(s["display"])
                x, y = map_point(fx, fy, mon)
                scroll_dy = 0
                if act == "scroll":
                    scroll_dy = self._int_field(body, "dy", 0, -1000, 1000)
                    if scroll_dy is None:
                        return self._err(400, "invalid dy")
                with lock:  # move+click+edge-teleport are ONE gesture: no interleaving clients
                    INP.move(x, y)
                    if act == "click":
                        INP.click("left", 1)
                    elif act == "rclick":
                        INP.click("right", 1)
                    elif act == "dclick":
                        INP.click("left", 2)
                    elif act == "scroll":
                        INP.scroll(scroll_dy)
                    jump = self.S.sharer.update(x, y)
                    if jump:
                        INP.move(*jump)
                if act != "move":
                    log(f"[{s['ip']}] {act} @({x},{y}) display {s['display']}")
                return self._json({"ok": True})
            if t == "key":
                keys = body.get("keys")
                if (not isinstance(keys, list) or not 1 <= len(keys) <= 16
                        or any(not isinstance(k, str) or not 1 <= len(k) <= 32 for k in keys)):
                    return self._err(400, "Field 'keys' must be a list of 1..16 strings")
                INP.combo(keys)  # raises ValueError on unknown keys -> 400 below
                log(f"[{s['ip']}] key combo x{len(keys)}")
                return self._json({"ok": True})
            if t == "type":
                txt = body.get("text", "")
                if not isinstance(txt, str) or len(txt) > 4000:
                    return self._err(400, "Field 'text' must be a string of at most 4000 characters")
                INP.type_text(txt)
                log(f"[{s['ip']}] typed {len(txt)} chars")
                return self._json({"ok": True})
            return self._err(400, "unknown input type")
        except ValueError as e:
            return self._err(400, str(e))
        except Exception:
            log("input failed:\n" + traceback.format_exc())
            return self._err(500, "input failed")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, state):
        self.state = state
        super().__init__(addr, H)


def _local_names(bind_host):
    names = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            names.add(info[4][0])
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        names.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    if bind_host not in ("0.0.0.0", ""):
        names.add(bind_host)
    return {str(n).lower() for n in names}


def make_server(host, port, state):
    state.bind_host = host
    state.local_names = _local_names(host)
    return Server((host, port), state)


PAGE = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>PhoneRemote9 — second screen</title>
<style>
body{margin:0;font-family:-apple-system,system-ui,sans-serif;background:#111;color:#eee}
header{padding:10px 14px;background:#1c1c1e;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
button,select,input{font-size:16px;padding:10px 12px;border-radius:10px;border:0;background:#2c2c2e;color:#eee}
button{background:#0a84ff;color:#fff}button.g{background:#30d158}button.r{background:#ff453a}button.gr{background:#48484a}
#login{max-width:360px;margin:12vh auto;padding:20px;text-align:center}
#pinI{width:9em;text-align:center;font-size:28px;letter-spacing:.3em;background:#2c2c2e;color:#fff}
#app{display:none}
#screenWrap{position:relative;background:#000}
#sImg{width:100%;max-height:62vh;object-fit:contain;display:block;touch-action:none}
.row{display:flex;gap:8px;flex-wrap:wrap;padding:10px 14px;align-items:center}
#fileList{padding:0 14px 20px}
.frow{display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid #2c2c2e}
.mut{color:#999;font-size:13px}
</style></head><body>
<div id="login">
<h2>📺 PhoneRemote9</h2><p>Enter the 6-digit PIN shown on the PC</p>
<input id="pinI" inputmode="numeric" maxlength="6" autocomplete="off" aria-label="PIN">
<p><label><input type="checkbox" id="trustMe"> Remember this device (trusted devices persist across restarts)</label></p>
<button id="pinB">Connect</button><p id="pinE" style="color:#ff453a;display:none"></p>
</div>
<div id="app">
<header>
<span id="ttl">📺 second screen</span>
<select id="dispSel" aria-label="Display"></select>
<select id="qualSel" aria-label="Quality"><option>480p</option><option selected>720p</option><option>768p</option><option>1080p</option></select>
<select id="fpsSel" aria-label="Fps"><option>12</option><option>24</option><option>30</option></select>
<button id="audioBtn" class="gr">🔊 Sound: off</button>
<button id="rescanBtn" class="gr">⟳ Displays</button>
</header>
<div id="screenWrap"><img id="sImg" alt="PC screen" draggable="false"></div>
<div class="row"><span id="st" class="mut">tap = click · drag = move · long-press = right-click · wheel/ctrl+wheel = scroll</span></div>
<div class="row">
<textarea id="txt" rows="2" style="flex:1" placeholder="Type here, then Send (or just use your keyboard)"></textarea>
<button id="sendBtn">Send ➤</button>
</div>
<div class="row" id="keyRow"></div>
<div class="row">
<label><input type="checkbox" id="shareChk"> Shared mouse (jump to next display at edge)</label>
<select id="shareEdge"><option>right</option><option>left</option><option>top</option><option>bottom</option></select>
</div>
<div class="row">
<input id="pathIn" style="flex:1" placeholder="Folder on the PC (blank = home)">
<button id="browseBtn" class="gr">Browse</button>
</div>
<div id="fileList"></div>
</div>
<script>
let authToken=sessionStorage.getItem('pr9_token')||'';
let sess=null,lastItems=[];
const $=id=>document.getElementById(id);
function esc(s){const d=document.createElement('div');d.textContent=(s==null?'':String(s));return d.innerHTML.replace(/"/g,'&quot;').replace(/'/g,'&#39;')}
function hdr(extra){const h=Object.assign({},extra||{});if(authToken)h['X-Token']=authToken;return h}
async function jget(u){const r=await fetch(u,{headers:hdr()});return r.json()}
async function jpost(u,b){const r=await fetch(u,{method:'POST',headers:hdr({'Content-Type':'application/json'}),body:JSON.stringify(b)});if(r.status===401){sessionStorage.removeItem('pr9_token');authToken='';showLogin()}return r.json()}
function devInfo(){return {touch:navigator.maxTouchPoints||0,w:screen.width||0,h:screen.height||0}}
function showLogin(){$('app').style.display='none';$('login').style.display='block'}
async function whoami(){
  const d=devInfo();const u='/api/whoami?touch='+d.touch+'&w='+d.w+'&h='+d.h;
  try{const r=await jget(u);if(r.ok){authToken=r.token;sessionStorage.setItem('pr9_token',authToken);enter(r);return}}catch(e){}
  showLogin();
}
async function chkPin(){
  const pin=$('pinI').value.trim();
  const r=await jpost('/api/pin',Object.assign({pin:pin,remember:$('trustMe').checked},devInfo()));
  if(r.ok){authToken=r.token;sessionStorage.setItem('pr9_token',authToken);enter(r)}
  else{const e=$('pinE');e.innerText='❌ '+(r.error||'Wrong PIN');e.style.display='block';$('pinI').value=''}
}
$('pinB').onclick=chkPin;
$('pinI').addEventListener('keydown',e=>{if(e.key==='Enter')chkPin()});
function streamUrl(){
  const q=new URLSearchParams({token:authToken,display:$('dispSel').value||sess.display,quality:$('qualSel').value,fps:$('fpsSel').value});
  return '/stream?'+q;
}
function restartStream(){$('sImg').src=streamUrl()}
async function enter(info){
  sess=info.session||sess;
  $('login').style.display='none';$('app').style.display='block';
  const full=await jget('/api/info').catch(()=>info);
  const displays=full.displays||info.displays||[];
  $('dispSel').innerHTML=displays.map(m=>'<option value="'+m.index+'">Display '+m.index+(m.primary?' ★':'')+'</option>').join('');
  $('dispSel').value=String((full.session||sess).display);
  $('qualSel').value=(full.session||sess).quality; $('fpsSel').value=String((full.session||sess).fps);
  const sm=full.shared_mouse||info.shared_mouse||{enabled:false,edge:'right'};
  $('shareChk').checked=!!sm.enabled; $('shareEdge').value=sm.edge||'right';
  restartStream(); browseFiles('');
  $('st').innerText='Connected — '+displays.length+' display(s)';
}
async function setOpt(k,v){const r=await jpost('/api/setopt',{[k]:v});if(r.session)sess=r.session}
$('dispSel').onchange=e=>{setOpt('display',+e.target.value).then(restartStream)};
$('qualSel').onchange=e=>{setOpt('quality',e.target.value).then(restartStream)};
$('fpsSel').onchange=e=>{setOpt('fps',+e.target.value).then(restartStream)};
$('rescanBtn').onclick=async()=>{$('st').innerText='Rescanning…';await jpost('/api/rescan',{});enter({session:sess,displays:await jget('/api/info').then(d=>d.displays).catch(()=>[])})};
$('shareChk').onchange=e=>jpost('/api/setshared',{enabled:e.target.checked,edge:$('shareEdge').value});
$('shareEdge').onchange=e=>jpost('/api/setshared',{enabled:$('shareChk').checked,edge:e.target.value});
function imgFrac(el,cx,cy){
  const r=el.getBoundingClientRect(),natW=el.naturalWidth||r.width,natH=el.naturalHeight||r.height;
  const sc=Math.min(r.width/natW,r.height/natH),dw=natW*sc,dh=natH*sc;
  const x=(cx-r.left-(r.width-dw)/2)/sc/natW,y=(cy-r.top-(r.height-dh)/2)/sc/natH;
  return {x:Math.max(0,Math.min(1,x)),y:Math.max(0,Math.min(1,y))};  // fractions 0..1 (server map_point)
}
function sendInput(o){return jpost('/api/input',o).catch(()=>{})}
(function bindTouch(){
  const img=$('sImg');let sx=0,sy=0,st=0,lp=null,moved=false,lastSend=0;
  img.addEventListener('pointerdown',e=>{img.setPointerCapture(e.pointerId);sx=e.clientX;sy=e.clientY;st=Date.now();moved=false;
    lp=setTimeout(()=>{if(!moved){const f=imgFrac(img,sx,sy);sendInput({type:'mouse',action:'rclick',x:f.x,y:f.y});$('st').innerText='Right-click'}},600)});
  img.addEventListener('pointermove',e=>{
    if(Math.abs(e.clientX-sx)+Math.abs(e.clientY-sy)>12)moved=true;
    clearTimeout(lp);
    const now=Date.now();if(moved&&now-lastSend>50){lastSend=now;const f=imgFrac(img,e.clientX,e.clientY);sendInput({type:'mouse',action:'move',x:f.x,y:f.y})}
  });
  img.addEventListener('pointerup',e=>{clearTimeout(lp);
    if(!moved&&Date.now()-st<400){const f=imgFrac(img,e.clientX,e.clientY);sendInput({type:'mouse',action:'click',x:f.x,y:f.y});$('st').innerText='Clicked'}
  });
  img.addEventListener('dblclick',e=>{const f=imgFrac(img,e.clientX,e.clientY);sendInput({type:'mouse',action:'dclick',x:f.x,y:f.y})});
  img.addEventListener('wheel',e=>{e.preventDefault();const f=imgFrac(img,e.clientX,e.clientY);
    sendInput({type:'mouse',action:'scroll',x:f.x,y:f.y,dy:e.deltaY<0?3:-3})},{passive:false});
})();
const KEYS={Enter:'enter',Backspace:'backspace',Tab:'tab',Escape:'esc',ArrowUp:'up',ArrowDown:'down',ArrowLeft:'left',ArrowRight:'right',Delete:'delete',Home:'home',End:'end',PageUp:'pageup',PageDown:'pgdn'};
const COMBOS=[['Ctrl+C',['ctrl','c']],['Ctrl+V',['ctrl','v']],['Alt+Tab',['alt','tab']],['Win+D',['win','d']],['TaskMgr',['ctrl','shift','esc']]];
$('keyRow').innerHTML=Object.keys(KEYS).map(k=>'<button class="gr" data-k="'+esc(KEYS[k])+'">'+esc(k)+'</button>').join('')
  + COMBOS.map(c=>'<button class="gr" data-c="'+esc(c[1].join('+'))+'">'+esc(c[0])+'</button>').join('');
$('keyRow').addEventListener('click',e=>{
  const b=e.target.closest('button');if(!b)return;
  if(b.dataset.k)sendInput({type:'key',keys:[b.dataset.k]});
  if(b.dataset.c)sendInput({type:'key',keys:b.dataset.c.split('+')});
});
let hwBuf='',hwT=null;
function hwFlush(){if(!hwBuf)return;const t=hwBuf;hwBuf='';sendInput({type:'type',text:t})}
document.addEventListener('keydown',e=>{
  if($('app').style.display==='none')return;
  const tag=(e.target.tagName||'').toLowerCase();if(tag==='textarea'||tag==='input'||tag==='select')return;
  if((e.ctrlKey||e.altKey||e.metaKey)&&e.key.length===1){
    e.preventDefault();hwFlush();const ks=[];
    if(e.ctrlKey)ks.push('ctrl');if(e.altKey)ks.push('alt');if(e.metaKey)ks.push('win');if(e.shiftKey)ks.push('shift');
    ks.push(e.key.toLowerCase());sendInput({type:'key',keys:ks});return;
  }
  if(KEYS[e.key]){e.preventDefault();hwFlush();sendInput({type:'key',keys:[KEYS[e.key]]});return}
  if(e.key.length===1&&!e.ctrlKey&&!e.altKey&&!e.metaKey){e.preventDefault();hwBuf+=e.key;clearTimeout(hwT);hwT=setTimeout(hwFlush,120)}
});
$('sendBtn').onclick=()=>{const v=$('txt').value;if(!v)return;sendInput({type:'type',text:v}).then(()=>{$('txt').value='';$('st').innerText='Sent!'})};
$('sImg').onerror=()=>setTimeout(()=>{if(authToken)restartStream()},1500);
// ---- audio: fetch raw PCM and play it through a ScriptProcessor ----
let actx=null,proc=null,aborter=null,playQ=[];
function pumpAudio(ev){
  const out=ev.outputBuffer,left=out.getChannelData(0),right=out.numberOfChannels>1?out.getChannelData(1):left;
  let li=0,ri=0;
  while(li<left.length&&playQ.length){
    const c=playQ[0]; // [L,R] Float32Arrays of equal length
    left[li]=c[0][ri];right[li]=c[1][ri];
    li++;ri++;if(ri>=c[0].length){playQ.shift();ri=0}
  }
  for(;li<left.length;li++){left[li]=0;right[li]=0}
}
async function toggleAudio(on){
  if(on){
    actx=new (window.AudioContext||window.webkitAudioContext)();
    proc=actx.createScriptProcessor(2048,2,2);proc.onaudioprocess=pumpAudio;proc.connect(actx.destination);
    aborter=new AbortController();
    const r=await fetch('/audio',{headers:hdr(),signal:aborter.signal});
    if(!r.ok)throw new Error('audio '+r.status);
    const rate=+r.headers.get('X-Audio-Rate')||44100;
    const reader=r.body.getReader();let leftover=new Uint8Array(0);
    while(true){
      const {done,value}=await reader.read();if(done)break;
      const buf=new Uint8Array(leftover.length+value.length);buf.set(leftover);buf.set(value,leftover.length);
      const n=Math.floor(buf.length/2)*2;leftover=buf.slice(n);
      const ints=new Int16Array(buf.slice(0,n).buffer);
      const ch=+r.headers.get('X-Audio-Ch')||2;
      const frames=[];const L=new Float32Array(Math.floor(ints.length/ch)),R=new Float32Array(L.length);
      for(let i=0;i<L.length;i++){L[i]=ints[i*ch]/32768;R[i]=ints[i*ch+(ch>1?1:0)]/32768}
      if(actx.sampleRate!==rate){/* ScriptProcessor resamples poorly; still playable */ }
      playQ.push([L,R]);
      if(playQ.length>120)playQ.splice(0,playQ.length-120);
    }
  }else{
    if(aborter)aborter.abort();if(proc)proc.disconnect();if(actx)actx.close();
    actx=proc=aborter=null;playQ=[];
  }
}
$('audioBtn').onclick=async()=>{
  const on=$('audioBtn').textContent.indexOf('off')>=0;
  try{await toggleAudio(on);$('audioBtn').textContent=on?'🔊 Sound: on':'🔊 Sound: off'}
  catch(e){$('st').innerText='Audio unavailable ('+e.message+')'}
};
// ---- files (event delegation: names never enter inline handlers) ----
async function browseFiles(path){
  $('fileList').innerHTML='<p class="mut">Loading…</p>';
  const d=await jget('/api/files?path='+encodeURIComponent(path||'')).catch(()=>({ok:false}));
  if(!d.ok){$('fileList').innerHTML='<p style="color:#ff453a">Not allowed / not found</p>';return}
  lastItems=d.entries||[];
  $('pathIn').value=path||'';
  let h='<p class="mut">📁 /'+esc(d.path||'')+'</p>';
  if(d.path)h+='<div class="frow"><span>⬆️ parent</span><button class="gr" data-act="go" data-i="-1">Up</button></div>';
  h+=lastItems.map((f,i)=>'<div class="frow"><span>'+(f.dir?'📁 ':'📄 ')+esc(f.name)+'</span>'
    +(f.dir?'<button class="gr" data-act="go" data-i="'+i+'">Open</button>'
           :'<a href="/api/file?token='+authToken+'&path='+encodeURIComponent((d.path?d.path+'/':'')+f.name)+'" download><button>Save</button></a>')
    +'</div>').join('');
  $('fileList').innerHTML=h||'<p class="mut">Empty folder</p>';
}
$('fileList').addEventListener('click',e=>{
  const b=e.target.closest('button[data-act="go"]');if(!b)return;
  const i=+b.dataset.i,cur=$('pathIn').value;
  if(i<0)browseFiles(cur.split('/').slice(0,-1).join('/'));
  else browseFiles((cur?cur+'/':'')+lastItems[i].name);
});
$('browseBtn').onclick=()=>browseFiles($('pathIn').value);
whoami();
</script></body></html>"""


def main(argv=None):
    p = argparse.ArgumentParser(description="PhoneRemote9 — tablet as a second screen over LAN")
    p.add_argument("--host", default="0.0.0.0", help="bind address (default 0.0.0.0)")
    p.add_argument("--port", type=int, default=5000, help="port (default 5000)")
    p.add_argument("--pin", default=None, help="override the 6-digit PIN (saved)")
    p.add_argument("--allow-local", action="store_true",
                   help="auto-connect private-LAN devices without PIN (loopback always auto-connects)")
    p.add_argument("--settings", default=None, help="settings file path")
    args = p.parse_args(argv)
    st = State(settings_file=args.settings, allow_local=True if args.allow_local else None)
    if args.pin:
        if not re.fullmatch(r"[0-9]{6}", args.pin):
            p.error("--pin must be exactly 6 digits")
        st.settings["pin"] = args.pin
        st.auth.pin = args.pin
        st.save()
    server = make_server(args.host, args.port, st)
    port = server.server_address[1]
    urls = sorted(st.local_names - {"127.0.0.1", "::1", "localhost"}) or ["127.0.0.1"]
    log(f"PhoneRemote9 v{VERSION} listening on port {port}")
    for u in urls:
        log(f"  http://{u}:{port}   PIN: {st.settings['pin']}")
    log(f"  settings: {st.settings_file}  (allow_local={st.settings['allow_local']})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        st.close()


if __name__ == "__main__":
    main()
