"""Tests for PhoneRemote9 (the stdlib second-screen app in PhoneRemote9.py).

No display/audio/input hardware is touched: capture, input and audio are faked.
Run: python -m pytest tests/test_phone_remote9.py -q
"""
import http.client
import itertools
import json
import os
import socket
import sys
import threading
import time

import pytest

os.environ.setdefault("PHONEREMOTE9_SETTINGS_FILE",
                      os.path.join(os.path.dirname(__file__), "_pr9_test_settings.json"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import PhoneRemote9 as pr9

MONS = [{"left": 0, "top": 0, "width": 1920, "height": 1080},
        {"left": 1920, "top": 0, "width": 1280, "height": 720}]


class FakeMouse:
    def __init__(self):
        self.position = (0, 0)


class FakeInput:
    ok = True

    def __init__(self):
        self.lock = threading.RLock()
        self.calls = []
        self.mouse = FakeMouse()

    def move(self, x, y):
        self.calls.append(("move", x, y))
        self.mouse.position = (x, y)

    def move_rel(self, dx, dy, speed=1.6):
        self.calls.append(("move_rel", dx, dy))

    def click(self, b="left", n=1):
        self.calls.append(("click", b, n))

    def scroll(self, dy):
        self.calls.append(("scroll", dy))

    def combo(self, keys):
        self.calls.append(("combo", list(keys)))
        if "boguskey" in keys:
            raise ValueError("unknown key: boguskey")

    def type_text(self, text):
        self.calls.append(("type", text))

    def position(self):
        return self.mouse.position


class FakeAudio:
    ok = False
    rate, ch = 48000, 2

    def ensure_open(self):
        return False

    def read_chunk(self):
        return None

    def close(self):
        pass


def make_state(tmp_path, **kw):
    counter = itertools.count(1)

    def grab(mon, h, jq, handle=None):
        return b"JPEG" + next(counter).to_bytes(4, "big"), handle

    inp = kw.pop("input_obj", FakeInput())
    st = pr9.State(settings_file=str(tmp_path / "settings.json"), grab_once=grab,
                   monitors=[dict(m) for m in MONS], input_obj=inp,
                   audio_obj=kw.pop("audio_obj", FakeAudio()), idle_timeout=0.3, **kw)
    return st, inp


@pytest.fixture()
def srv(tmp_path):
    st, inp = make_state(tmp_path)
    server = pr9.make_server("127.0.0.1", 0, st)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield server.server_address[1], st, inp
    server.shutdown()
    server.server_close()
    t.join(timeout=2)
    st.close()


def req(port, method, path, body=None, headers=None, raw=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs = dict(headers or {})
    data = raw
    if body is not None:
        data = json.dumps(body)
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=data, headers=hdrs)
    r = conn.getresponse()
    data = r.read()
    conn.close()
    try:
        parsed = json.loads(data)
    except Exception:
        parsed = None
    return r.status, parsed, data


def token_of(port):
    status, d, _ = req(port, "GET", "/api/whoami?touch=5&w=800&h=1200")
    assert status == 200 and d["ok"] and d["token"]
    return d["token"]


# ---------------------------------------------------------------- pure logic
def test_detect_device_matrix():
    assert pr9.detect_device("Mozilla iPad", 5, 800, 1200) == "tablet"
    assert pr9.detect_device("Macintosh; Intel Mac OS X", 5, 0, 0) == "tablet"
    assert pr9.detect_device("Android Mobile Safari", 5, 400, 800) == "phone"
    assert pr9.detect_device("Android Safari", 5, 800, 1200) == "tablet"
    assert pr9.detect_device("iPhone Safari", 5, 400, 800) == "phone"
    assert pr9.detect_device("Windows NT Chrome", 0, 1920, 1080) == "desktop"


def test_default_display_tablet_gets_last():
    assert pr9.default_display("tablet", 2) == 2
    assert pr9.default_display("tablet", 1) == 1
    assert pr9.default_display("phone", 2) == 1


def test_map_point_clamps_and_handles_negative_monitors():
    mon = {"left": -1920, "top": 0, "width": 1920, "height": 1080}
    assert pr9.map_point(0.5, 0.5, mon) == (-960, 540)
    assert pr9.map_point(2, -1, mon) == (0, 0)          # clamped into the display
    assert pr9.map_point(float("nan"), 0.5, mon)[0] == -960


def test_edge_sharer_disabled_never_teleports():
    mons = [{"left": 0, "top": 0, "width": 1000, "height": 500},
            {"left": 1000, "top": 0, "width": 1000, "height": 500}]
    sh = pr9.EdgeSharer(mons, enabled=False, allowed="R")
    assert sh.update(999, 250, now=100.0) is None
    sh.configure(False)
    assert sh.update(999, 250, now=200.0) is None


def test_edge_sharer_right_edge_and_anti_oscillation():
    mons = [{"left": 0, "top": 0, "width": 1000, "height": 500},
            {"left": 1000, "top": 0, "width": 1000, "height": 500}]
    sh = pr9.EdgeSharer(mons, enabled=True, allowed="R")
    jump = sh.update(995, 250, now=1000.0)
    assert jump is not None and jump[0] == 1001 and 0 <= jump[1] < 500
    # Immediately driving back across the entry edge must NOT bounce (cooldown + disarmed).
    assert sh.update(jump[0], jump[1], now=1000.1) is None
    # Move into the interior (re-arms), then back to the shared edge after the cooldown: returns.
    assert sh.update(1200, 250, now=1001.0) is None
    back = sh.update(1003, 250, now=1001.2)
    assert back is not None and back[0] == 998


def test_auth_pin_lockout_window():
    a = pr9.Auth("123456")
    for _ in range(4):
        assert a.pin_attempt("1.2.3.4", "000000", now=1000.0) == (False, "bad")
    assert a.pin_attempt("1.2.3.4", "000000", now=1000.0) == (False, "locked")
    # Even the right PIN is refused during lockout; it works again after 60s.
    assert a.pin_attempt("1.2.3.4", "123456", now=1030.0) == (False, "locked")
    assert a.pin_attempt("1.2.3.4", "123456", now=1061.0) == (True, "")


def test_trusted_device_persists_across_restarts(tmp_path):
    key = "ab" * 32
    st1, _ = make_state(tmp_path)
    st1.auth.issue("127.0.0.1", key=key, nd=2)
    st1.close()
    st2, _ = make_state(tmp_path)
    assert st2.auth.check_device(key) is True
    h = list(st2.auth.trusted)[0]
    assert st2.auth.revoke_trusted(h) is True
    st2.close()
    st3, _ = make_state(tmp_path)
    assert st3.auth.check_device(key) is False
    st3.close()


def test_generated_pin_is_persisted(tmp_path):
    st, _ = make_state(tmp_path)
    st.close()
    saved = json.loads((tmp_path / "settings.json").read_text(encoding="utf-8"))
    assert saved["pin"] == st.settings["pin"]
    st2, _ = make_state(tmp_path)
    assert st2.settings["pin"] == st.settings["pin"]
    st2.close()


def test_settings_shape_is_normalized(tmp_path):
    p = tmp_path / "settings.json"
    p.write_text(json.dumps({"pin": "abc", "allow_local": "false",
                             "shared_mouse": "junk", "allowed_hosts": "nope"}), encoding="utf-8")
    st = pr9.State(settings_file=str(p), monitors=MONS,
                   grab_once=lambda mon, h, q, handle=None: (b"JPEG", handle),
                   input_obj=FakeInput(), audio_obj=FakeAudio())
    assert st.settings["allow_local"] is False          # string "false" must not become True
    assert st.settings["shared_mouse"] == {"enabled": False, "edge": "right"}
    assert len(st.settings["pin"]) == 6 and st.settings["pin"].isdigit()
    st.close()


def test_safe_path_traversal_and_types(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(pr9, "HOME", str(home))
    assert pr9.safe_path("") == os.path.realpath(str(home))
    assert pr9.safe_path("../outside") is None
    assert pr9.safe_path("a/../../outside") is None
    assert pr9.safe_path(123) is None
    assert pr9.safe_path(["x"]) is None
    assert pr9.safe_path("/etc/passwd") == os.path.join(os.path.realpath(str(home)), "etc", "passwd")


def test_safe_path_symlink_escape_and_inside(tmp_path, monkeypatch):
    home = tmp_path / "home"
    outside = tmp_path / "outside"
    docs = home / "docs"
    docs.mkdir(parents=True)
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")
    (docs / "a.txt").write_text("hi", encoding="utf-8")
    try:
        (home / "link").symlink_to(outside, target_is_directory=True)
        (home / "alias").symlink_to(docs, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not available/permitted on this platform")
    monkeypatch.setattr(pr9, "HOME", str(home))
    assert pr9.safe_path("link/secret.txt") is None
    assert pr9.safe_path("link") is None
    assert pr9.list_dir("link") is None
    p = pr9.safe_path("alias/a.txt")
    assert p is not None and os.path.isfile(p)


def test_capture_engine_validation_frames_and_idle_exit():
    counter = itertools.count(1)

    def grab(mon, h, jq, handle=None):
        return b"JPEG" + next(counter).to_bytes(4, "big"), handle

    eng = pr9.CaptureEngine(monitors=MONS, grab_once=grab, idle_timeout=0.3)
    for bad in [(3, "720p"), (0, "720p"), (True, "720p"), ("1", "720p"), (1, "4k")]:
        with pytest.raises(ValueError):
            eng.acquire(*bad)
    key = eng.acquire(1, "720p")
    f1 = eng.wait_new(key, -1, timeout=2.0)
    assert f1 is not None and f1[2].startswith(b"JPEG")
    f2 = eng.wait_new(key, f1[0], timeout=2.0)
    assert f2 is not None and f2[0] > f1[0]
    eng.release(key)
    deadline = time.time() + 3
    while eng.thread_count() and time.time() < deadline:
        time.sleep(0.05)
    assert eng.thread_count() == 0  # idle capture thread exited on its own
    eng.stop_all()


def test_chunk_broadcaster_fans_out_to_all_subscribers():
    chunks = [b"aa", b"bb", b"cc"]
    gate = threading.Event()  # hold the source silent until both subscribers exist

    def source():
        if not gate.is_set():
            return None
        return chunks.pop(0) if chunks else None

    b = pr9.ChunkBroadcaster(source)
    s1, s2 = b.subscribe(), b.subscribe()
    gate.set()
    got1 = [s1.next_chunk(timeout=2.0) for _ in range(3)]
    got2 = [s2.next_chunk(timeout=2.0) for _ in range(3)]
    assert got1 == [b"aa", b"bb", b"cc"]
    assert got2 == got1  # same chunks, not split between clients
    b.close()


# ---------------------------------------------------------------- HTTP layer
def test_http_ping_whoami_info_flow(srv):
    port, st, _ = srv
    status, d, _ = req(port, "GET", "/api/ping")
    assert status == 200 and d["version"] == pr9.VERSION
    # Loopback auto-login is on even though LAN auto-login defaults off.
    assert st.auth.allow_local is False
    tok = token_of(port)
    status, d, _ = req(port, "GET", "/api/info", headers={"X-Token": tok})
    assert status == 200 and len(d["displays"]) == 2 and d["session"]["device"] == "tablet"
    status, d, _ = req(port, "GET", "/api/info")
    assert status == 401


def test_http_bad_host_is_403(srv):
    port, _, _ = srv
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(b"GET /api/ping HTTP/1.0\r\nHost: evil.example\r\n\r\n")
        resp = sock.recv(4096).decode("latin-1")
    assert "403" in resp.splitlines()[0]


def test_http_malformed_requests_are_400(srv):
    port, _, _ = srv
    tok = token_of(port)
    h = {"X-Token": tok}
    # Malformed JSON and non-object JSON on the PIN route.
    assert req(port, "POST", "/api/pin", raw="{not json", headers={"Content-Type": "application/json"})[0] == 400
    assert req(port, "POST", "/api/pin", raw="[1,2]", headers={"Content-Type": "application/json"})[0] == 400
    # PIN with wrong JSON type.
    assert req(port, "POST", "/api/pin", body={"pin": 123456})[0] == 400
    # Bad query params must be 400s, not dropped connections.
    assert req(port, "GET", "/api/screen?display=abc", headers=h)[0] == 400
    assert req(port, "GET", "/api/screen?display=99", headers=h)[0] == 400
    assert req(port, "GET", "/api/screen?quality=4k", headers=h)[0] == 400
    assert req(port, "GET", "/api/whoami?touch=abc")[0] == 400


def test_http_input_click_combo_and_errors(srv):
    port, _, inp = srv
    h = {"X-Token": token_of(port)}
    # Tablet session sits on Display 2 (1920..3200 x 0..720); coords are fractions 0..1.
    status, d, _ = req(port, "POST", "/api/input", headers=h,
                       body={"type": "mouse", "action": "click", "x": 0.5, "y": 0.25})
    assert status == 200 and d["ok"]
    assert ("move", 2560, 180) in inp.calls and ("click", "left", 1) in inp.calls
    # Unknown mouse action / input type: 400, not a fake success.
    assert req(port, "POST", "/api/input", headers=h,
               body={"type": "mouse", "action": "explode", "x": 1, "y": 1})[0] == 400
    assert req(port, "POST", "/api/input", headers=h, body={"type": "telepathy"})[0] == 400
    # Valid combo works; unknown key name is a 400.
    assert req(port, "POST", "/api/input", headers=h,
               body={"type": "key", "keys": ["ctrl", "c"]})[0] == 200
    assert req(port, "POST", "/api/input", headers=h,
               body={"type": "key", "keys": ["boguskey"]})[0] == 400
    # Wrong-typed fields are 400s.
    assert req(port, "POST", "/api/input", headers=h,
               body={"type": "type", "text": ["hello"]})[0] == 400
    assert req(port, "POST", "/api/input", headers=h,
               body={"type": "mouse", "action": "click", "x": [50], "y": 25})[0] == 400


def test_http_setopt_validation(srv):
    port, _, _ = srv
    h = {"X-Token": token_of(port)}
    assert req(port, "POST", "/api/setopt", headers=h, body={"display": "2"})[0] == 400
    assert req(port, "POST", "/api/setopt", headers=h, body={"display": True})[0] == 400
    assert req(port, "POST", "/api/setopt", headers=h, body={"display": 99})[0] == 400
    assert req(port, "POST", "/api/setopt", headers=h, body={"quality": "4k"})[0] == 400
    assert req(port, "POST", "/api/setopt", headers=h, body={"fps": 999})[0] == 400
    status, d, _ = req(port, "POST", "/api/setopt", headers=h, body={"display": 2})
    assert status == 200 and d["session"]["display"] == 2


def test_http_screen_frame_and_rescan(srv):
    port, _, _ = srv
    h = {"X-Token": token_of(port)}
    status, _, data = req(port, "GET", "/api/screen?display=1&quality=720p", headers=h)
    assert status == 200 and data.startswith(b"JPEG")
    status, d, _ = req(port, "POST", "/api/rescan", headers=h, body={})
    assert status == 200 and len(d["displays"]) == 2


def test_http_pin_wrong_then_correct(srv):
    port, st, _ = srv
    wrong = "999999" if st.settings["pin"] != "999999" else "111111"
    assert req(port, "POST", "/api/pin", body={"pin": wrong})[0] == 403
    status, d, _ = req(port, "POST", "/api/pin", body={"pin": st.settings["pin"]})
    assert status == 200 and d["ok"] and d["token"]


def test_http_files_browse_download_and_traversal(srv, tmp_path, monkeypatch):
    port, _, _ = srv
    home = tmp_path / "home"
    (home / "docs").mkdir(parents=True)
    (home / "docs" / "a.txt").write_text("hello", encoding="utf-8")
    monkeypatch.setattr(pr9, "HOME", str(home))
    h = {"X-Token": token_of(port)}
    status, d, _ = req(port, "GET", "/api/files?path=docs", headers=h)
    assert status == 200 and d["entries"][0]["name"] == "a.txt"
    assert req(port, "GET", "/api/files?path=../", headers=h)[0] == 403
    status, _, data = req(port, "GET", "/api/file?path=docs/a.txt", headers=h)
    assert status == 200 and data == b"hello"
    assert req(port, "GET", "/api/file?path=../../etc/passwd", headers=h)[0] == 404


def test_http_no_files_open_endpoint(srv):
    # Deliberately NOT implemented: a LAN client must never launch programs on the PC.
    port, _, _ = srv
    h = {"X-Token": token_of(port)}
    assert req(port, "POST", "/api/files/open", headers=h, body={"path": "x"})[0] == 404


def test_http_shared_mouse_toggle_roundtrip(srv):
    port, st, _ = srv
    h = {"X-Token": token_of(port)}
    status, d, _ = req(port, "POST", "/api/setshared", headers=h, body={"enabled": True, "edge": "right"})
    assert status == 200 and d["shared_mouse"]["enabled"] is True
    assert st.sharer.enabled is True and st.sharer.allowed == {"R", "L"}
    status, d, _ = req(port, "POST", "/api/setshared", headers=h, body={"enabled": False})
    assert status == 200 and st.sharer.enabled is False and st.sharer.allowed == set()
    assert req(port, "POST", "/api/setshared", headers=h, body={"enabled": "yes"})[0] == 400
    assert req(port, "POST", "/api/setshared", headers=h, body={"edge": "diagonal"})[0] == 400
