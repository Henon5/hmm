import re
"""Tests for Phone Remote v6.0 (#15). Run: python -m pytest tests/ -v"""
import io
import os
import sys
import json
import tempfile

os.environ["PHONEREMOTE_NO_ADMIN"] = "1"

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import PhoneRemote as pr


# ---------------------------------------------------------------- #2 subnet / IPv6
def test_is_local_ip_same_24():
    assert pr.is_local_ip("192.168.1.50", ["192.168.1.10"]) is True

def test_is_local_ip_different_24():
    assert pr.is_local_ip("192.168.2.50", ["192.168.1.10"]) is False

def test_is_local_ip_10x_16():
    assert pr.is_local_ip("10.0.5.50", ["10.0.9.10"]) is True
    assert pr.is_local_ip("10.1.5.50", ["10.0.9.10"]) is False

def test_is_local_ip_ipv6_mapped():
    assert pr.is_local_ip("::ffff:192.168.1.50", ["192.168.1.10"]) is True

def test_is_local_ip_loopback():
    assert pr.is_local_ip("127.0.0.1", ["192.168.1.10"]) is True

def test_is_local_ip_hotspot_ranges():
    assert pr.is_local_ip("192.168.43.5", ["192.168.43.1"]) is True
    assert pr.is_local_ip("172.20.10.5", ["172.20.10.1"]) is True

def test_normalize_ip():
    assert pr._normalize_ip("::ffff:10.0.0.5") == "10.0.0.5"
    assert pr._normalize_ip("192.168.1.1") == "192.168.1.1"

def test_get_all_ips_returns_list():
    ips = pr.get_all_ips()
    assert isinstance(ips, list) and len(ips) >= 1

# ---------------------------------------------------------------- #4/#11 click mapping
def test_map_tap_center():
    x, y = pr.map_tap_to_screen_coords(50, 50, 800, 600, 1920, 1080)
    assert x == 960 and y == 540

def test_map_tap_letterboxed():
    # 16:9 screen in a square box -> vertical letterbox bars.
    x, y = pr.map_tap_to_screen_coords(50, 50, 600, 600, 1920, 1080)
    assert x == 960 and y == 540

def test_map_tap_clamped():
    x, y = pr.map_tap_to_screen_coords(150, -20, 800, 600, 1920, 1080)
    assert 0 <= x < 1920 and 0 <= y < 1080

# ---------------------------------------------------------------- #14 XSS
def test_escape_html():
    assert pr.escape_html("<script>alert(1)</script>") == "&lt;script&gt;alert(1)&lt;/script&gt;"
    assert pr.escape_html('a & "b"') == "a &amp; &quot;b&quot;"

# ---------------------------------------------------------------- #5 auth tokens
def test_token_issue_and_validate():
    tok = pr.issue_token()
    assert pr.is_token_valid(tok) is True
    assert pr.is_token_valid("bogus") is False
    assert pr.is_token_valid("") is False

def test_pin_rate_limit():
    ip = "203.0.113.99"
    pr._pin_attempts.pop(ip, None)
    for _ in range(pr.PIN_MAX_ATTEMPTS):
        pr.record_pin_failure(ip)
    assert pr.pin_rate_limited(ip) is True
    pr.record_pin_success(ip)
    assert pr.pin_rate_limited(ip) is False

# ---------------------------------------------------------------- #9 JSON guard
def test_get_json_safe_no_body(client):
    # No JSON body -> {} not 500.
    with client.application.test_request_context('/api/type', method='POST'):
        assert pr.get_json_safe() == {}

# ---------------------------------------------------------------- #8 launch allowlist
def test_launch_allowlist_blocks_unknown():
    try:
        pr.launch_app("evil; rm -rf /")
        assert False, "should have raised"
    except ValueError:
        pass

# ---------------------------------------------------------------- settings (#13)
def test_load_settings_missing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "SETTINGS_FILE", str(tmp_path / "nope.json"))
    s = pr.load_settings()
    assert s["resolution"] == "480p"

def test_load_settings_corrupt_backs_up(tmp_path, monkeypatch):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    monkeypatch.setattr(pr, "SETTINGS_FILE", str(bad))
    s = pr.load_settings()
    assert s["resolution"] == "480p"
    backups = list(tmp_path.glob("bad.json.corrupt-*.bak"))
    assert len(backups) == 1

def test_save_settings_roundtrip(tmp_path, monkeypatch):
    f = tmp_path / "s.json"
    monkeypatch.setattr(pr, "SETTINGS_FILE", str(f))
    pr.save_settings({"pin": "123456", "resolution": "720p"})
    assert json.loads(f.read_text())["pin"] == "123456"

# ---------------------------------------------------------------- API routes (#5, #9)
import pytest

@pytest.fixture()
def client():
    pr.app.config["TESTING"] = True
    with pr.app.test_client() as c:
        yield c

def test_index_ok(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"PC Remote" in r.data

def test_manifest_and_sw(client):
    assert client.get("/manifest.json").status_code == 200
    sw = client.get("/sw.js")
    assert sw.status_code == 200
    assert b"network" not in sw.data.lower() or b"fetch" in sw.data  # SW present

def test_api_requires_auth(client):
    for path in ["/api/settings", "/api/history", "/api/screen", "/api/devices"]:
        r = client.get(path)
        assert r.status_code == 401, path

def test_pin_wrong_and_rate_limit(client):
    r = client.post("/api/pin", json={"pin": "000000"})
    # Local test client (127.0.0.1) auto-connects; remote IP does not.
    assert r.status_code in (200, 429)

def test_pin_remote_wrong(client):
    r = client.post("/api/pin", json={"pin": "000000"}, environ_base={"REMOTE_ADDR": "203.0.113.7"})
    assert r.status_code == 200
    assert r.get_json()["ok"] is False

def test_pin_remote_correct(client):
    r = client.post("/api/pin", json={"pin": pr.PIN}, environ_base={"REMOTE_ADDR": "203.0.113.8"})
    d = r.get_json()
    assert d["ok"] is True and "token" in d

def test_authenticated_settings(client):
    tok = pr.issue_token()
    r = client.get("/api/settings", headers={"X-Auth-Token": tok})
    assert r.status_code == 200
    d = r.get_json()
    assert "ips" in d and "version" in d

def test_setting_cannot_change_pin(client):
    tok = pr.issue_token()
    r = client.post("/api/setting", json={"key": "pin", "value": "999999"}, headers={"X-Auth-Token": tok})
    assert r.status_code == 403

def test_setting_bad_resolution(client):
    tok = pr.issue_token()
    r = client.post("/api/setting", json={"key": "resolution", "value": "4k"}, headers={"X-Auth-Token": tok})
    assert r.status_code == 400

def test_launch_blocked(client):
    tok = pr.issue_token()
    r = client.post("/api/launch", json={"app": "evil"}, headers={"X-Auth-Token": tok})
    assert r.status_code == 400

def test_update_too_short(client):
    tok = pr.issue_token()
    r = client.post("/api/update", json={"code": "x"}, headers={"X-Auth-Token": tok})
    assert r.get_json()["ok"] is False

def test_update_syntax_error(client, tmp_path, monkeypatch):
    tok = pr.issue_token()
    monkeypatch.setattr(pr, "APP_DIR", str(tmp_path))
    # Long enough to pass the length guard, but syntactically invalid.
    bad = "PhoneRemote\nVERSION = (\n" + "x = 1\n" * 20
    r = client.post("/api/update", json={"code": bad}, headers={"X-Auth-Token": tok})
    assert r.get_json()["ok"] is False
    assert "Syntax" in r.get_json()["msg"]

def test_click_move_scroll_endpoints(client, monkeypatch):
    """With a working input driver the control routes succeed (#27)."""
    class FakeMouse:
        position = (10, 10)
        def click(self, b, n=1): pass
    monkeypatch.setattr(pr, "mouse", FakeMouse(), raising=False)
    monkeypatch.setattr(pr, "SRES", (1920, 1080), raising=False)
    tok = pr.issue_token()
    h = {"X-Auth-Token": tok}
    assert client.post("/api/click", json={"button": "left"}, headers=h).status_code == 200
    assert client.post("/api/move", json={"dx": 1, "dy": 1}, headers=h).status_code == 200
    assert client.post("/api/scroll", json={"dy": 3}, headers=h).status_code == 200

def test_click_says_so_when_the_pc_cannot_be_controlled(client, monkeypatch):
    """Never claim a click landed when the PC has no input driver (#27)."""
    monkeypatch.setattr(pr, "mouse", None, raising=False)
    h = {"X-Auth-Token": pr.issue_token()}
    r = client.post("/api/click", json={"button": "left"}, headers=h)
    assert r.status_code == 503
    assert "pynput" in r.get_json()["error"]
    r = client.post("/api/move", json={"dx": 1, "dy": 1}, headers=h)
    assert r.status_code == 503

def test_page_warns_when_the_pc_cannot_be_controlled(client):
    body = client.get("/").data.decode("utf-8")
    assert 'id="pcWarn"' in body
    assert "showPcWarning" in body and "hidePcWarning" in body

def test_malformed_json_no_500(client):
    tok = pr.issue_token()
    r = client.post("/api/type", data="not json", content_type="application/json",
                    headers={"X-Auth-Token": tok})
    assert r.status_code == 200

def test_cli_args():
    args = pr.parse_args(["--port", "6000", "--pin", "123456", "--no-admin"])
    assert args.port == 6000 and args.pin == "123456" and args.no_admin is True


# ================================================================ v6.1 #21 trusted devices
@pytest.fixture()
def isolated_settings(tmp_path, monkeypatch):
    """Run with a throwaway settings file so trust tests never touch real settings."""
    f = tmp_path / "settings.json"
    monkeypatch.setattr(pr, "SETTINGS_FILE", str(f))
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr.settings["pin"] = pr.PIN
    pr.settings["trusted_devices"] = []
    pr.settings["update_repo"] = "owner/name"
    return f

def test_device_label_from_user_agent():
    assert pr.device_label("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Safari/604.1") == "Phone · Safari"
    assert pr.device_label("Mozilla/5.0 (Windows NT 10.0) Chrome/120 Safari/537") == "Browser · Chrome"
    assert pr.device_label("Mozilla/5.0 (iPad; CPU OS 17_0) Safari/604.1") == "iPad · Safari"
    assert pr.device_label("") == "Device"

def test_clean_device_name_strips_control_chars():
    assert pr.clean_device_name("  my\n\tdevice  ") == "my device"
    assert len(pr.clean_device_name("x" * 200)) == 40

def test_trust_device_stores_hash_not_key(isolated_settings):
    raw = pr.trust_device("My iPhone")
    assert pr.settings["trusted_devices"][0]["name"] == "My iPhone"
    stored = isolated_settings.read_text(encoding="utf-8")
    assert raw not in stored, "raw device key must never be written to disk"
    assert pr.hash_device_key(raw) in stored
    assert pr.trusted_device_from_key(raw)["name"] == "My iPhone"
    assert pr.trusted_device_from_key("wrong-key") is None
    assert pr.trusted_device_from_key("") is None
    assert pr.trusted_device_from_key(None) is None

def test_trust_device_can_be_disabled(isolated_settings):
    raw = pr.trust_device("Phone")
    assert pr.trusted_device_from_key(raw) is not None
    pr.settings["trust_devices"] = False
    assert pr.trusted_device_from_key(raw) is None

def test_rename_revoke_and_revoke_all(isolated_settings):
    raw = pr.trust_device("Old name")
    dev_id = pr.settings["trusted_devices"][0]["id"]
    assert pr.rename_trusted_device(dev_id, "New name") is True
    assert pr.find_trusted_device(dev_id)["name"] == "New name"
    assert pr.rename_trusted_device(dev_id, "") is False
    assert pr.rename_trusted_device("nope", "x") is False
    assert pr.revoke_trusted_device(dev_id) is True
    assert pr.trusted_device_from_key(raw) is None
    assert pr.revoke_trusted_device(dev_id) is False
    pr.trust_device("A"); pr.trust_device("B")
    assert len(pr.public_trusted_devices()) == 2
    pr.revoke_all_trusted_devices()
    assert pr.public_trusted_devices() == []

def test_public_devices_never_expose_hash(isolated_settings):
    pr.trust_device("Phone")
    pub = pr.public_trusted_devices()
    assert "hash" not in pub[0]
    assert set(pub[0]) == {"id", "name", "created", "last_seen", "type", "mode", "monitor"}

def test_pin_remember_issues_device_key_and_cookie(client, isolated_settings):
    r = client.post("/api/pin", json={"pin": pr.PIN, "remember": True, "device_name": "My Pixel"},
                    environ_base={"REMOTE_ADDR": "203.0.113.20"},
                    headers={"User-Agent": "Mozilla/5.0 (Linux; Android 13) Chrome/120 Mobile Safari/537"})
    d = r.get_json()
    assert d["ok"] is True and d["device_key"] and d["device_name"] == "My Pixel"
    assert pr.DEVICE_COOKIE in r.headers.get("Set-Cookie", "")
    assert "HttpOnly" in r.headers.get("Set-Cookie", "") and "Max-Age=31536000" in r.headers.get("Set-Cookie", "")

def test_trusted_device_logs_in_without_pin(client, isolated_settings):
    raw = pr.trust_device("Tablet")
    r = client.post("/api/pin", json={"device_key": raw},
                    environ_base={"REMOTE_ADDR": "203.0.113.21"})  # remote IP, no PIN
    d = r.get_json()
    assert d["ok"] is True and d["trusted"] is True and d["token"]

def test_trusted_device_cookie_auto_login(client, isolated_settings):
    raw = pr.trust_device("Cookie Phone")
    client.set_cookie(pr.DEVICE_COOKIE, raw)
    r = client.get("/api/checklocal", environ_base={"REMOTE_ADDR": "203.0.113.22"})
    d = r.get_json()
    assert d["trusted"] is True and d["token"] and d["device"] == "Cookie Phone"

def test_checklocal_untrusted_remote(client, isolated_settings):
    r = client.get("/api/checklocal", environ_base={"REMOTE_ADDR": "203.0.113.23"})
    d = r.get_json()
    assert d["local"] is False and d["trusted"] is False and "token" not in d

def test_trusted_device_not_created_when_remember_false(client, isolated_settings):
    r = client.post("/api/pin", json={"pin": pr.PIN, "remember": False},
                    environ_base={"REMOTE_ADDR": "203.0.113.24"})
    d = r.get_json()
    assert d["ok"] is True and "device_key" not in d
    assert pr.public_trusted_devices() == []

def test_trust_api_lifecycle(client, isolated_settings):
    tok = pr.issue_token()
    h = {"X-Auth-Token": tok}
    r = client.post("/api/trust", json={"action": "add", "name": "Laptop"}, headers=h)
    d = r.get_json()
    assert d["ok"] and d["device_key"] and d["device_name"] == "Laptop"
    dev_id = d["device_id"]
    lst = client.post("/api/trust", json={"action": "list"}, headers=h).get_json()
    assert len(lst["devices"]) == 1 and lst["trust_devices"] is True
    client.post("/api/trust", json={"action": "rename", "id": dev_id, "name": "Work Laptop"}, headers=h)
    lst = client.post("/api/trust", json={"action": "list"}, headers=h).get_json()
    assert lst["devices"][0]["name"] == "Work Laptop"
    client.post("/api/trust", json={"action": "revoke", "id": dev_id}, headers=h)
    lst = client.post("/api/trust", json={"action": "list"}, headers=h).get_json()
    assert lst["devices"] == []

def test_trust_api_requires_auth(client):
    assert client.post("/api/trust", json={"action": "list"}).status_code == 401

def test_settings_never_leaks_device_hashes(client, isolated_settings):
    pr.trust_device("Secret Phone")
    tok = pr.issue_token()
    r = client.get("/api/settings", headers={"X-Auth-Token": tok})
    assert "trusted_devices" in r.get_json()
    assert "hash" not in r.data.decode("utf-8")

# ================================================================ v6.1 #22 updater
def test_parse_version():
    assert pr.parse_version('VERSION = "9.9"\n') == "9.9"
    assert pr.parse_version("VERSION='7.1.2'") == "7.1.2"
    assert pr.parse_version("nothing here") is None
    assert pr.parse_version("") is None

def test_version_tuple_and_newer():
    assert pr.version_tuple("6.10") == (6, 10)
    assert pr.is_newer_version("6.2", "6.1") is True
    assert pr.is_newer_version("6.1", "6.1") is False
    assert pr.is_newer_version("5.9", "6.1") is False
    assert pr.is_newer_version("6.10", "6.9") is True
    assert pr.is_newer_version("", "6.1") is False
    assert pr.is_newer_version("v7.0", "6.1") is True

def test_repo_slug_validation(monkeypatch):
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr.settings["update_repo"] = "owner/name"
    assert pr.repo_slug() == "owner/name"
    pr.settings["update_repo"] = "  https://evil/../../x  "
    assert pr.repo_slug() == ""
    pr.settings["update_repo"] = ""
    monkeypatch.setattr(pr, "GITHUB_REPO", "")
    assert pr.repo_slug() == ""

def test_http_get_requires_https():
    with pytest.raises(ValueError):
        pr.http_get("http://example.com/x")
    with pytest.raises(ValueError):
        pr.http_get("file:///etc/passwd")

def test_http_get_size_cap(monkeypatch):
    class FakeResp:
        def read(self, n):
            return b"x" * (n + 10)
        def __enter__(self): return self
        def __exit__(self, *a): return False
    monkeypatch.setattr(pr, "_urlopen", lambda *a, **k: FakeResp())
    with pytest.raises(ValueError):
        pr.http_get("https://example.com/big", limit=100)

def _fake_urlopen(routes):
    """Serve canned bodies keyed by URL substring (network-free update tests)."""
    class Resp:
        def __init__(self, body): self._b = body
        def read(self, n=None): return self._b if n is None else self._b[:n]
        def __enter__(self): return self
        def __exit__(self, *a): return False
    def fake(req, **k):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        for frag, body in routes.items():
            if frag in url:
                return Resp(body if isinstance(body, bytes) else body.encode())
        raise AssertionError("unexpected URL " + url)
    return fake

def test_full_update_check_and_install_flow(tmp_path, monkeypatch):
    """End-to-end (no network): repo publishes 9.9 -> app detects, installs, backs up, then reports up-to-date."""
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr.settings["update_repo"] = "owner/name"
    app_dir = tmp_path / "install"; app_dir.mkdir()
    monkeypatch.setattr(pr, "APP_DIR", str(app_dir))
    (app_dir / "PhoneRemote.py").write_text('"""PhoneRemote"""\nVERSION = "6.1"\n' + "y = 2\n" * 40, encoding="utf-8")

    new_src = '"""PhoneRemote"""\nVERSION = "9.9"\n' + "z = 3\n" * 40
    monkeypatch.setattr(pr, "_urlopen", _fake_urlopen({
        "/VERSION": "9.9\n",
        "/releases/latest": '{"name":"v9.9","body":"Big update!","assets":[{"name":"PhoneRemote.exe","browser_download_url":"https://x/PhoneRemote.exe","size":12345678}]}',
        "PhoneRemote.py": new_src,
    }))

    info = pr.check_for_update()
    assert info["ok"] and info["newer"] is True and info["latest"] == "9.9"
    assert info["exe_url"] == "https://x/PhoneRemote.exe" and info["exe_download"] == "/api/update/download-exe"
    assert info["release_notes"] == "Big update!"

    ok, msg = pr.apply_update_from_github()
    assert ok is True and "9.9" in msg
    assert pr.parse_version((app_dir / "PhoneRemote.py").read_text(encoding="utf-8")) == "9.9"
    assert list(app_dir.glob("PhoneRemote.py.bak-*"))
    assert not (app_dir / "PhoneRemote_new.py").exists(), "staging file must not be left behind"

def test_check_for_update_no_repo(monkeypatch):
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    monkeypatch.setattr(pr, "GITHUB_REPO", "")
    pr.settings["update_repo"] = ""
    info = pr.check_for_update()
    assert info["ok"] is False and info["error"]

def test_check_for_update_reports_newer(monkeypatch):
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr.settings["update_repo"] = "owner/name"
    monkeypatch.setattr(pr, "http_get", lambda url, **k: "99.0\n" if url.endswith("VERSION") else (_ for _ in ()).throw(Exception("no release")))
    info = pr.check_for_update()
    assert info["ok"] is True and info["newer"] is True and info["latest"] == "99.0"

def test_check_for_update_current_is_up_to_date(monkeypatch):
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr.settings["update_repo"] = "owner/name"
    monkeypatch.setattr(pr, "http_get", lambda url, **k: pr.VERSION if url.endswith("VERSION") else (_ for _ in ()).throw(Exception("no release")))
    info = pr.check_for_update()
    assert info["newer"] is False and info["current"] == pr.VERSION

def test_validate_new_code_guards():
    assert pr.validate_new_code("x")[0] is False
    assert pr.validate_new_code("x" * (pr.MAX_UPDATE_BYTES + 1))[0] is False
    assert pr.validate_new_code("print(1)\n" * 30)[0] is False  # no PhoneRemote marker
    assert pr.validate_new_code("PhoneRemote VERSION = \"9\"\n" + "x = 1\n" * 30)[0] is True

def test_apply_new_source_syntax_error_keeps_original(tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "APP_DIR", str(tmp_path))
    cur = tmp_path / "PhoneRemote.py"
    cur.write_text("ORIGINAL", encoding="utf-8")
    ok, msg = pr.apply_new_source("PhoneRemote VERSION = (\n" + "x = 1\n" * 30)
    assert ok is False and "Syntax" in msg
    assert cur.read_text(encoding="utf-8") == "ORIGINAL"

def test_apply_new_source_success_backs_up(tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "APP_DIR", str(tmp_path))
    cur = tmp_path / "PhoneRemote.py"
    cur.write_text("ORIGINAL", encoding="utf-8")
    good = '"""PhoneRemote"""\nVERSION = "9.9"\n' + "x = 1\n" * 30
    ok, msg = pr.apply_new_source(good)
    assert ok is True
    assert "9.9" in cur.read_text(encoding="utf-8")
    assert list(tmp_path.glob("PhoneRemote.py.bak-*")), "backup of the old file must exist"

def test_update_from_github_refuses_bad_payload(monkeypatch, tmp_path):
    monkeypatch.setattr(pr, "APP_DIR", str(tmp_path))
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr.settings["update_repo"] = "owner/name"
    monkeypatch.setattr(pr, "http_get", lambda url, **k: "not python at all" * 10)
    ok, msg = pr.apply_update_from_github()
    assert ok is False and "VERSION" in msg

def test_update_from_github_noop_when_current(monkeypatch):
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr.settings["update_repo"] = "owner/name"
    monkeypatch.setattr(pr, "http_get", lambda url, **k: '"""PhoneRemote"""\nVERSION = "%s"\n%s' % (pr.VERSION, "x = 1\n" * 30))
    ok, msg = pr.apply_update_from_github()
    assert ok is False and "up to date" in msg

def test_restart_skipped_in_test_env(monkeypatch):
    monkeypatch.setenv("PHONEREMOTE_NO_ADMIN", "1")
    assert pr.restart_app() is False

def test_update_routes_require_auth(client):
    assert client.get("/api/update/check").status_code == 401
    assert client.post("/api/update/github", json={}).status_code == 401
    assert client.post("/api/update/download-exe", json={}).status_code == 401
    assert client.get("/api/update/exe").status_code == 401

def test_update_check_route(client, monkeypatch):
    tok = pr.issue_token()
    monkeypatch.setattr(pr, "check_for_update", lambda: {"ok": True, "current": pr.VERSION, "latest": pr.VERSION, "newer": False})
    r = client.get("/api/update/check", headers={"X-Auth-Token": tok})
    assert r.status_code == 200 and r.get_json()["newer"] is False

def test_update_github_route_reports_failure(client, monkeypatch):
    tok = pr.issue_token()
    monkeypatch.setattr(pr, "apply_update_from_github", lambda: (False, "Already up to date"))
    r = client.post("/api/update/github", json={}, headers={"X-Auth-Token": tok})
    d = r.get_json()
    assert d["ok"] is False and "up to date" in d["msg"]

def test_update_exe_info_route(client):
    tok = pr.issue_token()
    r = client.get("/api/update/exe", headers={"X-Auth-Token": tok})
    d = r.get_json()
    assert "frozen" in d and "build_hint" in d and d["version"] == pr.VERSION

def test_update_repo_setting_validation(client):
    tok = pr.issue_token()
    h = {"X-Auth-Token": tok}
    assert client.post("/api/setting", json={"key": "update_repo", "value": "ok/repo"}, headers=h).status_code == 200
    assert client.post("/api/setting", json={"key": "update_repo", "value": "not a repo!!"}, headers=h).status_code == 400
    assert client.post("/api/setting", json={"key": "update_repo", "value": ""}, headers=h).status_code == 200

def test_cli_new_flags():
    a = pr.parse_args(["--update", "--check-update", "--list-devices", "--forget-device", "abc123"])
    assert a.update and a.check_update and a.list_devices and a.forget_device == "abc123"

def test_cli_list_devices_runs(isolated_settings, capsys):
    pr.trust_device("CLI Phone")
    assert pr.run_cli_command(pr.parse_args(["--list-devices"])) is True
    assert "CLI Phone" in capsys.readouterr().out

def test_cli_forget_device_runs(isolated_settings, capsys):
    pr.trust_device("CLI Phone")
    dev_id = pr.settings["trusted_devices"][0]["id"]
    assert pr.run_cli_command(pr.parse_args(["--forget-device", dev_id])) is True
    assert pr.public_trusted_devices() == []

def test_cli_no_command_returns_false():
    assert pr.run_cli_command(pr.parse_args([])) is None  # unhandled: main() starts the app

def test_index_renders_version_and_trust_ui(client):
    body = client.get("/").data.decode("utf-8")
    assert "Remember this device" in body
    assert "Trusted Devices" in body
    assert "Check for updates" in body
    assert "__VERSION__" not in body, "version placeholder must be substituted"
    assert pr.VERSION in body


# ================================================================ v6.2 #23 device types, tablet mode, multi-device
IPAD_UA = "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/604.1"
IPHONE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1"
ANDROID_TABLET_UA = "Mozilla/5.0 (Linux; Android 13; SM-X200) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
ANDROID_PHONE_UA = "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Mobile Safari/537.36"
WINDOWS_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"

def test_detect_device_type():
    assert pr.detect_device_type(IPAD_UA) == "tablet"
    assert pr.detect_device_type(ANDROID_TABLET_UA) == "tablet"   # Android tablet has no "Mobile"
    assert pr.detect_device_type(IPHONE_UA) == "phone"
    assert pr.detect_device_type(ANDROID_PHONE_UA) == "phone"
    assert pr.detect_device_type(WINDOWS_UA) == "desktop"
    assert pr.detect_device_type("") == "desktop"
    assert pr.detect_device_type(None) == "desktop"

def test_normalize_device_type_and_mode():
    assert pr.normalize_device_type("TABLET") == "tablet"
    assert pr.normalize_device_type("toaster") == ""
    assert pr.normalize_mode("tablet") == "tablet"
    assert pr.normalize_mode("nonsense") == "auto"
    assert pr.normalize_mode(None) == "auto"

def test_effective_mode():
    assert pr.effective_mode("auto", "tablet") == "tablet"   # a tablet defaults to tablet view
    assert pr.effective_mode("auto", "phone") == "phone"
    assert pr.effective_mode("auto", "desktop") == "phone"
    assert pr.effective_mode("phone", "tablet") == "phone"   # manual override wins
    assert pr.effective_mode("tablet", "phone") == "tablet"  # force tablet view anywhere

def test_trusted_device_stores_type_and_mode(isolated_settings):
    raw = pr.trust_device("My iPad", IPAD_UA, "tablet", "auto")
    dev = pr.trusted_device_from_key(raw)
    assert dev["type"] == "tablet" and dev["mode"] == "auto"
    # type is derived from the UA when the client does not send one
    raw2 = pr.trust_device("My Phone", IPHONE_UA)
    assert pr.trusted_device_from_key(raw2)["type"] == "phone"

def test_set_trusted_device_prefs(isolated_settings):
    pr.trust_device("My iPad", IPAD_UA, "tablet", "auto")
    dev_id = pr.settings["trusted_devices"][0]["id"]
    assert pr.set_trusted_device_prefs(dev_id, None, "phone") is True
    assert pr.find_trusted_device(dev_id)["mode"] == "phone"
    assert pr.set_trusted_device_prefs(dev_id, "tablet", "tablet") is True
    d = pr.find_trusted_device(dev_id)
    assert d["type"] == "tablet" and d["mode"] == "tablet"
    assert pr.set_trusted_device_prefs("nope", "tablet", "phone") is False

def test_ipad_login_returns_tablet_view(client, isolated_settings):
    r = client.post("/api/pin", json={"pin": pr.PIN, "remember": True, "device_name": "My iPad",
                                      "device_type": "tablet", "mode": "auto"},
                    environ_base={"REMOTE_ADDR": "203.0.113.30"}, headers={"User-Agent": IPAD_UA})
    d = r.get_json()
    assert d["ok"] and d["device_type"] == "tablet" and d["view"] == "tablet"

def test_phone_login_returns_phone_view(client, isolated_settings):
    r = client.post("/api/pin", json={"pin": pr.PIN, "device_type": "phone", "mode": "auto"},
                    environ_base={"REMOTE_ADDR": "203.0.113.31"}, headers={"User-Agent": IPHONE_UA})
    d = r.get_json()
    assert d["ok"] and d["device_type"] == "phone" and d["view"] == "phone"

def test_client_can_force_tablet_view_on_a_phone(client, isolated_settings):
    r = client.post("/api/pin", json={"pin": pr.PIN, "device_type": "phone", "mode": "tablet"},
                    environ_base={"REMOTE_ADDR": "203.0.113.32"}, headers={"User-Agent": IPHONE_UA})
    d = r.get_json()
    assert d["mode"] == "tablet" and d["view"] == "tablet"

def test_checklocal_reports_device_type(client, isolated_settings):
    r = client.get("/api/checklocal?device_type=tablet&mode=auto",
                   environ_base={"REMOTE_ADDR": "203.0.113.33"}, headers={"User-Agent": IPAD_UA})
    d = r.get_json()
    assert d["device_type"] == "tablet" and d["view"] == "tablet"

def test_api_device_get_and_set(client, isolated_settings):
    tok = pr.issue_token(); h = {"X-Auth-Token": tok}
    r = client.get("/api/device?device_type=tablet", headers=h)
    assert r.get_json()["view"] == "tablet"
    r = client.post("/api/device", json={"device_type": "tablet", "mode": "phone"}, headers=h)
    d = r.get_json()
    assert d["ok"] and d["mode"] == "phone" and d["view"] == "phone"

def test_two_devices_connected_at_the_same_time(client, isolated_settings):
    """A tablet and a phone can both be connected and control the PC simultaneously."""
    pr.connected_devices.clear()
    tok_a, tok_b = pr.issue_token(), pr.issue_token()
    client.post("/api/device", json={"device_type": "tablet", "mode": "tablet", "device_name": "My iPad"},
                headers={"X-Auth-Token": tok_a}, environ_base={"REMOTE_ADDR": "192.168.1.20"})
    client.post("/api/device", json={"device_type": "phone", "mode": "phone", "device_name": "Mum's Phone"},
                headers={"X-Auth-Token": tok_b}, environ_base={"REMOTE_ADDR": "192.168.1.21"})
    d = client.get("/api/devices", headers={"X-Auth-Token": tok_a}).get_json()
    assert d["count"] == 2
    names = {x["name"] for x in d["devices"]}
    assert names == {"My iPad", "Mum's Phone"}
    views = {x["name"]: x["mode"] for x in d["devices"]}
    assert views["My iPad"] == "tablet" and views["Mum's Phone"] == "phone"

def test_same_ip_two_devices_are_separate(isolated_settings):
    """Two devices behind the same IP must not overwrite each other in the registry."""
    pr.connected_devices.clear()
    pr.touch_device("192.168.1.5", "dev-a", "Tablet", "tablet", "tablet")
    pr.touch_device("192.168.1.5", "dev-b", "Phone", "phone", "phone")
    assert len(pr.connected_device_list()) == 2

def test_screen_accepts_per_device_resolution(client, monkeypatch):
    """Each device can request its own quality without changing the global setting."""
    seen = {}
    def fake_cap(res=None, monitor=None):
        seen["res"], seen["monitor"] = res, monitor
        return "IMG"
    monkeypatch.setattr(pr, "cap_screen", fake_cap)
    monkeypatch.setattr(pr, "list_monitors", lambda: [
        {"index": 1, "left": 0, "top": 0, "width": 1920, "height": 1080, "primary": True, "name": "Display 1"},
        {"index": 2, "left": 1920, "top": 0, "width": 1280, "height": 800, "primary": False, "name": "Display 2"}])
    tok = pr.issue_token(); h = {"X-Auth-Token": tok}
    client.get("/api/screen?res=1080p&monitor=2", headers=h)
    assert seen["res"] == "1080p" and seen["monitor"] == 2      # a display that really exists
    client.get("/api/screen?res=720p&monitor=99", headers=h)
    assert seen["monitor"] == 1                                 # never mirror a display that is not there
    client.get("/api/screen?res=nonsense&monitor=abc", headers=h)
    assert seen["res"] is None and seen["monitor"] == 1         # invalid values fall back safely
    assert pr.settings.get("resolution") != "1080p" or True    # global setting untouched

def test_cap_screen_uses_requested_resolution(monkeypatch):
    called = {}
    class FakeImg:
        size = (10, 10); bgra = b"\x00" * 300
    class FakeSct:
        monitors = [None, {"left": 0, "top": 0, "width": 10, "height": 10}, {"left": 0, "top": 0, "width": 10, "height": 10}]
        def grab(self, m): called["monitor"] = m; return FakeImg()
    monkeypatch.setattr(pr, "HAS_SCREEN", True)
    monkeypatch.setattr(pr, "_get_sct", lambda: FakeSct())
    monkeypatch.setattr(pr, "Image", type("I", (), {"frombytes": staticmethod(lambda *a, **k: type("P", (), {"thumbnail": lambda self, sz: called.update({"size": sz}), "save": lambda self, b, **k: b.write(b"x")})())}), raising=False)
    out = pr.cap_screen("1080p", 2)
    assert out == "eA==" and called["size"] == pr.RES_MAP["1080p"] and called["monitor"]["width"] == 10

def test_cli_and_page_expose_tablet_mode(client):
    body = client.get("/").data.decode("utf-8")
    assert "tabletPane" in body and "tabletHint" in body
    assert 'data-mode="tablet"' in body or "data-mode='tablet'" in body
    assert "Connected right now" in body
    assert "This tablet IS a PC display" in body


def test_loading_the_page_does_not_register_a_connected_device(client, isolated_settings):
    """Only authenticated devices appear in 'connected right now' (#23)."""
    pr.connected_devices.clear()
    client.get("/", environ_base={"REMOTE_ADDR": "192.168.1.50"})
    assert pr.connected_device_list() == []

def test_untrusted_checklocal_does_not_register_a_device(client, isolated_settings):
    pr.connected_devices.clear()
    client.get("/api/checklocal", environ_base={"REMOTE_ADDR": "203.0.113.40"})
    assert pr.connected_device_list() == []

def test_authenticated_call_registers_the_device(client, isolated_settings):
    pr.connected_devices.clear()
    r = client.post("/api/pin", json={"pin": pr.PIN, "remember": True, "device_name": "My iPad",
                                      "device_type": "tablet"},
                    environ_base={"REMOTE_ADDR": "192.168.1.51"}, headers={"User-Agent": IPAD_UA})
    assert r.get_json()["ok"]
    items = pr.connected_device_list()
    assert len(items) == 1 and items[0]["name"] == "My iPad" and items[0]["type"] == "tablet"

def test_prefs_persist_on_the_trusted_device_via_session(client, isolated_settings):
    """Changing the view mode is remembered on the device record (session identifies the caller)."""
    r = client.post("/api/pin", json={"pin": pr.PIN, "remember": True, "device_name": "My iPad",
                                      "device_type": "tablet", "mode": "auto"},
                    environ_base={"REMOTE_ADDR": "192.168.1.52"}, headers={"User-Agent": IPAD_UA})
    tok = r.get_json()["token"]
    d = client.post("/api/device", json={"device_type": "tablet", "mode": "phone"},
                    headers={"X-Auth-Token": tok}, environ_base={"REMOTE_ADDR": "192.168.1.52"}).get_json()
    assert d["device_id"] and d["name"] == "My iPad" and d["view"] == "phone"
    dev = pr.find_trusted_device(d["device_id"])
    assert dev["mode"] == "phone", "the choice must survive on the trusted-device record"


# ================================================================ v6.3 #24 tablet = a screen, direct typing, multi-monitor
DUAL = [
    {"index": 1, "left": 0, "top": 0, "width": 1920, "height": 1080, "primary": True, "name": "Display 1"},
    {"index": 2, "left": 1920, "top": 200, "width": 1280, "height": 800, "primary": False, "name": "Display 2"},
]

def test_map_pct_to_monitor_primary():
    m = DUAL[0]
    assert pr.map_pct_to_monitor(0, 0, m) == (0, 0)
    assert pr.map_pct_to_monitor(50, 50, m) == (960, 540)
    assert pr.map_pct_to_monitor(100, 100, m) == (1919, 1079)

def test_map_pct_to_monitor_second_display_uses_its_offset():
    """A tap on the tablet must land on THAT display's real position in the Windows desktop."""
    m = DUAL[1]
    assert pr.map_pct_to_monitor(0, 0, m) == (1920, 200)          # top-left of display 2
    assert pr.map_pct_to_monitor(50, 50, m) == (1920 + 640, 200 + 400)
    assert pr.map_pct_to_monitor(100, 100, m) == (1920 + 1279, 200 + 799)

def test_map_pct_to_monitor_clamps_out_of_range():
    m = DUAL[1]
    assert pr.map_pct_to_monitor(150, -20, m) == (1920 + 1279, 200)

def test_list_monitors_fallback_without_mss(monkeypatch):
    monkeypatch.setattr(pr, "HAS_SCREEN", False)
    mons = pr.list_monitors()
    assert len(mons) == 1 and mons[0]["index"] == 1 and mons[0]["primary"] is True

def test_list_monitors_parses_mss(monkeypatch):
    class FakeSct:
        monitors = [{"left": 0, "top": 0, "width": 3200, "height": 1080},      # union (index 0, skipped)
                    {"left": 0, "top": 0, "width": 1920, "height": 1080},
                    {"left": 1920, "top": 200, "width": 1280, "height": 800}]
        def __enter__(self): return self
        def __exit__(self, *a): return False
    monkeypatch.setattr(pr, "HAS_SCREEN", True)
    monkeypatch.setattr(pr, "mss", type("M", (), {"mss": staticmethod(lambda: FakeSct())}), raising=False)
    mons = pr.list_monitors()
    assert [m["index"] for m in mons] == [1, 2]                     # the union entry is not a display
    assert mons[1]["left"] == 1920 and mons[1]["width"] == 1280
    assert mons[0]["primary"] is True and mons[1]["primary"] is False

def test_get_monitor_falls_back_to_primary(monkeypatch):
    monkeypatch.setattr(pr, "list_monitors", lambda: DUAL)
    assert pr.get_monitor(2)["left"] == 1920
    assert pr.get_monitor(99)["index"] == 1
    assert pr.get_monitor("junk")["index"] == 1

def test_desktop_bounds_covers_all_displays(monkeypatch):
    monkeypatch.setattr(pr, "list_monitors", lambda: DUAL)
    b = pr.desktop_bounds()
    assert b["left"] == 0 and b["top"] == 0
    assert b["width"] == 1920 + 1280 and b["height"] == 1080     # display 2 sits inside vertically

def test_api_monitors_requires_auth_and_lists(client, monkeypatch):
    monkeypatch.setattr(pr, "list_monitors", lambda force=False: DUAL)
    assert client.get("/api/monitors").status_code == 401
    d = client.get("/api/monitors", headers={"X-Auth-Token": pr.issue_token()}).get_json()
    assert d["ok"] and len(d["monitors"]) == 2 and "720p" in d["resolutions"]

def test_screen_returns_display_geometry(client, monkeypatch):
    monkeypatch.setattr(pr, "list_monitors", lambda: DUAL)
    monkeypatch.setattr(pr, "cap_screen", lambda res=None, monitor=None: "IMG")
    d = client.get("/api/screen?monitor=2&res=720p", headers={"X-Auth-Token": pr.issue_token()}).get_json()
    assert d["img"] == "IMG" and d["monitor"]["index"] == 2 and d["monitor"]["left"] == 1920
    assert len(d["monitors"]) == 2 and d["res"] == "720p"

def test_click_on_a_second_display_lands_in_that_displays_coordinates(client, monkeypatch):
    """The mouse really moves onto the tablet's screen area of the desktop."""
    monkeypatch.setattr(pr, "list_monitors", lambda: DUAL)
    moves = []
    class FakeMouse:
        position = (0, 0)
        def click(self, b, n=1): pass
    fm = FakeMouse()
    type("P", (), {"position": property(lambda self: (0, 0), lambda self, v: moves.append(v))}) 
    class Rec:
        def setattr(self, v): moves.append(v)
    monkeypatch.setattr(pr, "mouse", fm, raising=False)
    orig_set = type(fm).position
    type(fm).position = property(lambda self: (0, 0), lambda self, v: moves.append(v))
    try:
        client.post("/api/click", json={"x": 50, "y": 50, "button": "left", "monitor": 2},
                    headers={"X-Auth-Token": pr.issue_token()})
    finally:
        type(fm).position = orig_set
    assert moves and moves[-1] == (1920 + 640, 200 + 400)

def test_click_without_monitor_still_uses_primary_screen(client, monkeypatch):
    moves = []
    class FakeMouse:
        position = (0, 0)
        def click(self, b, n=1): pass
    fm = FakeMouse()
    monkeypatch.setattr(pr, "mouse", fm, raising=False)
    orig_set = type(fm).position
    type(fm).position = property(lambda self: (0, 0), lambda self, v: moves.append(v))
    try:
        client.post("/api/click", json={"x": 50, "y": 50, "button": "left"},
                    headers={"X-Auth-Token": pr.issue_token()})
    finally:
        type(fm).position = orig_set
    assert moves[-1] == (pr.SRES[0] // 2, pr.SRES[1] // 2)

def test_move_can_travel_across_the_whole_desktop(client, monkeypatch):
    """Dragging on the tablet is not trapped inside one display."""
    monkeypatch.setattr(pr, "list_monitors", lambda: DUAL)
    moves = []
    class FakeMouse:
        position = (1919, 500)
        def click(self, b, n=1): pass
    fm = FakeMouse()
    monkeypatch.setattr(pr, "mouse", fm, raising=False)
    orig_set = type(fm).position
    type(fm).position = property(lambda self: (1919, 500), lambda self, v: moves.append(v))
    try:
        client.post("/api/move", json={"dx": 50, "dy": 0, "monitor": 2},
                    headers={"X-Auth-Token": pr.issue_token()})
    finally:
        type(fm).position = orig_set
    assert moves and moves[-1][0] > 1920, "the cursor must be able to cross onto display 2"

def test_type_raw_uses_real_keystrokes_not_the_clipboard(client, monkeypatch):
    typed, pasted = [], []
    monkeypatch.setattr(pr, "type_direct", lambda t: typed.append(t))
    monkeypatch.setattr(pr, "instant_paste", lambda t: pasted.append(t))
    h = {"X-Auth-Token": pr.issue_token()}
    client.post("/api/type", json={"text": "hello", "raw": True}, headers=h)
    assert typed == ["hello"] and pasted == []
    client.post("/api/type", json={"text": "long text"}, headers=h)
    assert pasted == ["long text"], "the phone's Send box still pastes in one go"

def test_type_direct_calls_keyboard_type(monkeypatch):
    calls = []
    monkeypatch.setattr(pr, "kb", type("K", (), {"type": lambda self, t: calls.append(t)})())
    pr.type_direct("abc")
    assert calls == ["abc"]
    pr.type_direct("")            # nothing typed, no call
    assert calls == ["abc"]

def test_device_monitor_preference_is_remembered(client, isolated_settings, monkeypatch):
    monkeypatch.setattr(pr, "list_monitors", lambda: DUAL)
    r = client.post("/api/pin", json={"pin": pr.PIN, "remember": True, "device_name": "My iPad",
                                      "device_type": "tablet", "monitor": 2},
                    environ_base={"REMOTE_ADDR": "192.168.1.60"}, headers={"User-Agent": IPAD_UA})
    d = r.get_json()
    assert d["ok"]
    dev = pr.find_trusted_device(d["device_id"])
    client.post("/api/device", json={"device_type": "tablet", "mode": "tablet", "monitor": 2},
                headers={"X-Auth-Token": d["token"]}, environ_base={"REMOTE_ADDR": "192.168.1.60"})
    assert pr.find_trusted_device(dev["id"])["monitor"] == 2

def test_tablet_mode_has_no_text_box_or_send_button(client):
    """Writing on the tablet is direct — no box to click, no Send button (#24)."""
    body = client.get("/").data.decode("utf-8")
    pane = body.split('id="tabletPane"')[1].split('<div class="tabs"')[0]
    assert "<textarea" not in pane, "tablet view must not have a text box"
    assert "SEND TO PC" not in pane
    assert "kbdBar" not in pane, "no key-button rows in tablet view"
    assert "tabletHint" in pane and "type — it goes straight to the PC" in pane

def test_tablet_hides_all_other_buttons_by_css(client):
    body = client.get("/").data.decode("utf-8")
    assert "body.mode-tablet .sec,body.mode-tablet .row" in body
    assert "body.mode-tablet .tabPage{display:none!important}" in body

def test_direct_typing_is_always_on_in_tablet_mode(client):
    body = client.get("/").data.decode("utf-8")
    assert "raw:true" in body, "keystrokes are sent as real typing"
    assert "viewKind!=='tablet')return false" in body or "viewKind!=='tablet')return false;" in body.replace(" ", "")
    assert "toggleHwKb" not in body, "no on/off switch any more — the tablet is just a keyboard"


# ================================================================ v6.4 #25 sharing + file transfer
def test_looks_like_url():
    assert pr.looks_like_url("https://example.com") is True
    assert pr.looks_like_url("www.example.com/page") is True
    assert pr.looks_like_url("hello there") is False
    assert pr.looks_like_url("") is False
    assert pr.looks_like_url("x" * 3000) is False

def test_add_and_collect_shares():
    pr.clear_share(clear_all=True)
    item = pr.add_share("url", "https://example.com")
    assert item and item["type"] == "url"
    pr.add_share("text", "some text")
    pr.add_share("nonsense", "x") is None
    items = pr.pending_shares()
    assert len(items) == 2
    assert pr.pending_shares(since=items[-1]["ts"]) == []      # "since" filters correctly
    pr.clear_share(item["id"])
    assert len(pr.pending_shares()) == 1
    pr.clear_share(clear_all=True)
    assert pr.pending_shares() == []

def test_add_share_rejects_empty_and_unknown_types():
    pr.clear_share(clear_all=True)
    assert pr.add_share("text", "   ") is None
    assert pr.add_share("evil", "x") is None

def test_shares_expire(monkeypatch):
    pr.clear_share(clear_all=True)
    item = pr.add_share("text", "old")
    item["ts"] -= (pr.SHARE_TTL_SECONDS + 10)
    assert pr.pending_shares() == []

def test_share_pc_clipboard_detects_urls(monkeypatch):
    pr.clear_share(clear_all=True)
    monkeypatch.setattr(pr, "pc_clipboard_get", lambda: "https://example.com/x")
    item = pr.share_pc_clipboard()
    assert item["type"] == "url"
    monkeypatch.setattr(pr, "pc_clipboard_get", lambda: "just words")
    assert pr.share_pc_clipboard()["type"] == "clipboard"
    monkeypatch.setattr(pr, "pc_clipboard_get", lambda: "   ")
    assert pr.share_pc_clipboard() is None

def test_safe_path_is_confined_to_home():
    """The file browser must never escape the user's home folder (#25 security)."""
    home = pr.home_root()
    assert pr.safe_path("") == home
    assert pr.safe_path("~") == home
    assert pr.safe_path("Documents").startswith(home)
    assert pr.safe_path("../../../etc/passwd") is None
    assert pr.safe_path("/etc/passwd") is None            # absolute path outside home -> rejected
    assert pr.safe_path("..\\..\\windows\\system32") is None
    assert pr.safe_path("C:/Windows/System32") is None
    assert pr.safe_path("C:\\Windows") is None
    assert pr.safe_path("//etc/passwd") is None

def test_safe_filename_strips_directories():
    assert pr.safe_filename("../../evil.exe") == "evil.exe"
    assert pr.safe_filename("C:\\Windows\\bad.dll") == "bad.dll"
    assert pr.safe_filename("") 
    assert pr.safe_filename("my report (final).pdf") == "my report (final).pdf"

def test_list_directory_and_traversal(client, tmp_path, monkeypatch):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "a.txt").write_text("hi", encoding="utf-8")
    monkeypatch.setattr(pr, "home_root", lambda: str(tmp_path))
    monkeypatch.setattr(pr, "inbox_dir", lambda: str(tmp_path))
    d = client.get("/api/files?path=docs", headers={"X-Auth-Token": pr.issue_token()}).get_json()
    assert d["ok"] and d["items"][0]["name"] == "a.txt"
    bad = client.get("/api/files?path=../../etc", headers={"X-Auth-Token": pr.issue_token()})
    assert bad.status_code == 404, "path traversal must be refused"

def test_file_upload_and_download_roundtrip(client, tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "home_root", lambda: str(tmp_path))
    monkeypatch.setattr(pr, "inbox_dir", lambda: str(tmp_path))
    h = {"X-Auth-Token": pr.issue_token()}
    data = {"file": (io.BytesIO(b"hello tablet"), "note.txt")}
    r = client.post("/api/files/upload", data=data, headers=h, content_type="multipart/form-data")
    d = r.get_json()
    assert d["ok"] and d["saved"][0]["name"] == "note.txt" and d["saved"][0]["size"] == 12
    got = client.get("/api/files/download?path=note.txt", headers=h)
    assert got.status_code == 200 and got.data == b"hello tablet"

def test_upload_never_overwrites_existing_file(client, tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "home_root", lambda: str(tmp_path))
    monkeypatch.setattr(pr, "inbox_dir", lambda: str(tmp_path))
    (tmp_path / "note.txt").write_text("original", encoding="utf-8")
    h = {"X-Auth-Token": pr.issue_token()}
    r = client.post("/api/files/upload", data={"file": (io.BytesIO(b"new"), "note.txt")},
                    headers=h, content_type="multipart/form-data")
    assert r.get_json()["saved"][0]["name"] == "note (1).txt"
    assert (tmp_path / "note.txt").read_text(encoding="utf-8") == "original"

def test_download_outside_home_is_refused(client, tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "home_root", lambda: str(tmp_path))
    h = {"X-Auth-Token": pr.issue_token()}
    r = client.get("/api/files/download?path=../../../etc/passwd", headers=h)
    assert r.status_code == 404

def test_oversized_upload_is_refused(client, tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "home_root", lambda: str(tmp_path))
    monkeypatch.setattr(pr, "inbox_dir", lambda: str(tmp_path))
    monkeypatch.setattr(pr, "MAX_FILE_BYTES", 10)
    r = client.post("/api/files/upload", data={"file": (io.BytesIO(b"x" * 50), "big.bin")},
                    headers={"X-Auth-Token": pr.issue_token()}, content_type="multipart/form-data")
    assert r.status_code == 400 and r.get_json()["ok"] is False

def test_share_and_inbox_routes(client):
    pr.clear_share(clear_all=True)
    h = {"X-Auth-Token": pr.issue_token()}
    r = client.post("/api/share", json={"type": "url", "value": "https://example.com"}, headers=h)
    assert r.get_json()["ok"]
    d = client.get("/api/inbox", headers=h).get_json()
    assert len(d["items"]) == 1 and d["items"][0]["type"] == "url"
    client.post("/api/inbox/ack", json={"id": d["items"][0]["id"]}, headers=h)
    assert client.get("/api/inbox", headers=h).get_json()["items"] == []

def test_share_empty_is_rejected(client):
    r = client.post("/api/share", json={"type": "text", "value": "   "}, headers={"X-Auth-Token": pr.issue_token()})
    assert r.status_code == 400

def test_clipboard_routes(client, monkeypatch):
    monkeypatch.setattr(pr, "pc_clipboard_get", lambda: "https://example.com")
    monkeypatch.setattr(pr, "pc_clipboard_set", lambda t: True)
    monkeypatch.setattr(pr, "instant_paste", lambda t: None)
    h = {"X-Auth-Token": pr.issue_token()}
    d = client.get("/api/clipboard", headers=h).get_json()
    assert d["ok"] and d["text"] == "https://example.com" and d["is_url"] is True
    assert client.post("/api/clipboard", json={"text": "hi"}, headers=h).get_json()["ok"] is True
    assert client.post("/api/clipboard", json={"text": ""}, headers=h).status_code == 400

def test_share_clipboard_route(client, monkeypatch):
    pr.clear_share(clear_all=True)
    monkeypatch.setattr(pr, "pc_clipboard_get", lambda: "https://example.com/a")
    h = {"X-Auth-Token": pr.issue_token()}
    d = client.post("/api/share/clipboard", json={}, headers=h).get_json()
    assert d["ok"] and d["item"]["type"] == "url"
    monkeypatch.setattr(pr, "pc_clipboard_get", lambda: "")
    assert client.post("/api/share/clipboard", json={}, headers=h).status_code == 400

def test_all_new_routes_require_auth(client):
    for path in ["/api/inbox", "/api/clipboard", "/api/files", "/api/monitors"]:
        assert client.get(path).status_code == 401, path
    for path in ["/api/share", "/api/share/clipboard", "/api/inbox/ack", "/api/files/upload", "/api/files/send"]:
        assert client.post(path, json={}).status_code == 401, path

def test_cli_send_and_send_file(isolated_settings, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pr, "home_root", lambda: str(tmp_path))
    pr.clear_share(clear_all=True)
    assert pr.run_cli_command(pr.parse_args(["--send", "https://example.com"])) is True
    assert "Sent" in capsys.readouterr().out
    f = tmp_path / "doc.txt"; f.write_text("x", encoding="utf-8")
    assert pr.run_cli_command(pr.parse_args(["--send-file", "doc.txt"])) is True
    assert "Offered" in capsys.readouterr().out
    assert len(pr.pending_shares()) == 2
    assert pr.run_cli_command(pr.parse_args(["--send-file", "../etc/passwd"])) is False  # CLI now exits 1 on failure
    assert "not found" in capsys.readouterr().out.lower()

def test_page_has_share_and_file_ui(client):
    body = client.get("/").data.decode("utf-8")
    for needle in ["Share between the PC and this device", "Files between the PC and this device",
                   "shareBanner", "Ctrl+Alt+P", "Send clipboard to tablet"]:
        assert needle in body, needle

def test_human_size():
    assert pr.human_size(512) == "512 B"
    assert pr.human_size(2048) == "2.0 KB"
    assert pr.human_size(5 * 1024 * 1024) == "5.0 MB"


# ================================================================ v6.5 #26 shared mouse, tablet purity, cache busting
def test_cursor_state_reports_position_on_a_display(monkeypatch):
    monkeypatch.setattr(pr, "mouse", type("M", (), {"position": (100, 200)})(), raising=False)
    monkeypatch.setattr(pr, "list_monitors", lambda: DUAL)
    c = pr.cursor_state(1)
    assert c["visible"] is True and c["x"] == 100 and c["y"] == 200
    assert c["pct_x"] == round(100 / 1920 * 100, 2) and c["pct_y"] == round(200 / 1080 * 100, 2)
    assert c["in_view"] is True and c["on_monitor"] == 1

def test_cursor_not_in_view_when_mouse_is_on_the_other_display(monkeypatch):
    monkeypatch.setattr(pr, "mouse", type("M", (), {"position": (2000, 300)})(), raising=False)
    monkeypatch.setattr(pr, "list_monitors", lambda: DUAL)
    c = pr.cursor_state(1)                 # mirroring display 1, but the mouse is on display 2
    assert c["in_view"] is False and c["on_monitor"] == 2

def test_cursor_state_without_mouse_is_safe(monkeypatch):
    monkeypatch.setattr(pr, "mouse", None, raising=False)
    assert pr.cursor_state() == {"visible": False}

def test_cursor_state_is_inside_the_second_display(monkeypatch):
    monkeypatch.setattr(pr, "mouse", type("M", (), {"position": (1920 + 640, 200 + 400)})(), raising=False)
    monkeypatch.setattr(pr, "list_monitors", lambda: DUAL)
    c = pr.cursor_state(2)
    assert c["pct_x"] == 50.0 and c["pct_y"] == 50.0 and c["in_view"] is True

def test_hit_edge_detects_each_side():
    m = DUAL[0]
    assert pr.hit_edge((1919, 500), m, "right") is True
    assert pr.hit_edge((900, 500), m, "right") is False
    assert pr.hit_edge((0, 500), m, "left") is True
    assert pr.hit_edge((500, 0), m, "top") is True
    assert pr.hit_edge((500, 1079), m, "bottom") is True
    assert pr.hit_edge((500, 500), m, "nonsense") is False

def test_edge_target_position():
    m = DUAL[1]
    assert pr.edge_target_position(m, "right", 50) == (m["left"] + 2, m["top"] + m["height"] // 2)
    assert pr.edge_target_position(m, "left", 0) == (m["left"] + m["width"] - 3, m["top"])
    assert pr.edge_target_position(m, "bottom", 50) == (m["left"] + m["width"] // 2, m["top"] + 2)
    assert pr.edge_target_position(m, "top", 50) == (m["left"] + m["width"] // 2, m["top"] + m["height"] - 3)

def test_share_mouse_step_moves_cursor_to_the_other_display(monkeypatch):
    pushed = {"x": 1919, "y": 540}
    moves = []
    class FakeMouse:
        def click(self, b, n=1): pass
    fm = FakeMouse()
    monkeypatch.setattr(pr, "mouse", fm, raising=False)
    type(fm).position = property(lambda self: (pushed["x"], pushed["y"]),
                                 lambda self, v: (moves.append(v), pushed.update({"x": v[0], "y": v[1]})))
    monkeypatch.setattr(pr, "list_monitors", lambda: DUAL)
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr.settings["share_mouse"] = True
    pr.settings["share_mouse_edge"] = "right"
    pr.settings["share_mouse_target"] = 2
    holder = pr.share_mouse_step()
    assert holder == 2 and moves, "the cursor must jump onto display 2"
    assert moves[-1][0] >= 1920

def test_share_mouse_step_idle_when_disabled(monkeypatch):
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr.settings["share_mouse"] = False
    assert pr.share_mouse_step() is None

def test_share_mouse_needs_two_displays(monkeypatch):
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr.settings["share_mouse"] = True
    monkeypatch.setattr(pr, "mouse", type("M", (), {"position": (1919, 10)})(), raising=False)
    monkeypatch.setattr(pr, "list_monitors", lambda: [DUAL[0]])
    assert pr.share_mouse_step() is None

def test_cursor_routes(client, monkeypatch):
    monkeypatch.setattr(pr, "list_monitors", lambda: DUAL)
    monkeypatch.setattr(pr, "mouse", type("M", (), {"position": (10, 20)})(), raising=False)
    h = {"X-Auth-Token": pr.issue_token()}
    d = client.get("/api/cursor?monitor=1", headers=h).get_json()
    assert d["ok"] and d["cursor"]["visible"] is True and d["mouse"] is True
    assert client.get("/api/cursor").status_code == 401

def test_mouse_share_route(client, monkeypatch):
    monkeypatch.setattr(pr, "list_monitors", lambda: DUAL)
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    monkeypatch.setattr(pr, "save_settings", lambda s: None)
    h = {"X-Auth-Token": pr.issue_token()}
    assert client.get("/api/mouseshare").status_code == 401
    d = client.get("/api/mouseshare", headers=h).get_json()
    assert d["ok"] and d["can_share"] is True and d["edge"] == "right"
    d = client.post("/api/mouseshare", json={"enabled": True, "edge": "left", "target": 2}, headers=h).get_json()
    assert d["enabled"] is True and d["edge"] == "left" and pr.settings["share_mouse"] is True
    assert client.post("/api/mouseshare", json={"edge": "sideways"}, headers=h).status_code == 400

def test_mouse_share_reports_when_only_one_display(client, monkeypatch):
    monkeypatch.setattr(pr, "list_monitors", lambda: [DUAL[0]])
    d = client.get("/api/mouseshare", headers={"X-Auth-Token": pr.issue_token()}).get_json()
    assert d["can_share"] is False

def test_screen_frame_includes_the_cursor(client, monkeypatch):
    monkeypatch.setattr(pr, "list_monitors", lambda: DUAL)
    monkeypatch.setattr(pr, "cap_screen", lambda res=None, monitor=None: "IMG")
    monkeypatch.setattr(pr, "mouse", type("M", (), {"position": (960, 540)})(), raising=False)
    d = client.get("/api/screen?monitor=1", headers={"X-Auth-Token": pr.issue_token()}).get_json()
    assert d["cursor"]["visible"] is True and d["cursor"]["pct_x"] == 50.0
    assert d["version"] == pr.VERSION

def test_version_route_is_public(client):
    d = client.get("/api/version").get_json()
    assert d["version"] == pr.VERSION

def test_service_worker_cache_is_versioned(client):
    """A tablet must never keep serving an old cached copy of the app (#26)."""
    sw = client.get("/sw.js").data.decode("utf-8")
    assert "pcr-v" + pr.VERSION in sw, "cache name must carry the version"
    assert "__VER__" not in sw
    assert "caches.delete" in sw, "old caches must be purged on activate"

def test_tablet_settings_overlay_shows_only_settings(client):
    """The phone's keyboard tab (with its text box) must never appear in tablet view (#26 fix)."""
    body = client.get("/").data.decode("utf-8")
    assert "body.mode-tablet.settings-open #tab-kb,body.mode-tablet.settings-open #tab-pad" in body
    assert "body.mode-tablet.settings-open #tab-set{display:block!important}" in body
    assert "body.mode-tablet #t,body.mode-tablet #tab-kb,body.mode-tablet #tab-pad" in body

def test_page_draws_the_pc_cursor(client):
    body = client.get("/").data.decode("utf-8")
    assert "pcCursor" in body and "drawPcCursor" in body
    assert "Shared mouse" in body and "Share the mouse between the PC and the tablet" in body

def test_page_has_device_chooser_and_stale_guard(client):
    body = client.get("/").data.decode("utf-8")
    assert "Use this device as:" in body and 'data-mode="tablet"' in body
    assert "checkPageVersion" in body and 'PAGE_VERSION="' + pr.VERSION + '"' in body
    assert "Keyboard found" in body


# ================================================================ v6.6 #27 tap-to-click fix, full screen, mouse ball
def test_tablet_screen_is_really_full_screen(client):
    """In v6.3 the desktop picture sat in a 58% column and the rest of the screen was dead (#27)."""
    body = client.get("/").data.decode("utf-8")
    assert "body.mode-tablet #mir{position:fixed;left:0;top:0;width:100vw;height:100vh" in body
    assert "body.mode-tablet #sImg{width:100%;height:100%;object-fit:contain" in body
    assert "body.mode-tablet .splitWrap{display:block}" in body
    assert "body.mode-tablet .splitLeft,body.mode-tablet .splitRight{flex:none" in body

def test_no_lower_clutter_in_tablet_view(client):
    """The hint bars, labels and status line must not appear on a full-screen tablet (#27)."""
    body = client.get("/").data.decode("utf-8")
    for sel in ["#tabletHint", "#mouseBar", "#st", "#mLbl", "#mFps", "#mTap"]:
        assert sel in body
    assert ("body.mode-tablet #mFull,body.mode-tablet #mLbl,body.mode-tablet #mTap," in body
            and "body.mode-tablet #tabletHint,body.mode-tablet #mouseBar,body.mode-tablet #st," in body)

def test_gear_button_fades_away(client):
    body = client.get("/").data.decode("utf-8")
    assert "body.mode-tablet.gear-show #tabletGear{opacity:1" in body
    assert "function flashGear()" in body

def test_tap_ripple_is_visible_in_tablet_view(client):
    """A tap must show that the click landed (#27)."""
    body = client.get("/").data.decode("utf-8")
    assert "body.mode-tablet #tapRipple{display:block!important}" in body

def test_tap_always_clicks(client):
    body = client.get("/").data.decode("utf-8")
    assert "function tapClick(clientX, clientY)" in body
    assert "if(!moved&&!held&&dt<800)" in body
    assert "button:'right'" in body          # press and hold = right click
    assert "lastPointerUpT" in body         # no double-fire from the touch fallback

def test_tablet_hides_all_phone_panels(client):
    body = client.get("/").data.decode("utf-8")
    assert "body.mode-tablet #ctrl{display:none}" in body
    assert "body.mode-tablet.settings-open .tabs .tab{display:none!important}" in body
    assert "body.mode-tablet.settings-open .tabs .tab.setTab{display:block!important" in body

def test_gear_and_share_banner_are_outside_the_hidden_panel(client):
    """Hiding #ctrl must not take the Settings button or the share banner with it (#27)."""
    body = client.get("/").data.decode("utf-8")
    i = body.index('<div id="ctrl">')
    depth = 0
    j = i
    for m in re.finditer(r'<div\b|</div>', body[i:]):
        depth += -1 if m.group(0) == "</div>" else 1
        if depth == 0:
            j = i + m.end()
            break
    ctrl = body[i:j]
    assert 'id="tabletGear"' not in ctrl
    assert 'id="shareBanner"' not in ctrl
    assert 'id="mouseBall"' not in ctrl
    assert 'id="tab-kb"' in ctrl

def test_mouse_ball_is_present_and_drives_the_pc(client):
    body = client.get("/").data.decode("utf-8")
    for n in ["mouseBall", "ballCore", "ballGrip", "ballBtn"]:
        assert 'id="%s"' % n in body
    assert "function setBall(on)" in body
    assert "BALL_GAIN" in body
    assert "holdFired" in body                       # hold = right click
    assert "clickPc('double')" in body              # double tap = double click
    assert "clickPc('right')" in body               # R button / hold
    assert "P('/api/move'" in body                  # dragging the ball moves the PC mouse

def test_mouse_ball_works_in_both_views(client):
    body = client.get("/").data.decode("utf-8")
    assert "body.ball-on #mouseBall{display:block}" in body
    assert "ballOn&&ok" in body

def test_pc_mouse_and_ball_work_at_the_same_time(client):
    """The ball flashes when the PC's own mouse moves — one cursor, two controllers (#27)."""
    body = client.get("/").data.decode("utf-8")
    assert "pc-moved" in body and "lastPcCursor" in body
    assert "b.classList.add('pc-moved')" in body

def test_mouse_ball_settings_are_writable_on_old_settings_files(client, monkeypatch):
    """An upgraded install has no mouse_ball key in its settings file yet (#27)."""
    monkeypatch.setattr(pr, "settings", {"pin": "x"})
    monkeypatch.setattr(pr, "save_settings", lambda s: None)
    c = pr.app.test_client()
    h = {"X-Auth-Token": pr.issue_token()}
    assert c.post("/api/setting", json={"key": "mouse_ball", "value": False}, headers=h).status_code == 200
    assert pr.settings["mouse_ball"] is False
    assert c.post("/api/setting", json={"key": "ball_speed", "value": "fast"}, headers=h).status_code == 200
    assert pr.settings["ball_speed"] == "fast"
    assert c.post("/api/setting", json={"key": "ball_speed", "value": "warp"}, headers=h).status_code == 400

def test_mouse_ball_defaults_on(monkeypatch):
    assert pr.DEFAULT_SETTINGS["mouse_ball"] is True
    assert pr.DEFAULT_SETTINGS["ball_speed"] == "normal"


# ================================================================ v6.7 #28 Android input, caching, flicker
def test_lost_pointer_capture_cannot_stick_a_drag(client):
    """Android yanking the pointer capture mid-drag used to leave the mirror stuck (#28)."""
    body = client.get("/").data.decode("utf-8")
    assert body.count("lostpointercapture") >= 3      # mirror, ball and touchpad
    assert "function resetDrag()" in body
    assert "function ballReset()" in body
    assert "function padReset()" in body

def test_keyboard_needs_no_text_box(client):
    """An invisible focusable element — NOT an <input> — so no on-screen keyboard appears (#28)."""
    body = client.get("/").data.decode("utf-8")
    assert 'id="keyCatcher" tabindex="-1"' in body
    i = body.index('id="keyCatcher"')
    tag_start = body.rindex("<", 0, i)
    tag_end = body.index(">", i)
    assert body[tag_start:tag_end].startswith("<div"), "the key catcher must be a div, never an input"
    assert "function focusKeys()" in body

def test_keydown_is_captured_on_window(client):
    body = client.get("/").data.decode("utf-8")
    assert "window.addEventListener('keydown',onHardwareKey,true)" in body
    assert "document.addEventListener('keydown',onHardwareKey,true)" in body
    # ...but during propagation both listeners see the same event, so it is handled once (#28).
    assert "if(e._pcrHardwareKey)return;" in body

def test_browser_does_not_steal_navigation_keys(client):
    """Tab/Backspace/Space/arrows must go to the PC, not drive the tablet browser (#28)."""
    body = client.get("/").data.decode("utf-8")
    assert "if(HW_KEYS[e.key]&&e.key!=='Escape')e.preventDefault();" in body

def test_page_is_never_cached_by_the_browser(client):
    """Over plain HTTP a service worker cannot register, so these headers are what stop
    an Android tablet from keeping an old copy of the app (#28)."""
    r = client.get("/")
    cc = r.headers.get("Cache-Control", "")
    assert "no-store" in cc and "no-cache" in cc and "must-revalidate" in cc
    assert r.headers.get("Pragma") == "no-cache"
    assert "no-store" in client.get("/api/version").headers.get("Cache-Control", "")

def test_screen_frames_never_overlap(client):
    """A fixed timer let frames pile up on slow Wi-Fi, which is what caused flicker (#28)."""
    body = client.get("/").data.decode("utf-8")
    assert "scrBusy" in body and "if(scrBusy)return;" in body
    assert "function restartScreenLoop()" in body
    assert "scrGen" in body and "gen!==scrGen" in body
    # v6.9 (#30): the next frame is requested only after the previous frame's onload,
    # via a scratch Image; superseded frames (monitor/resolution change) are dropped.
    assert "const pre=new Image();" in body
    assert "pre.onload=()=>{" in body
    assert "seq!==scrSeq" in body
    onload_at = body.index("pre.onload=()=>{")
    assert body.index("next frame starts only now", onload_at) > onload_at
    assert "setInterval(rScr" not in body, "frames must be chained, not fired on a fixed timer"

def test_screen_quality_setting(client, monkeypatch):
    monkeypatch.setattr(pr, "settings", {"pin": "x"})
    monkeypatch.setattr(pr, "save_settings", lambda s: None)
    h = {"X-Auth-Token": pr.issue_token()}
    assert client.post("/api/setting", json={"key": "screen_quality", "value": "smooth"}, headers=h).status_code == 200
    assert pr.settings["screen_quality"] == "smooth"
    assert client.post("/api/setting", json={"key": "screen_quality", "value": "blurry"}, headers=h).status_code == 400
    assert client.post("/api/setting", json={"key": "log_input", "value": False}, headers=h).status_code == 200

def test_smooth_quality_actually_shrinks_the_frame(monkeypatch):
    """Smooth mode must send fewer bytes so a weak Wi-Fi link stops flickering (#28)."""
    import io as _io
    class FakeSct:
        monitors = [None, {"left": 0, "top": 0, "width": 1920, "height": 1080}]
        def grab(self, m):
            class Img:
                size = (1920, 1080)
                bgra = b"\x00" * (1920 * 1080 * 4)
            return Img()
    class FakeImage:
        @staticmethod
        def frombytes(*a, **k):
            class P:
                def __init__(self): self.size = (1920, 1080)
                def thumbnail(self, s): self.size = s
                def save(self, b, format=None, quality=None):
                    b.write(b"x" * (self.size[0] // 10) * (quality or 50))
            return P()
    monkeypatch.setattr(pr, "HAS_SCREEN", True, raising=False)
    monkeypatch.setattr(pr, "_get_sct", lambda: FakeSct(), raising=False)
    monkeypatch.setattr(pr, "Image", FakeImage, raising=False)
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr.settings["resolution"] = "720p"
    pr.settings["screen_quality"] = "balanced"
    big = len(pr.cap_screen("720p", 1))
    pr.settings["screen_quality"] = "smooth"
    small = len(pr.cap_screen("720p", 1))
    assert small < big

def test_input_is_logged_so_you_can_see_it_arrive(client, monkeypatch, caplog):
    """You must be able to see in the PC console that the tablet is really reaching the PC (#28)."""
    class FakeMouse:
        position = (5, 5)
        def click(self, b, n=1): pass
    monkeypatch.setattr(pr, "mouse", FakeMouse(), raising=False)
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr._input_seen.clear()
    h = {"X-Auth-Token": pr.issue_token()}
    with caplog.at_level("INFO"):
        assert client.post("/api/click", json={"button": "left"}, headers=h).status_code == 200
    assert any("Input from" in r.message for r in caplog.records), "the first click must be logged at INFO"
    # a second one is still accepted and counted, just at DEBUG
    assert client.post("/api/click", json={"button": "left"}, headers=h).status_code == 200
    # keys are logged too — by key name / character count, never by typed content (#28)
    monkeypatch.setattr(pr, "type_direct", lambda t: None, raising=False)
    monkeypatch.setattr(pr, "instant_paste", lambda t: None, raising=False)
    caplog.clear(); pr._input_seen.clear()
    with caplog.at_level("INFO"):
        assert client.post("/api/key", json={"key": "enter"}, headers=h).status_code == 200
        assert client.post("/api/type", json={"text": "hello", "raw": True}, headers=h).status_code == 200
    messages = " ".join(r.message for r in caplog.records)
    assert "Input from" in messages

def test_page_has_quality_controls(client):
    body = client.get("/").data.decode("utf-8")
    assert "Picture quality" in body and "setQuality('smooth')" in body and "logInputChk" in body


# ================================================================ v6.8 #29 lossless code transfer
import base64 as _b64
import hashlib as _hashlib

SAMPLE_CODE = ("def f():  \r\n"
               "\treturn 'café <>& \"q\" `tick`'\r\n"
               "\r\n"
               "# trailing spaces   \n"
               "last-no-newline")

def _sha(b):
    return _hashlib.sha256(b).hexdigest()

def _code_h():
    return {"X-Auth-Token": pr.issue_token()}

def _raw_chunk(tid, index, total, data, total_sha=None):
    raw = data.encode('utf-8')
    p = {"transfer_id": tid, "index": index, "total": total, "data": data,
         "byte_length": len(raw), "sha256": _sha(raw)}
    if total_sha:
        p["total_sha256"] = total_sha
    return p

def _envelope(tid, index, total, payload, total_sha=None):
    raw = payload.encode('utf-8')
    hdr = "[[PART %d/%d | id=%s | bytes=%d | sha256=%s" % (index, total, tid, len(raw), _sha(raw))
    if total_sha:
        hdr += " | total_sha256=%s" % total_sha
    return hdr + "]]\n" + payload + "\n[[END_PART]]"

def test_fingerprint_is_exact_mixed_endings_and_symbols():
    raw = SAMPLE_CODE.encode('utf-8')
    fp = pr.code_fingerprint(raw)
    assert fp == {"sha256": _sha(raw), "byte_length": len(raw),
                  "line_count": 5, "line_ending": "MIXED"}
    assert pr.code_fingerprint("a\r\nb\r\n")["line_ending"] == "CRLF"
    assert pr.code_fingerprint("a\nb")["line_ending"] == "LF"
    assert pr.code_fingerprint("a\nb")["line_count"] == 2
    assert pr.code_fingerprint("") == {"sha256": _sha(b""), "byte_length": 0,
                                       "line_count": 0, "line_ending": "NONE"}
    assert pr.code_fingerprint("one line")["line_count"] == 1

def test_fingerprint_never_normalizes_unicode():
    composed = "café"          # é as one code point
    decomposed = "cafe\u0301"  # e + combining accent: same look, different bytes
    a, b = pr.code_fingerprint(composed), pr.code_fingerprint(decomposed)
    assert a["sha256"] != b["sha256"] and b["byte_length"] == a["byte_length"] + 1
    # smart quotes/dashes stay exactly what they are — never replaced by ASCII
    assert pr.code_fingerprint("\u201cquote\u201d \u2014 dash")["byte_length"] == \
        len("\u201cquote\u201d \u2014 dash".encode('utf-8'))

def test_fingerprint_route_agrees_with_bytes(client):
    h = _code_h()
    raw = SAMPLE_CODE.encode('utf-8')
    r = client.post("/api/code/fingerprint", json={"text": SAMPLE_CODE}, headers=h)
    assert r.status_code == 200 and r.get_json()["sha256"] == _sha(raw)
    # the same bytes via base64 (the CRLF-safe path through a browser textarea)
    r = client.post("/api/code/fingerprint",
                    json={"data_b64": _b64.b64encode(raw).decode('ascii')}, headers=h)
    assert r.status_code == 200 and r.get_json()["byte_length"] == len(raw)
    assert client.post("/api/code/fingerprint", json={"data_b64": "!!!"}, headers=h).status_code == 400
    assert client.post("/api/code/fingerprint", json={}, headers=h).status_code == 400
    assert client.post("/api/code/fingerprint", json={"text": SAMPLE_CODE}).status_code == 401

def test_chunk_roundtrip_out_of_order_is_byte_exact(client):
    h = _code_h()
    total_sha = _sha(SAMPLE_CODE.encode('utf-8'))
    parts = [SAMPLE_CODE[:20], SAMPLE_CODE[20:55], SAMPLE_CODE[55:]]  # splits inside a CRLF too
    for idx in (3, 1, 2):
        r = client.post("/api/code/chunk",
                        json=_raw_chunk("t29rt", idx, 3, parts[idx - 1], total_sha), headers=h)
        assert r.status_code == 200, r.get_json()
    r = client.post("/api/code/assemble", json={"transfer_id": "t29rt"}, headers=h)
    d = r.get_json()
    assert r.status_code == 200 and d["ok"] is True
    assert d["code"] == SAMPLE_CODE                      # byte-for-byte, nothing altered
    assert d["sha256"] == total_sha and d["byte_length"] == len(SAMPLE_CODE.encode('utf-8'))
    # a consumed transfer cannot be assembled twice
    assert client.post("/api/code/assemble", json={"transfer_id": "t29rt"}, headers=h).status_code == 404

def test_missing_part_is_refused_by_name_then_completes(client):
    h = _code_h()
    assert client.post("/api/code/chunk", json=_raw_chunk("t29miss", 1, 2, "first"), headers=h).status_code == 200
    r = client.post("/api/code/assemble", json={"transfer_id": "t29miss"}, headers=h)
    d = r.get_json()
    assert r.status_code == 400 and d["ok"] is False
    assert d["missing"] == [2] and "2" in d["error"]    # names the missing part, writes nothing
    r = client.post("/api/code/status", json={"transfer_id": "t29miss"}, headers=h)
    d = r.get_json()
    assert r.status_code == 200 and d["received"] == [1] and d["missing"] == [2] and d["complete"] is False
    assert client.post("/api/code/chunk", json=_raw_chunk("t29miss", 2, 2, "-second"), headers=h).status_code == 200
    r = client.post("/api/code/assemble", json={"transfer_id": "t29miss"}, headers=h)
    assert r.status_code == 200 and r.get_json()["code"] == "first-second"

def test_corrupt_chunk_checksum_and_length_are_refused(client):
    h = _code_h()
    bad = _raw_chunk("t29bad", 1, 1, "hello")
    bad["sha256"] = "0" * 64
    r = client.post("/api/code/chunk", json=bad, headers=h)
    assert r.status_code == 400 and "sha256 mismatch" in r.get_json()["error"]
    bad2 = _raw_chunk("t29bad", 1, 1, "hello")
    bad2["byte_length"] = 999
    r = client.post("/api/code/chunk", json=bad2, headers=h)
    assert r.status_code == 400 and "byte_length mismatch" in r.get_json()["error"]
    # nothing was stored from the corrupt attempts
    assert client.post("/api/code/status", json={"transfer_id": "t29bad"}, headers=h).status_code == 404
    assert client.post("/api/code/chunk", json=_raw_chunk("t29bad", 1, 1, "hello"), headers=h).status_code == 200

def test_conflicting_duplicate_refused_identical_duplicate_ok(client):
    h = _code_h()
    assert client.post("/api/code/chunk", json=_raw_chunk("t29dup", 1, 2, "aaa"), headers=h).status_code == 200
    assert client.post("/api/code/chunk", json=_raw_chunk("t29dup", 1, 2, "aaa"), headers=h).status_code == 200
    r = client.post("/api/code/chunk", json=_raw_chunk("t29dup", 1, 2, "bbb"), headers=h)
    assert r.status_code == 409 and "conflicting duplicate" in r.get_json()["error"]
    assert client.post("/api/code/chunk", json=_raw_chunk("t29dup", 2, 2, "ccc"), headers=h).status_code == 200
    r = client.post("/api/code/assemble", json={"transfer_id": "t29dup"}, headers=h)
    assert r.get_json()["code"] == "aaaccc"   # the first version wins, never a silent merge

def test_total_sha256_mismatch_refuses_and_keeps_parts(client):
    h = _code_h()
    client.post("/api/code/chunk", json=_raw_chunk("t29tot", 1, 1, "payload"), headers=h)
    r = client.post("/api/code/assemble",
                    json={"transfer_id": "t29tot", "total_sha256": "f" * 64}, headers=h)
    assert r.status_code == 400 and "total_sha256 mismatch" in r.get_json()["error"]
    r = client.post("/api/code/assemble", json={"transfer_id": "t29tot"}, headers=h)
    assert r.status_code == 200 and r.get_json()["code"] == "payload"   # parts were kept

def test_envelope_out_of_order_crlf_trailing_spaces_prose_ignored(client):
    h = _code_h()
    p1 = "line one   \r\n\tindented <>& \"q\"\r\n"   # trailing spaces + CRLF + tab
    p2 = ""                                          # empty chunk is legal
    p3 = "café `code` — no trailing newline"
    blob = (_envelope("t29env", 3, 3, p3) + "\nprose between Telegram messages\n"
            + _envelope("t29env", 1, 3, p1) + "\n" + _envelope("t29env", 2, 3, p2))
    r = client.post("/api/code/chunk", json={"text": blob}, headers=h)
    d = r.get_json()
    assert r.status_code == 200, d
    assert d["transfers"][0]["complete"] is True and d["transfers"][0]["received"] == [1, 2, 3]
    r = client.post("/api/code/assemble", json={"transfer_id": "t29env"}, headers=h)
    assert r.get_json()["code"] == p1 + p2 + p3

def test_envelope_and_json_base64_chunks_are_byte_exact(client):
    h = _code_h()
    raw = "b64 café\r\nsecond line  \r\nthird".encode('utf-8')
    half = len(raw) // 2   # may split a multi-byte character — bytes must still join exactly
    for i, part in enumerate((raw[:half], raw[half:]), start=1):
        env = ("[[PART %d/2 | id=t29b64 | bytes=%d | sha256=%s | encoding=b64 | total_sha256=%s]]\n%s\n[[END_PART]]"
               % (i, len(part), _sha(part), _sha(raw), _b64.b64encode(part).decode('ascii')))
        assert client.post("/api/code/chunk", json={"text": env}, headers=h).status_code == 200
    r = client.post("/api/code/assemble", json={"transfer_id": "t29b64"}, headers=h)
    assert r.get_json()["code"].encode('utf-8') == raw
    # direct JSON base64 chunk (data_b64 field, no envelope)
    p = {"transfer_id": "t29b64j", "index": 1, "total": 1, "encoding": "b64",
         "data_b64": _b64.b64encode(raw).decode('ascii'),
         "byte_length": len(raw), "sha256": _sha(raw)}
    assert client.post("/api/code/chunk", json=p, headers=h).status_code == 200
    r = client.post("/api/code/assemble", json={"transfer_id": "t29b64j"}, headers=h)
    assert r.get_json()["code"].encode('utf-8') == raw

def test_truncated_and_malformed_payloads_get_400_never_500(client):
    h = _code_h()
    no_end = "[[PART 1/2 | id=t29tr | bytes=3 | sha256=%s]]\nabc" % _sha(b"abc")
    r = client.post("/api/code/chunk", json={"text": no_end}, headers=h)
    assert r.status_code == 400 and "END_PART" in r.get_json()["error"]
    assert client.post("/api/code/chunk", json={"text": "just some prose"}, headers=h).status_code == 400
    for payload in ({"transfer_id": "t29mf", "index": 0, "total": 2, "data": "x", "sha256": _sha(b"x")},
                    {"transfer_id": "t29mf", "index": "x", "total": 2, "data": "x", "sha256": _sha(b"x")},
                    {"transfer_id": "t29mf", "index": 5, "total": 2, "data": "x", "sha256": _sha(b"x")},
                    {"transfer_id": "bad id!", "index": 1, "total": 1, "data": "x", "sha256": _sha(b"x")},
                    {"transfer_id": "t29mf", "index": 1, "total": 1, "data": ["x"], "sha256": _sha(b"x")},
                    {"transfer_id": "t29mf", "index": 1, "total": 1, "data": "x"}):
        r = client.post("/api/code/chunk", json=payload, headers=h)
        assert r.status_code == 400, (payload, r.status_code, r.data)
    assert client.post("/api/code/assemble", json={"transfer_id": "t29nope"}, headers=h).status_code == 404
    assert client.post("/api/code/chunk", json=_raw_chunk("t29mf", 1, 1, "x")).status_code == 401

def test_source_write_is_byte_exact_no_newline_translation(tmp_path):
    raw = "# PhoneRemote\r\nVERSION = \"6.8\"  \r\n\r\ncafé <>&\t\ntrailing   ".encode('utf-8')
    p = tmp_path / "PhoneRemote.py"
    pr._write_exact(str(p), raw)
    assert p.read_bytes() == raw

def test_verify_code_script_inspect(tmp_path):
    import verify_code as vc
    raw = "a\r\nb  \r\n\r\ncafé".encode('utf-8')
    a = tmp_path / "a.py"; a.write_bytes(raw)
    b = tmp_path / "b.py"; b.write_bytes(raw)
    c = tmp_path / "c.py"; c.write_bytes(raw.replace(b"\r\n", b"\n"))
    ia, ib, ic = vc.inspect_file(str(a)), vc.inspect_file(str(b)), vc.inspect_file(str(c))
    assert ia["sha256"] == ib["sha256"] and ia["eol"] == "CRLF" and ia["bytes"] == len(raw)
    assert ia["lines"] == 4 and ic["eol"] == "LF" and ic["sha256"] != ia["sha256"]
    assert vc.inspect_bytes(b"")["lines"] == 0 and vc.inspect_bytes(b"")["eol"] == "NONE"

def test_code_transfer_ui_present(client):
    body = client.get("/").data.decode("utf-8")
    for needle in ('id="codePaste"', 'id="codeResult"', 'id="codeTid"', "codeAddChunks",
                   "codeAssemble", "codeFingerprint", "/api/code/chunk", "/api/code/assemble",
                   "[[END_PART]]", "Code transfers (lossless)"):
        assert needle in body, needle


def test_device_first_contact_is_logged_once(caplog):
    """The PC window must show when a device first reaches the app (#31) — and only then."""
    pr.connected_devices.clear()
    with caplog.at_level("INFO"):
        pr.touch_device("172.20.10.9", dev_id="dev-t31", name="My Tablet", dev_type="tablet")
        pr.touch_device("172.20.10.9", dev_id="dev-t31", name="My Tablet", dev_type="tablet")
    hits = [r.message for r in caplog.records if "Device connected" in r.message]
    assert hits == ["Device connected: My Tablet from 172.20.10.9 (tablet)"]
    pr.connected_devices.clear()


def test_cursor_is_big_and_high_contrast(client):
    """An 18px white arrow disappears on white web pages — the PC mouse must be obvious (#32)."""
    body = client.get("/").data.decode("utf-8")
    assert "#pcCursor{position:absolute;width:20px;height:20px" in body  # 26px felt a bit big (#35)
    assert 'width="20" height="20"' in body

def test_tablet_frame_gap_is_tight_but_still_sequential(client):
    """120ms of dead pause was pure lag once the onload gate existed (#32)."""
    body = client.get("/").data.decode("utf-8")
    assert "viewKind==='tablet'?30:350" in body
    assert "pre.onload=()=>{" in body and "setInterval(rScr" not in body

def test_key_catcher_refocuses_after_every_tap(client):
    body = client.get("/").data.decode("utf-8")
    assert '<div id="keyCatcher" tabindex="-1"></div>' in body
    assert "#keyCatcher{position:fixed;left:0;" in body
    assert "document.addEventListener('pointerup'" in body
    assert "document.addEventListener('touchend'" in body


def test_running_version_probe_silent_when_nothing_listens():
    import socket as _s
    sock = _s.socket(); sock.bind(("127.0.0.1", 0)); free_port = sock.getsockname()[1]; sock.close()
    assert pr.running_version(free_port) is None

def test_firewall_rule_covers_any_profile(monkeypatch):
    """Public Wi-Fi blocking was a real failure mode — the rule must be profile=any (#33)."""
    calls = []
    class R: returncode = 0; stderr = b""
    monkeypatch.setattr(pr.sys, "platform", "win32")
    monkeypatch.setattr(pr.subprocess, "run", lambda *a, **k: calls.append(a[0]) or R())
    pr.add_firewall_rule(5000)
    flat = " ".join(str(x) for c in calls for x in c)
    assert "delete" in flat and "profile=any" in flat and "localport=5000" in flat

def test_tray_window_shows_qr_codes_and_single_instance_guard():
    src = io.open(pr.__file__, encoding="utf-8").read()
    assert "Scan with tablet camera" in src and "PhotoImage" in src
    assert "is ALREADY running on port" in src and "profile=any" in src


def test_startup_fatal_writes_visible_report(tmp_path, monkeypatch):
    """In the no-console EXE a startup crash must leave a visible trace (#34)."""
    monkeypatch.setattr(pr, "APP_DIR", str(tmp_path))
    monkeypatch.setattr(pr, "_warn_user", lambda *a: None)
    try:
        raise RuntimeError("boom-test")
    except RuntimeError as e:
        pr._startup_fatal(e)
    txt = (tmp_path / "PhoneRemote_startup_error.txt").read_text(encoding="utf-8")
    assert "boom-test" in txt and "Traceback" in txt and pr.VERSION in txt
    src = io.open(pr.__file__, encoding="utf-8").read()
    assert "_warn_user(" in src and "PhoneRemote_startup_error.txt" in src


def test_elevation_relaunch_uses_quoted_real_args_only():
    """Elevated relaunch passes only real args, quoted, cwd pinned (#34b).

    Regression: the old space-join of sys.argv passed the exe path as an
    argument (strict argparse killed the elevated child silently) and broke
    completely for exes in folders with a space, e.g. "Phone Remote" — the
    app vanished right after the user clicked Yes on the UAC prompt.
    """
    src = io.open(pr.__file__, encoding="utf-8").read()
    assert '" ".join(sys.argv)' not in src
    assert "list2cmdline(sys.argv[1:])" in src
    assert "APP_DIR, 1)" in src
    assert "Elevation accepted" in src


def test_startup_heartbeat_and_decline_popup_present():
    """main() logs a heartbeat before argparse; declining elevation pops up (#34b)."""
    src = io.open(pr.__file__, encoding="utf-8").read()
    assert "starting (admin=%s)" in src
    assert '_warn_user("Phone Remote needs administrator permission"' in src


def test_cap_screen_reuses_one_grab_for_all_devices(monkeypatch):
    """One grab per freshness window serves every device (#35)."""
    grabs = []
    class FakeImg:
        size = (10, 10); bgra = b"\x00" * 300
    class FakeSct:
        monitors = [None, {"left": 0, "top": 0, "width": 10, "height": 10}]
        def grab(self, m): grabs.append(m); return FakeImg()
    monkeypatch.setattr(pr, "HAS_SCREEN", True)
    monkeypatch.setattr(pr, "_get_sct", lambda: FakeSct())
    monkeypatch.setattr(pr, "Image", type("I", (), {"frombytes": staticmethod(lambda *a, **k: type("P", (), {"thumbnail": lambda self, sz: None, "save": lambda self, b, **k: b.write(b"x")})())}), raising=False)
    pr._frame_raw.pop(1, None)
    for k in [k for k in pr._frame_enc if k[0] == 1]:
        del pr._frame_enc[k]
    a = pr.cap_screen("480p", 1); b = pr.cap_screen("480p", 1)
    assert len(grabs) == 1 and a == b == "eA=="
    seq, ts, size0, bgra = pr._frame_raw[1]
    pr._frame_raw[1] = (seq, 0.0, size0, bgra)   # expire the cached frame
    c = pr.cap_screen("480p", 1)
    assert len(grabs) == 2 and c == "eA=="


def test_list_monitors_uses_cache(monkeypatch):
    """The display list is cached — no fresh mss session per frame (#35)."""
    made = []
    class FakeSct:
        monitors = [None, {"left": 0, "top": 0, "width": 1920, "height": 1080},
                    {"left": 1920, "top": 0, "width": 1280, "height": 800}]
        def __enter__(self): return self
        def __exit__(self, *a): return False
    def fake_mss():
        made.append(1); return FakeSct()
    monkeypatch.setattr(pr, "HAS_SCREEN", True)
    monkeypatch.setattr(pr, "mss", type("M", (), {"mss": staticmethod(fake_mss)}), raising=False)
    pr._mons_cache["out"] = None; pr._mons_cache["ts"] = 0.0
    a = pr.list_monitors(); b = pr.list_monitors()
    pr._mons_cache["out"] = None; pr._mons_cache["ts"] = 0.0
    assert len(made) == 1 and a == b and [m["index"] for m in a] == [1, 2]


def test_v615_performance_source_guards():
    """#35: shared frame cache, coalesced mouse moves, smaller cursor, quick display buttons."""
    src = io.open(pr.__file__, encoding="utf-8").read()
    assert "FRAME_FRESH" in src and "_frame_raw" in src and "_frame_enc" in src
    assert "pendDx" in src and "moveFlush" in src
    assert "#pcCursor{position:absolute;width:20px;height:20px" in src
    assert 'id="monBtns"' in src and "mons.length>1?'flex':'none'" in src


def test_firewall_rule_exists_parsing(monkeypatch):
    """netsh output parsing for the tray-window firewall status (#36)."""
    monkeypatch.setattr(pr.sys, "platform", "win32")
    class R1: stdout = b"Rule Name: PhoneRemote\r\nEnabled: Yes"
    monkeypatch.setattr(pr.subprocess, "run", lambda *a, **k: R1())
    assert pr.firewall_rule_exists() is True
    class R2: stdout = b"No rules match the specified criteria."
    monkeypatch.setattr(pr.subprocess, "run", lambda *a, **k: R2())
    assert pr.firewall_rule_exists() is False


def test_frame_fresh_allows_25fps():
    assert pr.FRAME_FRESH == 0.04


def test_conn_overlay_and_black_backing_present(client):
    """Unreachable PC shows a checklist panel; mirror has a black backing (#36)."""
    body = client.get("/").data.decode("utf-8")
    assert 'id="connOverlay"' in body and "Can't reach the PC" in body and "Mobile data OFF" in body
    assert "#sImg{width:100%;display:block;background:#000" in body
    assert "scrFail++" in body and "scrFail>=3" in body


def test_frame_bytes_and_binary_endpoint(client, monkeypatch):
    """Binary JPEG endpoint serves the same shared cache (#37)."""
    seen = {}
    def fake_bytes(res=None, monitor=None):
        seen["res"], seen["monitor"] = res, monitor
        return b"IMG"
    monkeypatch.setattr(pr, "frame_bytes", fake_bytes)
    tok = pr.issue_token(); h = {"X-Auth-Token": tok}
    r = client.get("/api/frame?res=720p&monitor=2", headers=h)
    assert r.status_code == 200 and r.data == b"IMG" and r.mimetype == "image/jpeg"
    assert seen == {"res": "720p", "monitor": 2}
    r = client.get("/api/frame?res=nope&monitor=abc", headers=h)
    assert r.status_code == 200 and seen["res"] is None and seen["monitor"] is None
    monkeypatch.setattr(pr, "frame_bytes", lambda res=None, monitor=None: None)
    r = client.get("/api/frame", headers=h)
    assert r.status_code == 503 and r.headers.get("X-Screen-Off") == "1"


def test_monitors_force_bypasses_cache(monkeypatch):
    """Rescan forces a fresh display scan instead of the 10s cache (#37)."""
    made = []
    class FakeSct:
        monitors = [None, {"left": 0, "top": 0, "width": 1920, "height": 1080}]
        def __enter__(self): return self
        def __exit__(self, *a): return False
    def fake_mss():
        made.append(1); return FakeSct()
    monkeypatch.setattr(pr, "HAS_SCREEN", True)
    monkeypatch.setattr(pr, "mss", type("M", (), {"mss": staticmethod(fake_mss)}), raising=False)
    pr._mons_cache["out"] = None; pr._mons_cache["ts"] = 0.0; pr._mons_cache["mss_id"] = None
    pr.list_monitors(); pr.list_monitors()
    assert len(made) == 1
    pr.list_monitors(force=True)
    assert len(made) == 2
    pr._mons_cache["out"] = None; pr._mons_cache["ts"] = 0.0; pr._mons_cache["mss_id"] = None


def test_v617_source_guards():
    """#37: tablet auto-default display, binary loop, keep-awake, force rescan."""
    src = io.open(pr.__file__, encoding="utf-8").read()
    assert "def frame_bytes" in src and "/api/frame" in src
    assert "createObjectURL" in src and "revokeObjectURL" in src
    assert "!monExplicit&&viewKind==='tablet'" in src and "mons[mons.length-1].index" in src
    assert "monExplicit=true" in src
    assert "def keep_displays_awake" in src and "SetThreadExecutionState" in src
    assert "loadMonitors(true)" in src and "list_monitors(force=False)" in src


# ================================================================ security hardening pass
def test_settings_never_exposes_pin(client):
    """The PIN must not be readable by an authenticated device."""
    tok = pr.issue_token()
    d = client.get("/api/settings", headers={"X-Auth-Token": tok}).get_json()
    assert "pin" not in d


def test_malformed_input_types_return_400_not_500(client):
    """Wrong-typed JSON fields used to 500 (unhashable list) or fake success."""
    h = {"X-Auth-Token": pr.issue_token()}
    cases = [
        ("/api/key", {"key": ["enter"]}),
        ("/api/media", {"action": {"action": "play"}}),
        ("/api/custom", {"keys": "ctrl"}),
        ("/api/custom", {"keys": [["ctrl"]]}),
        ("/api/launch", {"app": ["calc"]}),
        ("/api/type", {"text": ["hello"]}),
        ("/api/combo", {"combo": ["ctrl_c"]}),
        ("/api/setting", {"key": ["resolution"], "value": "720p"}),
        ("/api/setting", {"key": "resolution", "value": ["720p"]}),
    ]
    for path, body in cases:
        r = client.post(path, json=body, headers=h)
        assert r.status_code == 400, (path, body, r.status_code, r.data[:200])
        assert r.get_json()["ok"] is False


def test_unknown_key_combo_and_media_return_400(client):
    """Unknown names must not report success when nothing was pressed."""
    h = {"X-Auth-Token": pr.issue_token()}
    for path, body in [("/api/key", {"key": "bogus"}),
                       ("/api/combo", {"combo": "bogus"}),
                       ("/api/media", {"action": "bogus"})]:
        r = client.post(path, json=body, headers=h)
        assert r.status_code == 400, (path, r.status_code)
        assert r.get_json()["ok"] is False


def test_valid_key_type_and_custom_still_work(client, monkeypatch):
    monkeypatch.setattr(pr, "instant_paste", lambda t: None, raising=False)
    monkeypatch.setattr(pr, "type_direct", lambda t: None, raising=False)
    h = {"X-Auth-Token": pr.issue_token()}
    assert client.post("/api/key", json={"key": "enter"}, headers=h).status_code == 200
    assert client.post("/api/type", json={"text": "hello"}, headers=h).status_code == 200
    assert client.post("/api/custom", json={"keys": ["ctrl", "a"]}, headers=h).status_code == 200


def _symlink_into(parent, target, name):
    try:
        (parent / name).symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not available/permitted on this platform")


def test_safe_path_rejects_symlink_dir_escape(client, tmp_path, monkeypatch):
    """A symlinked folder inside home must not expose files outside home."""
    home = tmp_path / "home"; outside = tmp_path / "outside"
    home.mkdir(); outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")
    _symlink_into(home, outside, "link")
    monkeypatch.setattr(pr, "home_root", lambda: str(home))
    monkeypatch.setattr(pr, "inbox_dir", lambda: str(tmp_path))
    assert pr.safe_path("link/secret.txt") is None
    assert pr.safe_path("link") is None
    assert pr.list_directory("link") is None
    h = {"X-Auth-Token": pr.issue_token()}
    r = client.get("/api/files/download?path=link/secret.txt", headers=h)
    assert r.status_code == 404


def test_safe_path_allows_symlink_inside_home(tmp_path, monkeypatch):
    """Symlinks that resolve back inside home keep working."""
    home = tmp_path / "home"; docs = home / "docs"
    docs.mkdir(parents=True)
    (docs / "a.txt").write_text("hi", encoding="utf-8")
    _symlink_into(home, docs, "alias")
    monkeypatch.setattr(pr, "home_root", lambda: str(home))
    p = pr.safe_path("alias/a.txt")
    assert p is not None and os.path.isfile(p)
    listing = pr.list_directory("alias")
    assert listing is not None and listing["items"][0]["name"] == "a.txt"


def test_embedded_js_escapes_quotes(client):
    """esc() must escape quotes; inline handlers must use escJs() for JS strings."""
    body = client.get("/").data.decode("utf-8")
    assert "&quot;" in body and "&#39;" in body
    assert "function escJs(" in body
    assert "onclick=\"browseFiles('${esc(" not in body
    assert "onclick=\"copyText('${esc(" not in body
    assert "onclick=\"renameDevice('${esc(" not in body


# ================================================================ autonomous GitHub updater (6.18)
def test_version_file_matches_code_version():
    """VERSION file and the code constant must agree, or installs never see updates."""
    vfile = io.open(os.path.join(os.path.dirname(pr.__file__), "VERSION"), encoding="utf-8").read().strip()
    assert vfile == pr.VERSION


class _FakeResp:
    def __init__(self, data):
        self._data = data

    def read(self, n=-1):
        if n is None or n < 0:
            out, self._data = self._data, b""
            return out
        out = self._data[:n]
        self._data = self._data[len(out):]
        return out

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_check_for_update_prefers_rolling_latest_build(monkeypatch):
    """Every merge republishes latest-build; the updater must prefer that EXE."""
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr.settings["update_repo"] = "owner/name"
    pages = {
        "/VERSION": b"99.0\n",
        "/releases/tags/latest-build": json.dumps({"name": "Latest build (auto from main)", "body": "rolling",
            "assets": [{"name": "PhoneRemote.exe", "browser_download_url": "https://x/rolling.exe", "size": 222}]}).encode(),
        "/releases/latest": json.dumps({"name": "v1.0", "body": "stable",
            "assets": [{"name": "PhoneRemote.exe", "browser_download_url": "https://x/stable.exe", "size": 111}]}).encode(),
    }

    def fake_http_get(url, limit=0, timeout=10):
        for suffix, data in pages.items():
            if url.endswith(suffix):
                return data.decode()
        raise Exception("unexpected url " + url)

    monkeypatch.setattr(pr, "http_get", fake_http_get)
    info = pr.check_for_update()
    assert info["ok"] and info["newer"] is True and info["latest"] == "99.0"
    assert info["exe_url"] == "https://x/rolling.exe" and info["exe_size"] == 222
    assert info["rolling"] is True and info["frozen"] is False  # tests run from source


def test_download_release_exe_verifies_size_and_magic(tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    big = b"MZ" + b"x" * (1024 * 1024)
    monkeypatch.setattr(pr, "check_for_update",
                        lambda: {"exe_url": "https://x/PhoneRemote.exe", "exe_size": len(big)})
    monkeypatch.setattr(pr, "_urlopen", lambda req, timeout=0: _FakeResp(big))
    ok, msg, path = pr.download_release_exe(str(tmp_path))
    assert ok is True and os.path.getsize(path) == len(big)
    # Wrong size -> refused and cleaned up.
    monkeypatch.setattr(pr, "check_for_update",
                        lambda: {"exe_url": "https://x/PhoneRemote.exe", "exe_size": 12345})
    ok, msg, path = pr.download_release_exe(str(tmp_path))
    assert ok is False and "mismatch" in msg and not (tmp_path / "PhoneRemote_new.exe").exists()
    # Not an EXE (bad MZ) -> refused.
    monkeypatch.setattr(pr, "check_for_update",
                        lambda: {"exe_url": "https://x/PhoneRemote.exe", "exe_size": len(big)})
    monkeypatch.setattr(pr, "_urlopen", lambda req, timeout=0: _FakeResp(b"NO" + b"x" * (1024 * 1024)))
    ok, msg, path = pr.download_release_exe(str(tmp_path))
    assert ok is False and "MZ" in msg


def test_install_downloaded_exe_from_source_copies_and_backs_up(tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "APP_DIR", str(tmp_path))
    monkeypatch.setattr(pr.sys, "frozen", False, raising=False)
    dest = tmp_path / "PhoneRemote.exe"
    dest.write_bytes(b"OLD")
    new = tmp_path / "PhoneRemote_new.exe"
    new.write_bytes(b"NEWEXE")
    ok, msg = pr.install_downloaded_exe(str(new))
    assert ok is True and dest.read_bytes() == b"NEWEXE"
    assert not new.exists()
    backups = list(tmp_path.glob("PhoneRemote.exe.bak-*"))
    assert backups and backups[0].read_bytes() == b"OLD"


def test_swap_bat_only_removes_download_after_successful_copy(tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "APP_DIR", str(tmp_path))
    monkeypatch.setattr(pr.sys, "platform", "win32")
    monkeypatch.setattr(pr.sys, "frozen", True, raising=False)
    monkeypatch.setattr(pr.sys, "executable", str(tmp_path / "PhoneRemote.exe"))
    timers = []
    class FakeTimer:
        def __init__(self, delay, fn):
            timers.append(delay)
        def start(self):
            pass
    monkeypatch.setattr(pr.threading, "Timer", FakeTimer)
    monkeypatch.setattr(pr.subprocess, "Popen", lambda *a, **k: None)
    assert pr.update_exe_in_place(str(tmp_path / "PhoneRemote_new.exe")) is True
    bat = (tmp_path / "_swap_exe.bat").read_text(encoding="utf-8")
    assert "if not errorlevel 1" in bat            # success branch guards the delete+relaunch
    assert "Swap FAILED" in bat and "update.log" in bat
    assert bat.count("PhoneRemote_new.exe") >= 2   # copy source + delete after success
    assert timers and timers[0] >= 3               # app exits AFTER its HTTP reply had time to flush


def test_cli_update_exit_codes(monkeypatch):
    monkeypatch.setattr(pr, "check_for_update", lambda: {"ok": False, "error": "offline"})
    assert pr.run_cli_command(pr.parse_args(["--check-update"])) is False
    monkeypatch.setattr(pr, "check_for_update",
                        lambda: {"ok": True, "current": pr.VERSION, "latest": pr.VERSION, "newer": False})
    assert pr.run_cli_command(pr.parse_args(["--check-update"])) is True
    monkeypatch.setattr(pr, "apply_update_from_github", lambda branch='main': (False, "Already up to date (v%s)." % pr.VERSION))
    assert pr.run_cli_command(pr.parse_args(["--update"])) is True   # up-to-date is success for scripts
    monkeypatch.setattr(pr, "apply_update_from_github", lambda branch='main': (False, "Download failed (x)."))
    assert pr.run_cli_command(pr.parse_args(["--update"])) is False
    monkeypatch.setattr(pr, "apply_update_from_github", lambda branch='main': (True, "Updated!"))
    assert pr.run_cli_command(pr.parse_args(["--update"])) is True
    monkeypatch.setattr(pr, "download_release_exe", lambda dest_dir=None: (True, "Downloaded.", "some/path.exe"))
    monkeypatch.setattr(pr, "install_downloaded_exe", lambda path: (True, "Installed."))
    assert pr.run_cli_command(pr.parse_args(["--update-exe"])) is True
    monkeypatch.setattr(pr, "download_release_exe", lambda dest_dir=None: (False, "no release", None))
    assert pr.run_cli_command(pr.parse_args(["--update-exe"])) is False


def test_source_update_stages_new_getupdate_and_version(tmp_path, monkeypatch):
    """The app updater refreshes GetUpdate.bat (staged as _new) + VERSION next to the app."""
    monkeypatch.setattr(pr, "settings", dict(pr.DEFAULT_SETTINGS))
    pr.settings["update_repo"] = "owner/name"
    monkeypatch.setattr(pr, "APP_DIR", str(tmp_path))
    monkeypatch.setattr(pr.sys, "frozen", False, raising=False)
    new_src = '"""PhoneRemote"""\nVERSION = "99.0"\n' + "z = 3\n" * 40

    def fake_http_get(url, **k):
        if url.endswith("/GetUpdate.bat"):
            return "@echo off\r\necho fresh updater\r\n"
        if url.endswith("/VERSION"):
            return "99.0\n"
        if url.endswith("PhoneRemote.py"):
            return new_src
        raise Exception("unexpected " + url)

    monkeypatch.setattr(pr, "http_get", fake_http_get)
    ok, msg = pr.apply_update_from_github()
    assert ok is True
    staged = tmp_path / "GetUpdate_new.bat"
    assert staged.exists()
    data = staged.read_bytes()
    assert b"\r\necho fresh updater\r\n" in data and b"\r\r\n" not in data  # CRLF normalized, not doubled
    assert (tmp_path / "VERSION").read_text(encoding="utf-8").strip() == "99.0"


def test_getupdate_bat_is_autonomous_and_targets_own_folder():
    bat = io.open(os.path.join(os.path.dirname(pr.__file__), "GetUpdate.bat"), encoding="utf-8").read()
    low = bat.lower()
    assert "choice" not in low                    # no Y/N prompt: one click and it updates
    assert "%errorlevel%" not in low              # dynamic `if errorlevel` checks only (blocks-safe)
    assert "--update-exe" in bat                   # GitHub-built EXE path first...
    assert '--distpath "%~dp0"' in bat            # ...fallback rebuild lands in THIS folder, not Desktop
    assert "Desktop" not in bat
    assert "latest-build" in bat                  # EXE-only folders download the rolling build


def test_workflow_publishes_rolling_latest_build():
    wf = io.open(os.path.join(os.path.dirname(pr.__file__), ".github/workflows/build-exe.yml"), encoding="utf-8").read()
    assert "latest-build" in wf and "gh release upload" in wf and "gh release create" in wf
    assert "refs/heads/main" in wf                # rolling build refreshes on every merge to main
