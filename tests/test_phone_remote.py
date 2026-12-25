"""Tests for Phone Remote v6.0 (#15). Run: python -m pytest tests/ -v"""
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

def test_click_move_scroll_endpoints(client):
    tok = pr.issue_token()
    h = {"X-Auth-Token": tok}
    assert client.post("/api/click", json={"button": "left"}, headers=h).status_code == 200
    assert client.post("/api/move", json={"dx": 1, "dy": 1}, headers=h).status_code == 200
    assert client.post("/api/scroll", json={"dy": 3}, headers=h).status_code == 200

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
    assert "hash" not in pub[0] and set(pub[0]) == {"id", "name", "created", "last_seen"}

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
    assert pr.run_cli_command(pr.parse_args([])) is False

def test_index_renders_version_and_trust_ui(client):
    body = client.get("/").data.decode("utf-8")
    assert "Remember this device" in body
    assert "Trusted Devices" in body
    assert "Check for updates" in body
    assert "__VERSION__" not in body, "version placeholder must be substituted"
    assert pr.VERSION in body
