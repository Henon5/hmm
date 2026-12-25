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
