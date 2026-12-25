# Changelog

## 6.0 — 2026-12-25

### Connectivity
- Show **all** local IPs (Wi-Fi/Ethernet/hotspot) in the PC window + Settings, with copy buttons and QR code (#1).
- Fixed `is_local_client()` — proper /24 (and /16 for 10.x) subnet check via `ipaddress`, IPv6 `::ffff:` handling (#2).
- Firewall rule now covers all profiles (Private/Public) (#1).
- Service worker: network-first for `/`, `/manifest.json`, `/sw.js` — no more stale cached page (#3).

### Touchscreen / mouse
- Mirror: tap-to-click, drag-to-move, double-click, right-click (context menu), pinch-zoom/scroll, letterbox-aware coordinates, tap ripple feedback (#4, #11).
- New **Touchpad tab**: drag area + Left/Right/Double/Scroll buttons (#4).
- New endpoints: `/api/move`, `/api/scroll`; `/api/click` now supports `left`/`right`/`double` (#4).
- Cached `mss` instance, monitor selection, clamped coordinates (#11).

### Security
- Session-token auth on every `/api/*` (12 h TTL); PIN rate-limiting (5 fails → 60 s lockout); PIN cannot be changed via `/api/setting` (#5).
- `instant_paste()`: base64 PowerShell (no injection, full Unicode) + `pyperclip` fast path (#7).
- `launch_app()`: allowlist + `subprocess` (no Run-dialog keystrokes) (#8).
- `/api/update`: auth, 500 KB cap, syntax check, timestamped backup (#12).
- History XSS fixed via HTML escaping (#14).
- `.gitignore` for settings/history/log; rotate PIN if previously committed (#6).

### Reliability / DX
- Logging to `PhoneRemote.log` + console; no more bare `except: pass` (#10).
- `get_json(silent=True)` guards on all routes (#9).
- `load_settings()`: corrupt file is backed up, not silently wiped (#13).
- CLI args: `--host`, `--port`, `--pin`, `--no-admin`, `--no-tray`, `--no-firewall` (#18).
- `requirements.txt` with pinned versions (#17); `BuildEXE.bat`/`GetUpdate.bat` log to file (#19).
- Accessibility: scaling allowed, ≥44 px touch targets, ARIA labels (#20).
- `tests/` pytest suite (#15); `README.md` (#16).

## 5.0
- Initial single-file release (Flask + pynput + mss, PIN, screen mirror, history, settings, in-app updater).
