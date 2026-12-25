# Phone Remote

Control your Windows PC from any phone browser — type, click, scroll, and see the screen. Works on iPhone (Safari), Android (Chrome), iPad, tablets, and any desktop browser on the same Wi-Fi or hotspot.

> **LAN-only by design.** Phone Remote runs a local web server on your PC (port 5000). It does **not** expose your PC to the internet. For internet access you'd need a tunnel (Cloudflare Tunnel, Tailscale, or ngrok) in front of it — see [Internet access](#internet-access).

## Quick start

1. **Install Python 3.12+** from <https://www.python.org> (tick "Add python.exe to PATH").
2. **Install dependencies:**
   ```bat
   pip install -r requirements.txt
   ```
3. **Run:**
   ```bat
   python PhoneRemote.py
   ```
   Or double-click `BuildEXE.bat` to build `PhoneRemote.exe` on your Desktop, then run that.
4. **On your phone**, open the URL shown in the PC window (e.g. `http://192.168.1.50:5000`) — or scan the QR code in Settings → Connection.
5. Enter the 6-digit PIN shown on the PC (only needed if you're *not* on the same Wi-Fi/hotspot — local devices auto-connect).

## Connecting from other devices

Phone Remote shows **all** of your PC's network addresses (Wi-Fi, Ethernet, hotspot). Open any of them on any device on the same network:

| Setup | What to do |
|---|---|
| **Same Wi-Fi** | Open the `192.168.x.x` URL on the phone/tablet. |
| **Phone hotspot** | Connect the PC to the phone's hotspot, then open the `192.168.43.x` (Android) or `172.20.10.x` (iPhone) URL. |
| **Ethernet + Wi-Fi** | Try each URL shown — one of them matches your device's network. |
| **Guest Wi-Fi / AP isolation** | Some routers block device-to-device traffic. Use a hotspot instead, or enable "AP isolation off" / "client isolation off" in router settings. |
| **Different network / internet** | Not supported directly. See [Internet access](#internet-access). |

> **Tip:** If the page looks stale after an update, hard-refresh (iOS: hold reload; Android: pull-to-refresh). The service worker now uses network-first for the main page.

## Touchscreen & mouse

- **Mirror image:** tap = left-click, drag = move cursor, double-tap = double-click, right-click (long-press / two-finger tap) = right-click, pinch = scroll/zoom.
- **Touchpad tab:** large drag area — drag to move, tap to click, two-finger drag to scroll. Buttons for Left / Right / Double-click and Scroll.
- **Keyboard tab:** type + SEND, Live Mode, Windows shortcuts, app launcher, media keys, custom combos.

## Settings

| Setting | What it does |
|---|---|
| Auto-Start with Windows | Starts when the PC boots (registry Run key). |
| Auto-Connect Local | Local Wi-Fi/hotspot devices skip the PIN (they still get a session token). |
| Background Mode | Closing the window minimizes to the tray. |
| Allow Remote (Internet) | Allows PIN-based access from non-local IPs. |
| Allow Local Network | Allows auto-connect on your LAN/hotspot. |
| Screen Mirror | Shows the PC screen on the phone. |
| Save History | Appends typed text to `PhoneRemote_history.txt`. |
| Resolution | Mirror quality: 480p / 720p / 768p / 1080p. |
| Monitor | Which display to mirror (1 = primary). |

## Updating

- **From the phone:** Settings → Update System → paste new `PhoneRemote.py` code → Apply. The app backs up the old file, syntax-checks the new one, rebuilds, and restarts.
- **From the PC:** replace `PhoneRemote.py`, then run `GetUpdate.bat` (or `BuildEXE.bat` for a fresh build).
- Backups are saved as `PhoneRemote.py.bak-<timestamp>`. Logs go to `PhoneRemote.log`.

## Internet access

Phone Remote binds to your LAN only. To reach it from outside your home network:

1. **Tailscale** (easiest, private): install Tailscale on PC + phone, open `http://<tailscale-ip>:5000`.
2. **Cloudflare Tunnel**: `cloudflared tunnel --url http://localhost:5000` (gives you a public HTTPS URL).
3. **ngrok**: `ngrok http 5000`.

In all cases keep the PIN on and treat the tunnel URL like a password.

## Security

- Every `/api/*` route requires a session token issued after PIN (or local auto-connect). Tokens expire after 12 hours.
- PIN attempts are rate-limited (5 failures → 60 s lockout per IP).
- `PhoneRemote_settings.json` (contains your PIN) and `PhoneRemote_history.txt` are **git-ignored** — never commit them. If you previously committed them, rotate your PIN and purge history from git.
- `/api/update` requires auth, backs up, and syntax-checks before replacing.
- Traffic is plain HTTP on your LAN. On untrusted Wi-Fi, use a tunnel with HTTPS.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Page won't load on phone | Check you're on the same Wi-Fi/hotspot; try each URL shown on the PC; check Windows Firewall allows port 5000 (the app adds a rule for all profiles on start). |
| Works on iPhone but not Android/other device | Open the correct IP for that device's network (see table above). Clear browser cache / hard-refresh. |
| "Cannot reach PC" | PC asleep? App running? Port 5000 blocked? Run `python PhoneRemote.py --no-admin` and check `PhoneRemote.log`. |
| Screen says "Screen loading..." | `mss`/Pillow missing? `pip install -r requirements.txt`. Check `PhoneRemote.log` for `cap_screen failed`. |
| Clicks land in the wrong place | Make sure you're tapping the *image* (not black bars). Fullscreen mode accounts for letterboxing. |
| PIN rejected | PIN changed? Check the PC window (PIN is shown there). Too many failures → wait 60 s. |
| App exits immediately | Declined UAC elevation? Run as Administrator, or `python PhoneRemote.py --no-admin`. Check `PhoneRemote.log`. |

## CLI

```bat
python PhoneRemote.py --host 0.0.0.0 --port 5000 --pin 123456
python PhoneRemote.py --no-admin --no-tray --no-firewall
```

## Project layout

```
PhoneRemote.py            # App (server + web UI + tray). Single-file for easy EXE builds.
BuildEXE.bat              # One-click EXE builder (pinned deps, logs to build.log).
GetUpdate.bat             # Rebuild after replacing PhoneRemote.py.
requirements.txt          # Pinned Python dependencies.
tests/                    # pytest suite.
PhoneRemote_settings.json # Local settings (git-ignored).
PhoneRemote_history.txt   # Typed history (git-ignored).
PhoneRemote.log           # Runtime log (git-ignored).
```

## Tests

```bat
pip install pytest
python -m pytest tests/ -v
```
