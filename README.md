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

> **Tip:** The main page is sent with `Cache-Control: no-store`, so reopening `http://<pc-ip>:5000` loads the current version even over plain HTTP. If an old home-screen icon still opens a stale copy once after updating, delete that icon and add it again.

## Device types: phone view vs tablet view

Phone Remote works out **what kind of device is connecting** and gives it the right interface.

| | Phone view | Tablet view |
|---|---|---|
| Who gets it | Phones (and desktops) automatically | Tablets automatically |
| What you see | Screen + every button | **Only the screen** - full display, nothing else |
| How you write | Text box + SEND TO PC | **You just type** - straight onto the PC |
| Phone button grids | yes | gone |
| Touchpad / key rows | yes | gone |

Detection uses the User-Agent **and** the device's real capabilities (touch points and screen size), so an iPad whose Safari claims to be a Mac is still recognised as a tablet. Android tablets (no "Mobile" in the User-Agent) are detected as tablets, Android phones as phones.

### Tablet view: it behaves like a computer, not a remote control

**There is no text box in tablet view, ever.** You do not click a box and you do not press Send — you simply type, and it goes straight to the PC. Settings opens as an overlay showing *only* Settings, so the phone's keyboard tab and its button grids can never appear.

**The desktop picture fills the whole screen.** No hint bars, no labels, no status line — the ⚙ button fades out of the way and comes back when you tap the bottom-right corner. **Tap anywhere on the picture to click there**, hold to right-click, drag to move the mouse.

Tablet mode is deliberately almost empty. The screen fills the tablet, and **there are no buttons, no text box and no Send button** - because you have a keyboard.

**Just type.** The keystrokes go directly to the PC, wherever the PC's cursor and focus happen to be - exactly as if the tablet's keyboard were plugged into the computer. There is no box to click first and nothing to submit. Letters are sent in small batches, Enter/Tab/arrows/Esc/F-keys are sent as real key presses, and Ctrl/Alt/Win combinations work. Typing in the app's own Settings boxes is never intercepted. Your clipboard is never touched.

On Android, the page keeps an **invisible focus catcher** (not a text box, and it never opens an on-screen keyboard) so Chrome delivers physical-keyboard events to the page. If a Bluetooth keyboard seems ignored after opening the page, tap the mirrored screen once; typing then goes straight to the PC.

A small hint sits in the corner (showing what you just typed) and a single gear opens Settings as an overlay, so the screen stays completely clear. To leave tablet view, use Settings -> *This Device* -> Phone.

### Using the tablet as another screen for the PC

Tablet view can show **any of your PC's displays**, not just the main one - so it becomes a second screen you can move your work onto.

1. Open Settings -> **This tablet IS a PC display** and pick *Display 1*, *Display 2*, ...
2. Tapping the screen puts the mouse on **that display** - at its real position in the Windows desktop. Dragging moves the mouse freely across **all** displays, so you can bring the mouse from the PC's screen onto the tablet and keep working there.
3. Your keyboard types wherever the focus is, so you can work on the tablet's screen directly, like a real computer.
4. The choice is remembered on the device.

**If the PC only has one display**, Windows has nothing extra to give the tablet, so it will show the same screen twice. To get genuinely *more* space you need Windows to have an extra display first - Settings -> *Only one display? Add a new screen for the tablet* explains how:

- install a free **virtual display driver** such as **Parsec VDD** or **spacedesk** on the PC, then press **Rescan displays**, or
- plug in a **second monitor**, or an **HDMI dummy plug**.

The new screen shows up as *Display 2* - pick it and the tablet becomes that screen.

## Sharing websites, information and files (PC <-> tablet)

Everything here runs over **your own Wi-Fi network** — nothing goes to the internet.

### Send a website from the PC to the tablet

The quickest way: copy a link on the PC (**Ctrl+C**), then press **Ctrl+Alt+P**. The page appears on the tablet by itself — tap *Open on this device* and it opens in the tablet's browser.

You can also:
- right-click the tray icon on the PC -> **Send clipboard to tablet**, or
- run `python PhoneRemote.py --send-clipboard`, `--send https://example.com`, or `--send-file Documents\report.pdf`.

The tablet can also ask for the PC's clipboard itself (Settings -> *Get PC clipboard*), and there is an *Open shared links automatically* switch if you want pages to open with no tap at all.

### Send things the other way

Settings -> **Share between the PC and this device**: send any link or text, or **Put text on PC clipboard** (optionally pasted straight into the PC). Whatever is shared arrives on **every** connected device as a banner.

### Transfer files both ways

- **Tablet -> PC:** Settings -> **Send files to the PC** (pick or drop several). They land in a `PhoneRemote` folder inside the PC's Downloads. Existing files are never overwritten.
- **PC -> tablet:** Settings -> **Get files from the PC** — browse the PC's home folder and tap *Save* on any file, or *Send* to offer it to all your devices for a one-tap download.

Security: the browser can only reach files inside your own home folder — `..`, absolute paths, drive letters and symlinks pointing outside are refused — every request needs the session token, filenames are sanitised and transfers are capped at 200 MB.

## Lossless code transfers (exact text, verified)

Code pasted or transferred between devices/AIs must not change. Settings → **📋 Code transfers (lossless)** keeps text **byte-for-byte**: UTF-8 as-is (no normalization, no smart quotes/dashes), tabs/spaces, trailing spaces, blank lines and CRLF vs LF all preserved.

- **🔍 Fingerprint** — shows the paste's `sha256`, byte length, line count and line ending. Compare with the sender's values: same sha256 = identical bytes.
- **Large code, split anywhere** — send it as JSON chunks to `POST /api/code/chunk`, or paste Telegram-style envelopes (any order, prose between messages is ignored):

  ```
  [[PART 1/3 | id=mycode | bytes=1234 | sha256=<hex>]]
  ...exact chunk text...
  [[END_PART]]
  ```

  Add `| encoding=b64` (payload is base64) or `| total_sha256=<hex>` to seal the whole transfer. Use base64 chunks when exact CRLF must survive a browser textarea paste.
- **✅ Assemble** refuses incomplete transfers and names the missing parts (e.g. "missing part(s) [2]") — nothing is saved half-way. Corrupt sha256/byte-length, conflicting duplicate parts and truncated chunks (no `[[END_PART]]`) are rejected with a clear error, never a crash and never a silent merge of unrelated files. The first version of a part always wins.
- The assembled result shows its fingerprint again. `Copy result` copies the exact text.
- Endpoints: `POST /api/code/fingerprint`, `POST /api/code/chunk`, `POST /api/code/status`, `POST /api/code/assemble` (all need the usual session token).
- Pasting new `PhoneRemote.py` source in Settings → Update System is byte-exact too, and the PC window logs the installed file's sha256.
- On the PC, `python verify_code.py original.py pasted.py` compares two files (bytes, lines, line endings, sha256) and exits 0 only on an exact match.

## The mouse ball — one mouse for the tablet and the PC at the same time

A **mouse ball** floats on the tablet's screen. It moves the **same PC mouse your PC's own mouse moves** — there is nothing to switch on, and both work together. When the PC's real mouse moves, the ball **flashes yellow**, so you can see them working at the same time.

| Do this | Happens |
|---|---|
| Drag the ball | Moves the PC mouse |
| Tap the ball | Click |
| Double-tap the ball | Double click |
| Hold the ball (or press **R**) | Right click |
| Two fingers on the ball | Scroll |
| Drag the green **✥** grip | Move the ball out of the way |

You can also just **tap the screen itself** to click exactly there, and **drag on the screen** to move the mouse. ⚙️ Settings → **The mouse ball** turns it on or off and sets its speed (*Slow / Normal / Fast*).

## Sharing the mouse between the PC and the tablet

**The PC's real mouse pointer is drawn on the tablet's screen**, so you can always see where the mouse is (the screen picture on its own never contained the cursor). Dragging on the tablet moves that same mouse.

To make one mouse travel between the two screens — like a single desk with two monitors:

1. Give the PC a second display (see the next section) and set the tablet to show it.
2. ⚙️ Settings → **Share the mouse between the PC and the tablet** → turn on **Shared mouse**.
3. Choose the **edge where the two screens touch** (right / left / top / bottom).

Now push the mouse against that edge of the PC screen and it appears on the tablet's screen at the same height — and keep going to come back. If Windows only has one display the panel says so, because there is nowhere for the mouse to travel yet.

## Making the tablet a true second screen (no extra hardware)

You do **not** need to buy a monitor. To drag a browser window off the PC screen onto the tablet, Windows simply needs an extra display to exist — and that can be created **in software**:

1. On the PC, install a free **virtual display driver** — **Parsec VDD** or **spacedesk**. (Settings -> *Only one display?* has a button that opens the download page on the PC, and another that opens Windows display settings.)
2. Press **Rescan displays**. *Display 2* appears in the list.
3. Pick *Display 2* -> **the tablet is now that screen**, over the Wi-Fi you already have.

Now drag any window (a browser, a folder, a document) off the PC screen onto the tablet, and work on it with the tablet's keyboard — because the mouse can travel across the whole desktop and the keyboard types wherever the focus is. Nothing here needs the internet.

## PhoneRemote9 — experimental stdlib second-screen app (`PhoneRemote9.py`)

Alongside the main app sits `PhoneRemote9.py`: a dependency-light rewrite (Python standard-library HTTP server) built around one idea — the tablet is a **real second display**, with smooth MJPEG video (`/stream`, one capture thread per display+quality serving every watching device), optional PC audio over the LAN (WASAPI loopback → Web Audio), and a shared-mouse edge jump between displays.

Run it next to the main app (pick a free port):

```
pip install mss pillow pynput pyaudio   # all optional; screen/input/sound degrade gracefully without them
python PhoneRemote9.py --port 5001
```

Honest differences from the main app: no tray icon, updater, clipboard sync or file upload (yet) — it's a focused second-screen remote. Security defaults differ too: only **loopback** auto-connects without the PIN; LAN auto-login stays off unless you start it with `--allow-local`. Settings (PIN, trusted devices, PIN lockout) persist in `%LOCALAPPDATA%\PhoneRemote9\` on Windows or `~/.config/PhoneRemote9/` elsewhere. It is **not** built by `BuildEXE.bat` — the EXE still comes from `PhoneRemote.py`.

## Several devices at the same time

**Yes — as many devices as you like can be connected at once**, and they all work together. Your tablet can be typing on the PC while a phone shows the screen, or two people can control the PC from two different rooms.

- ⚙️ Settings → **Connected right now** lists every device currently connected, with its type, view and IP address.
- Each device keeps **its own view mode** — tablet view on the tablet, phone view on the phone.
- Each device picks **its own mirror quality** (⚙️ Settings → *This device's mirror quality*): a tablet can watch 1080p while a phone watches 480p, at the same time, without changing the PC-wide setting.
- Everyone controls the same PC, so the last action wins — that is the intended behaviour when two places are used at once.

## Touchscreen & mouse

- **Mirror image:** tap = left-click, drag = move cursor, double-tap = double-click, right-click (long-press / two-finger tap) = right-click, pinch = scroll/zoom. Pointer capture is reset safely if Android interrupts a drag.
- **Touchpad tab:** large drag area — drag to move, tap to click, two-finger drag to scroll. Buttons for Left / Right / Double-click and Scroll.
- **Keyboard tab:** type + SEND, Live Mode, Windows shortcuts, app launcher, media keys, custom combos.

## Settings

| Setting | What it does |
|---|---|
| Auto-Start with Windows | Starts when the PC boots (registry Run key). |
| Auto-Connect Local | Local Wi-Fi/hotspot devices skip the PIN (they still get a session token). |
| Trusted-Device Auto-Login | Remembered devices log in without the PIN (on by default). |
| This Device → Auto / Phone / Tablet | Which interface this device gets. Remembered per device. |
| This device's mirror quality | This device's own 480p/720p/1080p, independent of other devices. |
| This tablet IS a PC display | Which PC screen this device shows, and where taps send the mouse. |
| Open shared links automatically | Open a page the moment the PC sends it, no tap needed. |
| Background Mode | Closing the window minimizes to the tray. |
| Allow Remote (Internet) | Allows PIN-based access from non-local IPs. |
| Allow Local Network | Allows auto-connect on your LAN/hotspot. |
| Screen Mirror | Shows the PC screen on the phone. |
| Save History | Appends typed text to `PhoneRemote_history.txt`. |
| Resolution | Mirror quality: 480p / 720p / 768p / 1080p. |
| Monitor | Which display to mirror (1 = primary). |
| Picture quality | Smooth / Balanced / Sharp. Choose **Smooth** if Wi-Fi flicker or stutter appears. |
| Show taps & keys on the PC | Logs arriving clicks, moves, keys and typed-character counts in the PC window (typed content is not logged). |
| Code transfers (lossless) | Fingerprint, receive and assemble exact code/chunks with sha256 verification (Settings section, not a tablet-view overlay). |

## Trusted devices (auto-login — no more PIN)

Enter the PIN once on a device, tick **“Remember this device”**, and it logs itself in from then on — on that browser, in every tab, after every PC restart, and even from a different network. You never type the PIN again on that device.

- **How it works:** the PC hands the browser a long random device key. The browser keeps it in `localStorage` **and** an HttpOnly cookie (`pcr_device`, valid 1 year), so new tabs, the installed home-screen app, and restarted browsers all auto-login. Only the **SHA-256 hash** of the key is stored on the PC (in `PhoneRemote_settings.json`), so the file can't be used to impersonate a device.
- **Which browsers are trusted:** each browser/profile is a separate device, because that's where the key lives. Tick “Remember this device” once in each browser you actually use (e.g. Chrome and Safari) — after that neither asks again.
- **Manage them:** ⚙️ Settings → **Trusted Devices** shows every trusted device with its last-seen time. Rename, remove one, or **Remove ALL trusted devices** to force the PIN everywhere again.
- **Lock it in a hurry:** toggle *Trusted-Device Auto-Login* off in Settings (all keys stop working immediately), or run `python PhoneRemote.py --forget-device all`.
- A trusted device skips the PIN **including over the internet** — that's the point. So only tick “Remember this device” on devices you own. Losing your phone? Remove it from Settings on another device, or run `--forget-device all` on the PC.

## Updating

There are three ways to update, from easiest to most manual.

**1. From the phone (easiest).** ⚙️ Settings → **Update System**:

- The panel shows your installed version and the latest version on GitHub automatically.
- **🔎 Check for updates** — ask GitHub right now.
- **⬇️ Update now** — downloads the new `PhoneRemote.py`, checks it compiles, backs up the old one, installs it and restarts the app. No CMD, no Notepad, no file copying.
- **💾 Download EXE** — fetches the ready-built `PhoneRemote.exe` and **installs it over the running copy automatically** (the app closes, swaps the EXE, and relaunches itself — no manual replacing). EXE builds now come from the rolling **latest-build** release that CI republishes on *every* merge to `main`, so an EXE install can always pull the newest build from GitHub without waiting for a tagged release. Source installs update with **⬇️ Update now** as before.

**2. From the PC, one command.**

```bat
python PhoneRemote.py --check-update     :: is there something newer?
python PhoneRemote.py --update           :: download + install the newest source from GitHub
python PhoneRemote.py --update-exe       :: download + install the newest built EXE from GitHub
GetUpdate.bat                            :: fully automatic: source update, then EXE download + install, then launch
```

**3. Manual (offline).** Paste new code in Settings → Update System → *Advanced: paste code manually* → Apply, or drop a `PhoneRemote_new.py` next to the app and run `GetUpdate.bat`.

Every update is safety-first: the download is size-capped, must contain a `VERSION` line, is **syntax-checked before installing**, and the previous file is kept as `PhoneRemote.py.bak-<timestamp>`. Your PIN, settings, history and **trusted devices are preserved across updates** — they live in separate files. Updates come from `https://github.com/Henon5/hmm`; change the source in Settings → Update System if you fork it.

## Getting the EXE

You don't have to build anything yourself.

- **Download it:** grab `PhoneRemote.exe` from the [latest release](https://github.com/Henon5/hmm/releases/latest), double-click, done. The same file is offered by the app's **💾 Download EXE** button.
- **How it gets there:** `.github/workflows/build-exe.yml` builds `PhoneRemote.exe` on GitHub's own Windows runners on every push to `main` and refreshes the rolling **`latest-build`** prerelease with it — that's the file the in-app updater and `GetUpdate.bat` pull, so EXE installs stay current on every merge. Push a tag to also publish it as a stable release:

  ```bat
  git tag v6.2 && git push origin v6.2
  ```

  GitHub builds the EXE (≈3 minutes) and attaches it to the release. You can also trigger it manually from the repo's **Actions → Build PhoneRemote.exe → Run workflow**.
- **Build it locally instead:** double-click `BuildEXE.bat` — it installs the pinned dependencies and puts `PhoneRemote.exe` on your Desktop (takes 3–5 min).
- **Updating an EXE install:** Windows won't let a running `.exe` overwrite itself, so the app downloads the new build as `PhoneRemote_new.exe`, then closes, swaps the file and relaunches itself in one step.

## Internet access

Phone Remote binds to your LAN only. To reach it from outside your home network:

1. **Tailscale** (easiest, private): install Tailscale on PC + phone, open `http://<tailscale-ip>:5000`.
2. **Cloudflare Tunnel**: `cloudflared tunnel --url http://localhost:5000` (gives you a public HTTPS URL).
3. **ngrok**: `ngrok http 5000`.

In all cases keep the PIN on and treat the tunnel URL like a password.

## Security

- Every `/api/*` route requires a session token issued after PIN, local auto-connect, or a trusted device key. Session tokens expire after 12 hours; trusted device keys last until you revoke them.
- Trusted device keys are 256-bit random; only their SHA-256 hash is stored, and comparisons are constant-time. Revoke any device from Settings or `--forget-device all`.
- Updates are pulled over HTTPS only, size-capped, syntax-checked, and require auth.
- PIN attempts are rate-limited (5 failures → 60 s lockout per IP).
- `PhoneRemote_settings.json` (contains your PIN) and `PhoneRemote_history.txt` are **git-ignored** — never commit them. If you previously committed them, rotate your PIN and purge history from git.
- `/api/update` requires auth, backs up, and syntax-checks before replacing.
- Traffic is plain HTTP on your LAN. On untrusted Wi-Fi, use a tunnel with HTTPS.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Page won't load on phone | Check you're on the same Wi-Fi/hotspot; try each URL shown on the PC; check Windows Firewall allows port 5000 (the app adds a rule for all profiles on start). The PC window logs `Device connected: … from …` when a device first reaches the app — if that line never appears, the tablet/phone is not reaching the PC (wrong/outdated IP address, different network, or firewall). |
| Works on iPhone but not Android/other device | Open the correct IP for that device's network (see table above). Clear browser cache / hard-refresh. |
| Works on hotspot but not on Wi-Fi router | (1) Scan the QR in the PC window labelled with your Wi-Fi address instead of typing an old hotspot IP. (2) Run the EXE as administrator once so the `profile=any` firewall rule is really added (the PC log says if it failed). (3) Check the router has no **AP/client isolation** (common on guest SSIDs) — that blocks tablet↔PC traffic while a hotspot works; turn it off or use the other SSID. (4) Both devices must show the same SSID name. Different-network/internet access still needs a tunnel (Tailscale/ngrok) — see [Internet access](#internet-access). |
| "already running on port 5000" / two copies do nothing | Only ONE Phone Remote can run at a time. Quit the running copy via its tray icon (right-click → Quit), delete extra `PhoneRemote.exe` copies until one remains on the Desktop, then start that one. The PC window title shows which version is actually running. The new copy now also pops up this explanation instead of exiting silently. |
| Double-clicking the EXE does nothing | (1) Look for the tray icon near the clock (`^`) — it may already be running in the tray. (2) Windows SmartScreen (unsigned download): **More info → Run anyway**. (3) Fully extract the zip to a Desktop folder first — don't run the exe from inside the zip or Downloads. (4) Quit any old copy (tray → Quit), then right-click the exe → **Run as administrator** → Yes once. (5) Check `PhoneRemote_startup_error.txt` and `PhoneRemote.log` next to the exe — share them if it still fails. If the log ends at "requesting elevation" with nothing after, you are on a pre-6.14 build with the broken elevated-relaunch: update to the latest release, or right-click the exe → **Run as administrator** → **Yes**. (6) Antivirus may quarantine an unsigned exe: check Windows Security → Virus & threat protection → Protection history. |
| Several devices connected → laggy, flickering, or the PC struggles | Update to the latest release: before v6.15 every device triggered its own full screen grab + JPEG encode (~30/sec per device). v6.15 captures once and shares the frame with all devices. On weaker laptops also prefer the "smooth" picture quality. |
| Second tablet/phone on "the same Wi-Fi" can't connect at all | (1) Turn OFF mobile data on the tablet — Android silently prefers mobile data when the Wi-Fi has no internet, making the PC unreachable. (2) Confirm the exact same Wi-Fi name (not _Guest/_5G variants) and turn any VPN off. (3) Router "AP/client isolation" must be OFF. (4) Check the PC window's Firewall line says allowed; if not, right-click the exe → Run as administrator → Yes once. The tablet now shows a "Can't reach the PC" checklist when fetches fail. |
| No sound from the tablet | By design: the mirror is sequential JPEG frames over HTTP and has no audio track. PC sound still plays from the PC speakers. Carrying PC audio to the tablet would need a WebRTC/H.264 engine (a future major version), not a setting. |
| Installed a virtual display driver (Parsec VDD) but the tablet still mirrors Display 1 | In the tablet page go to Settings → "🔄 Rescan displays" (a real rescan now), then pick Display 2 — or just reload the page: tablets auto-select the last display on first use when the PC has more than one (your explicit pick always wins). In Windows Settings → System → Display, set Display 2 to Extend (not Duplicate), scaling 100%, arranged beside Display 1. |
| "Cannot reach PC" | PC asleep? App running? Port 5000 blocked? Run `python PhoneRemote.py --no-admin` and check `PhoneRemote.log`. |
| Screen says "Screen loading..." | `mss`/Pillow missing? `pip install -r requirements.txt`. Check `PhoneRemote.log` for `cap_screen failed`. |
| Clicks land in the wrong place | Make sure you're tapping the *image* (not black bars). Fullscreen mode accounts for letterboxing. |
| PC mouse arrow hard to see on tablet | Move the PC's real mouse — the white arrow (20px, strong outline) should track it on the mirrored picture. If the picture itself is absent, see "Page won't load" above; if a red "input driver missing" banner shows on the tablet, reinstall/restart the EXE on the PC. |
| No sound / video feels like slides | The mirror is sequential JPEG frames (no audio track by design). For smoother motion use a stronger Wi-Fi/hotspot signal and **Picture quality → Smooth** on weak links; watch videos on the PC itself for sound. To use the tablet as a *second* screen without looking at the PC monitor, keep the PC display on (or add a free virtual display driver — Settings explains) and pick that display for the tablet. |
| Physical keyboard does nothing on Android tablet | Tap the mirrored screen once so the page receives focus. Then type: the PC window should show `Input from ... this device is reaching the PC`. If no line appears, check you opened the PC's current IP/port on the same hotspot/Wi-Fi. |
| Mirrored picture flickers/stutters | Open ⚙️ Settings → **Picture quality → Smooth**. Frames are sequential: the next frame is requested only after the previous one has loaded (`onload`), stale frames after a monitor/resolution change are dropped, and Smooth also sends smaller, lower-quality JPEGs. |
| Tablet still shows an old version after PC update | Close and reopen the page. The page now sends `no-store`; if an installed home-screen icon remains stale, delete it and add the page again. |
| PIN rejected | PIN changed? Check the PC window (PIN is shown there). Too many failures → wait 60 s. |
| App exits immediately | Declined UAC elevation? Run as Administrator, or `python PhoneRemote.py --no-admin`. Check `PhoneRemote.log`. |

## CLI

```bat
python PhoneRemote.py --host 0.0.0.0 --port 5000 --pin 123456
python PhoneRemote.py --no-admin --no-tray --no-firewall
python PhoneRemote.py --check-update         :: ask GitHub for a newer version
python PhoneRemote.py --update               :: install the newest version from GitHub
python PhoneRemote.py --list-devices         :: show trusted devices and their ids
python PhoneRemote.py --forget-device <id>   :: revoke one device ("all" revokes every one)
python PhoneRemote.py --send https://example.com   :: push a link to your devices
python PhoneRemote.py --send-clipboard    :: push whatever you just copied on the PC
python PhoneRemote.py --send-file Documents\report.pdf   :: offer a file to your devices
```

## Project layout

```
PhoneRemote.py            # App (server + web UI + tray). Single-file for easy EXE builds.
verify_code.py            # Compare two files byte-for-byte (sha256/bytes/lines/line endings).
VERSION                   # Latest published version (read by the in-app update check).
.github/workflows/        # CI that builds PhoneRemote.exe and publishes releases.
BuildEXE.bat              # One-click EXE builder (pinned deps, logs to build.log).
GetUpdate.bat             # Rebuild after replacing PhoneRemote.py.
requirements.txt          # Pinned runtime Python dependencies.
requirements-dev.txt      # Test/dev dependencies (adds pytest).
tests/                    # pytest suite.
PhoneRemote_settings.json # Local settings (git-ignored).
PhoneRemote_history.txt   # Typed history (git-ignored).
PhoneRemote.log           # Runtime log (git-ignored).
```

## Tests

```bat
pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

244 tests cover LAN/IP detection, device-type detection (iPad, iPadOS desktop mode, Android phone/tablet), view modes, several devices connected at once, per-device screen quality, Android keyboard/focus handling, lost pointer capture, no-store page headers, non-overlapping screen frames, picture-quality settings, lossless code transfer (exact CRLF/LF/unicode round-trips, sha256/byte-length refusal, out-of-order/missing/conflicting chunks, Telegram envelopes, base64 chunks, byte-exact source writes) and input logging, click mapping, auth tokens, PIN rate-limiting, trusted devices, the updater guards, and the API routes. `PhoneRemote9.py` has its own 23 tests (pure logic, shared-mouse teleporter, capture-thread lifecycle, audio fan-out and the HTTP layer with faked hardware). They run on any OS — `pynput`/`mss` are optional imports, so the suite works headless and in CI.
