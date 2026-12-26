# Changelog

## Unreleased

### Security hardening: validated input, PIN no longer exposed, symlink-proof file jail
- **Malformed input no longer crashes or fakes success:** `/api/key`, `/api/media`, `/api/custom`, `/api/combo`, `/api/launch`, `/api/type` and `/api/setting` now validate field types (and known key/combo/media names) and return `400` instead of a 500 (`TypeError: unhashable type: 'list'`) or a false `{"ok": true}` for a press that never happened.
- **The PIN is no longer sent to devices:** `/api/settings` strips `pin` (changing it was already forbidden; now it cannot be read either). The PIN remains visible on the PC itself (tray menu / popup window).
- **File jail resolves symlinks fully:** `safe_path` now checks the fully-resolved path, so a symlinked folder inside home (`link/secret.txt` → outside) can no longer escape the jail for browsing or downloads. Symlinks that resolve back inside home still work.
- **Quote-safe UI escaping:** the page's `esc()` now also escapes `"` and `'`, and values placed inside inline `onclick` JavaScript strings (file/device names, shared text and links) go through a new `escJs()` — a filename like `O'Brien.pdf` no longer breaks its button or injects markup. Shared links are also scheme-checked (`http(s)://`) before becoming clickable.

### Added: `PhoneRemote9.py` — experimental stdlib second-screen app
- New standalone app (standard-library HTTP server, no Flask) implementing the reviewed v9 second-screen design with the review findings fixed: one capture thread per (display, quality) with per-thread `mss` handles, validated/bounded thread keys and idle shutdown; MJPEG `/stream` and single-frame `/api/screen` read the latest shared frame; WASAPI loopback audio fanned out to all listeners from one reader; shared-mouse edge jump whose off switch really disables it (and which works in both directions across the chosen boundary); loopback-only auto-login by default (`--allow-local` opts into LAN auto-login); Host-header validation; strict request validation returning `400`s; PIN lockout and trusted devices persisted across restarts; and a home-jailed file browser with **no** "open file on PC" execution endpoint.
- 23 new tests in `tests/test_phone_remote9.py` using faked capture/input/audio — no display or sound hardware needed. The main app, its EXE build and its test suite are unchanged.

### Autonomous GitHub updates that actually update (6.18)
- **Root cause fixed:** updates only ever happened when someone remembered to bump `VERSION` *and* push a `v*` tag — merges to `main` built artifacts but published no EXE and never looked newer than the installed app, so clicking Update always answered "already up to date". `VERSION` is bumped to **6.18** here, and CI now republishes a rolling **`latest-build`** EXE on every merge to `main`, which the in-app updater prefers over tagged releases.
- **EXE installs now self-update in one click:** Settings → Update System → **Download EXE** downloads the newest build, verifies its size/MZ header, swaps it over the running EXE via a detached helper (logged to `update.log`, old EXE kept if the swap fails) and relaunches — no manual download/rename/replace.
- **`GetUpdate.bat` is fully automatic now:** no Y/N prompt, no running the update twice; it updates the source first (which also stages the newest `GetUpdate.bat` as `GetUpdate_new.bat` for next time), then downloads and installs the newest EXE into its own folder and launches it, falling back to a local rebuild only if GitHub is unreachable. Progress is echoed on screen instead of vanishing into `build.log`.
- **CLI exit codes are real:** `--check-update` / `--update` / new `--update-exe` exit non-zero on failure (they always exited 0 before, which silently broke `GetUpdate.bat`'s error handling).

## 6.17 — 2026-12-25

### Tablet becomes the extra screen by default; binary frames (#37)
Adopting the genuinely good ideas from a community "v7/v8 second-screen" rewrite — after reviewing it carefully (its 0.35s frame cache caps at ~3 fps, its quality parameter is wired to the wrong name so the quality picker does nothing, and its single shared capture object is used from many threads, which mss does not support; we kept our faster, tested engine and took the good parts):
- **Tablets auto-select the last display:** when the PC has more than one display (e.g. a virtual Display 2 from Parsec VDD — Settings → "This tablet IS a PC display" already walks you through installing one), a tablet in tablet view now shows that last display on first use instead of mirroring Display 1. Phones still mirror the primary. Your explicit pick in Settings always wins.
- **Rescan displays now really rescans** (bypasses the 10s display cache), so a freshly installed virtual driver appears immediately.
- **Binary frame endpoint** (`/api/frame`, raw JPEG): the tablet loop now fetches binary frames instead of base64-in-JSON — ~25% less data and no base64/JSON decoding per frame on old tablets; the PC cursor rides its own tiny `/api/cursor` call. Same sequential onload-gated loop and shared capture cache; the JSON `/api/screen` endpoint remains unchanged for compatibility.
- **Virtual displays stay awake while watched:** on Windows, while a device is connected the app holds a display-required power state so an idle timeout cannot blank a virtual screen mid-session (released automatically when nobody is connected).


## 6.16 — 2026-12-25

### "Same Wi-Fi but no connection" is now explainable at a glance (#36)
- **Tablet "Can't reach the PC" panel:** when screen fetches fail repeatedly, the tablet now shows a plain-language panel with the checklist that actually fixes this (exact same Wi-Fi name incl. band, **mobile data OFF** — Android silently prefers mobile data when Wi-Fi has no internet, VPN off, app open on PC, router AP/client isolation off). It retries by itself and disappears when the PC is reachable again. Before, failures were silent retries behind a frozen picture.
- **PC window firewall status:** the tray window now states whether the Windows Firewall rule for Phone Remote is present; if it is missing it says so in orange with the one-time fix (right-click exe → Run as administrator → Yes). A missing rule is the classic reason a same-Wi-Fi tablet is blocked while a hotspot works.
- **Video:** shared capture raised from ~20 to ~25 fps (still one shared grab for all devices).
- **Old tablets:** the screen image now sits on a black backing, so frame swaps on slow decoders no longer flash a light background (perceived flicker).

### Still true (by design — being straight about limits)
- **Sound:** this mirror engine (sequential JPEG over HTTP) has no audio track and cannot carry PC sound to the tablet. PC audio still plays from the PC speakers as normal. Carrying sound would mean a different streaming engine (WebRTC/H.264) — a future major version, not a patch.
- **Mouse "lag" on old tablets** is mostly picture delay: the tap lands instantly, but an old tablet takes a few hundred ms to decode the returning picture. Picture quality → **Smooth** and sitting near the router helps the most.


## 6.15 — 2026-12-25

### Several devices at once no longer melt the PC (#35)
- **Shared frame cache:** before, every device poll (~30/sec per device) made the PC grab, convert, resize and JPEG-encode the whole screen again — with two or three devices that is 60–90+ full captures per second, hence the lag, screen flicker and crashes on a small laptop. Now one grab per display serves every device (at most ~20 grabs/sec per display in total), and each encoded size/quality is computed once per frame and shared.
- **Display list cached for 10 seconds:** listing displays used to create a fresh capture session twice per frame request; it is now cached (displays rarely change), removing more flicker/churn.
- **Mouse drags coalesced on the tablet:** pointermove events (60–120/sec) are batched into at most ~30 mouse updates/sec, so dragging feels smoother and stops flooding the PC.
- **PC cursor on the tablet is a bit smaller** (26px → 20px, same strong outline).
- **Quick display switch on the tablet view:** Display 1 / Display 2 / … buttons now sit right in the tablet pane (when the PC has more than one display), next to the existing Settings picker. Settings now also reminds: if both PC screens show the same picture, Windows is set to Duplicate — press **Win+P** on the PC and choose **Extend**, then pick that display on the tablet.
- Note on GPU use: screen capture already goes through the Windows display engine (DXGI/GDI); the bottleneck was repeating CPU JPEG work per device, which this release removes. Hardware H.264/WebRTC encoding would be a different streaming engine — not needed for this fix and not a good fit for a 1 GB GPU.


## 6.14 — 2026-12-25

### Fixed: app vanishing right after clicking Yes on the Windows prompt (#34b)
- Root cause found from a user's `PhoneRemote.log`: every launch ended at `Not admin; requesting elevation.` with nothing after. On **Yes**, the app re-launched itself as administrator but passed its startup arguments wrongly (its own exe path included, unquoted), so the elevated copy died instantly in argument parsing — no window, no error. An exe inside a folder with a space in its name (e.g. `Phone Remote`) guaranteed the failure. The relaunch now passes only the real arguments, properly quoted, with the working directory pinned to the exe folder.
- Declining the admin prompt now shows a popup explaining the app continues without admin and how to fix it properly (right-click → Run as administrator → Yes).
- Startup writes a heartbeat line first (`Phone Remote v6.14 starting (admin=...)`) so any future stall is pinpointed in the log.
- Workaround on v6.13: right-click `PhoneRemote.exe` → **Run as administrator** → **Yes** (bypasses the faulty relaunch entirely).


## 6.13 — 2026-12-25

### Startup failures are now visible instead of silent (#34)
- The EXE is built with no console, so "already running" and startup crashes used to look like *nothing happened* when double-clicking the exe. Now:
  - the one-copy guard pops up a plain-language warning (which version is already running + the fix) before exiting;
  - any other startup exception is logged, saved to **`PhoneRemote_startup_error.txt`** next to the exe, and shown in a popup.
- First-run reminder unchanged: Windows SmartScreen may warn about the unsigned download — click **More info → Run anyway** once. If a launch still does nothing, check the tray icon (the app may already be running there) and that file.


## 6.12 — 2026-12-25

### Scan-to-connect QR, one-copy rule, Wi-Fi firewall clarity (#33)
- **QR codes in the PC window:** the tray window now shows scan-me QR codes (one per address, labelled with the address) — point the tablet camera at the screen instead of typing a new `http://…` address every time the network/IP changes. (The in-page Settings QR remains for already-connected devices.)
- **Two copies, explained:** starting a second copy while one is already running now detects it (`GET /api/version` probe) and says so in plain language — quit the tray copy, keep only ONE `PhoneRemote.exe`, then start again — instead of both dying silently over port 5000. The window title/status always shows the running version, so "update stuck on v6.5" means an old copy is the one running.
- **Declining the admin prompt no longer vanishes the app:** elevation failure now logs the exact remedy (right-click EXE → Run as administrator once). Firewall-rule failures likewise log an error naming the public-Wi-Fi symptom and fix; the rule itself remains `profile=any` (Private+Public).
- Still true by design: connections only work device-to-PC on the **same** network (home Wi-Fi, hotspot, office LAN). For reaching it from a *different* network/internet you need a private tunnel such as Tailscale (Settings → Internet access explains). A router with "AP/client isolation" also blocks device-to-device traffic on its Wi-Fi while a hotspot works — turn isolation off or use the hotspot.


## 6.11 — 2026-12-25

### Smoother picture, clearer mouse, steadier keyboard (#32)
- **Less lag:** tablet frame gap cut from 120ms to 30ms. The onload-gated sequential loop (v6.9) already guarantees frames never overlap, so the old pause was pure added delay. On slow Wi-Fi the loop still waits for each frame — use **Smooth** quality there.
- **Mouse is actually visible:** the drawn PC cursor grows from 18px to 26px with a thicker outline and stronger shadow, so it no longer vanishes on white web pages.
- **Keyboard stays connected:** the invisible focus catcher sits at the screen edge (not 9999px off-screen), is no longer `aria-hidden`, and the page refocuses it after pointer-up/touch-end as well as pointer-down. Typing with a physical/Bluetooth keyboard needs no box and no click first (the on-screen touch keyboard, by Android design, only appears for real text fields — tablet view deliberately has none).
- Honest limit unchanged: the mirror is sequential JPEG frames, so there is **no audio track** and motion is a slideshow-smooth stream, not a true video. Smooth quality keeps it steady on weak Wi-Fi.


## 6.10 — 2026-12-25

### See the moment a device connects (#31)
- The PC window now logs `Device connected: <name> from <ip> (<type>)` the first time a tablet/phone reaches the app (at most once per device per 10 minutes of idleness — no spam). If that line never appears while you try to open the page on the tablet, the tablet is not reaching the PC at all: check the address shown in the PC window, that both devices are on the same hotspot/Wi-Fi, and that Windows Firewall allowed the app (first run as administrator helps).


## 6.9 — 2026-12-25

### Zero-flicker frame loop: render on `onload`, then fetch (#30)
- The mirror loop now decodes each frame in a scratch `Image` and swaps it into view **only in its `onload` handler**; the next frame is requested only after that. Before, the next fetch could start while the previous JPEG was still decoding, stacking overlapping frames on slow Wi-Fi — the visible flicker/strobe.
- Every frame carries a sequence number plus the restart generation: if the monitor or resolution changes mid-decode, the superseded frame is **dropped**, never drawn over the current one. The 4-second safety timeout and no-overlap guard are unchanged.


## 6.8 — 2026-12-25

### Lossless code transfer with verification (#29)
- **Exact-fidelity handling:** code moved between devices/AIs is never normalized, smart-quoted, entity-decoded or silently truncated — indentation, tabs, trailing spaces, blank lines, CRLF vs LF, symbols (`< > &`, quotes, backticks) and non-ASCII text survive byte-for-byte.
- **Fingerprint everywhere it matters:** `POST /api/code/fingerprint` and every transfer response report `sha256`, `byte_length`, `line_count` and `line_ending`, so a mismatch is caught immediately instead of two different files being merged silently.
- **Chunked/Telegram reassembly:** `POST /api/code/chunk` accepts JSON chunks or pasted `[[PART n/total | id=... | bytes=... | sha256=...]] ... [[END_PART]]` envelopes (raw or `encoding=b64`), in any order. `POST /api/code/assemble` joins them only when every part `1..total` is present and (if given) `total_sha256` matches; otherwise it refuses with the exact missing part numbers and keeps the parts. Corrupt checksums, wrong byte lengths, conflicting duplicate parts and truncated envelopes (missing `[[END_PART]]`) get clear 400/409 errors — never a 500, never a partial write.
- **Settings → 📋 Code transfers (lossless)** provides the same flow in the UI: paste, Fingerprint, Add chunk(s), Assemble, Copy result.
- **Manual code-paste updates are byte-exact now:** installing pasted `PhoneRemote.py` source writes binary bytes (no Windows newline translation) and logs the installed file's sha256/bytes/lines in the PC window.
- **`verify_code.py`** ships with the repo: `python verify_code.py original.py pasted.py` prints size/lines/line-endings/sha256 for both files and exits 0 only on an exact match.


## 6.7 — 2026-12-25

### Android tablet: physical keyboard now types directly, with no text box (#28)
- **Bug:** Android Chrome often delivers Bluetooth/USB keyboard events only to a focused element. The page had no focusable target, so keys could be lost even though the tablet was in tablet view.
- An **invisible focus catcher** (a `<div tabindex="-1">`, never an `<input>`) is focused after login, taps, window focus and returning to the tab. It shows nothing and never opens an on-screen keyboard.
- Keydown is captured on both `window` and `document`; a handled-once guard prevents the same propagated event from being sent twice.
- Typing still stops at real local fields (`<input>`/`<textarea>`) and while Settings is open. Tab, Backspace, Space and arrow keys are prevented from driving the tablet browser instead of the PC.

### Touch drags can no longer get stuck (#28)
- The mirror, mouse ball and phone touchpad now handle `lostpointercapture` as well as `pointercancel`. If Android takes the capture back mid-drag, all drag state resets, so the next tap works normally.
- Existing Pointer Events, `setPointerCapture`, `touch-action:none`, and `getBoundingClientRect()` coordinate mapping were already in place and are unchanged.

### The tablet always loads the current page (#28)
- `/` and `/api/version` now send `Cache-Control: no-store, no-cache, must-revalidate` (plus `Pragma`/`Expires` on the page). This matters on plain-HTTP LAN addresses such as `http://172.20.10.3:5000`, where a service worker cannot register and therefore cannot rescue a stale cached page.

### Screen mirroring no longer flickers from overlapping frames (#28)
- Frame requests are chained: the next `/api/screen` request starts only after the previous response settles, with a 4-second safety timeout. A generation check drops stale frames after a view/monitor restart.
- New **Settings → Picture quality** choices: **Smooth** (smaller frames/lower JPEG quality for weak Wi-Fi), **Balanced**, and **Sharp**.

### You can watch input arrive on the PC (#28)
- **Settings → Show taps & keys on the PC** is on by default. The first click/move/key/type from each device is logged at INFO (`Input from ... this device is reaching the PC`); later events are DEBUG. Typed content itself is never logged—only key names or character counts.

## 6.6 — 2026-12-25

### Fixed: tapping the tablet screen clicks again (#27)
- **Bug (regression from v6.3):** in tablet view the desktop picture was left inside a **58%-wide column** and the other 42% of the screen was empty — so taps almost anywhere did nothing. The picture now fills the whole tablet screen (`position:fixed`, 100vw × 100vh) and a tap clicks wherever you touch it, including the corners.
- A tap no longer needs to be perfectly steady: the drag threshold was raised from 10px to 18px and the click window to 800ms, so a slightly wobbly finger still clicks. Press and hold the picture = right click.
- Taps no longer depend on pointer events alone — a `touchend` fallback covers tablets that deliver touches without them, guarded so it can never fire a second click.
- **iPad/iPhone:** holding a finger on the picture used to open Safari's *Save Image* menu, which swallowed the touch. `-webkit-touch-callout:none`, `touch-action:manipulation` and `overscroll-behavior:none` stop that, and stop double-tap zoom and rubber-band scrolling.
- The tap ripple is visible again in tablet view, so a click visibly confirms itself.

### Tablet view is full screen, and nothing else (#27)
- No hint bars, no labels, no status line, no button rows — `#tabletHint`, `#mouseBar`, `#st`, `#mLbl`, `#mFps`, `#mTap`, `#hwBar`, `#kbdBar` and Live Mode are all hidden.
- The whole control panel is `display:none` in tablet view, so no phone panel can leak onto the tablet. The ⚙ Settings button and the share banner were moved out of that panel so they keep working; the ⚙ itself **fades out** after 3 seconds and reappears when you tap the bottom-right corner.
- Settings in tablet view now shows **only** the ⚙️ Settings tab — the Keyboard, Touchpad and History tab buttons are gone too.

### The mouse ball — one mouse for the tablet and the PC at the same time (#27)
- A floating **mouse ball** sits on the screen. **Drag it** to move the PC mouse, **tap** it to click, **double-tap** to double-click, **hold** it to right-click (or press its **R** button), **two fingers** to scroll, and drag its green **✥** grip to move the ball itself out of the way. It remembers where you left it.
- It drives the **very same PC cursor the PC's own mouse drives** — nothing to switch on. Whenever the PC's real mouse moves, the ball **flashes yellow**, so you can watch both working together.
- The PC cursor is drawn live on the tablet and refreshed ~5×/second (screen refresh doubled to ~2×/second in tablet view) so the shared mouse feels immediate.
- Works in **both** phone and tablet view. ⚙️ Settings → **The mouse ball** → on/off and speed (*Slow / Normal / Fast*, persisted on the PC).

### Fixed: the app said "Clicked" when it had not clicked (#27)
- `/api/click` and `/api/move` returned success even when the PC had no input driver, so the tablet claimed a click that never happened. They now answer `503` with a plain explanation, and the tablet shows a red banner — *"This PC cannot be controlled yet — the input driver is missing on the PC"* — instead of silently doing nothing.

## 6.5 — 2026-12-25

### Fixed: tablet view could still show the phone's text box (#26)
- **Bug:** opening Settings in tablet view revealed *every* tab page — including the phone's keyboard tab, with its "Type or use phone mic" text box and all the button grids. That is exactly what tablet view was supposed to remove. Now the overlay shows **only** Settings (`#tab-set`); the keyboard, touchpad and history tabs stay hidden.
- **Bug:** in tablet view a text box could still be reachable at all. `#t`, `#tab-kb`, `#tab-pad`, Live Mode and the install box are now forcibly hidden whenever the device is in tablet view.

### Fixed: the tablet could stay stuck on an old cached app (#26)
- The service worker's cache name was a fixed string (`pcr-v7`) that never changed between releases, and old caches were never deleted — so a tablet that had loaded an earlier version could keep showing it. The cache name now carries the version (`pcr-v6.5`), activation **deletes every older cache**, and open pages are refreshed.
- The page also compares its own version with `/api/version` and hard-reloads (clearing caches) when the PC is running something newer.

### Tablet view never feels like the phone (#26)
- **Choose the device type on the login screen**: *Use this device as: 📱 Phone / 📲 Tablet*, so a tablet can be set to tablet view immediately, without hunting through Settings.
- **A real keyboard switches the app by itself.** The first genuine key press on a touch device switches it to tablet view (with a message) — because a device with a keyboard attached should behave like a computer, not like the phone remote.

### Shared mouse between the PC and the tablet (#26)
- **The PC's real mouse pointer is now drawn on the mirror.** Screen capture never included the cursor, so you literally could not see the mouse from the tablet. `/api/screen` now returns the true cursor position (absolute and relative to the mirrored display, plus which display it is on) and every device draws it, dimmed when the mouse is on another display.
- **Edge-to-edge mouse sharing.** Turn on *Shared mouse* and choose the edge where the screens touch (right/left/top/bottom): push the PC cursor against that edge and it appears on the tablet's screen, keeping its relative height so the movement feels continuous. A background watcher handles the transfer without bouncing back and forth.
- New `/api/cursor` and `GET/POST /api/mouseshare`; the Settings panel explains it, and says plainly when Windows has only one display so there is nowhere for the mouse to travel yet.

## 6.4 — 2026-12-25

### Share websites and information between the PC and the tablet (#25)
- **Push from the PC to the tablet.** Press **Ctrl+Alt+P** on the PC (or right-click the tray icon -> *Send clipboard to tablet*, or run `PhoneRemote.py --send-clipboard`) and whatever you just copied — normally a web address — appears on the tablet by itself, ready to open in one tap. `--send <url>` and `--send-file <path>` work from the command line too.
- **Share links and text from any device** (Settings -> *Share between the PC and this device*). Incoming shares arrive on every connected device as a banner — in tablet view nothing is added to the screen unless something actually arrives.
- **Clipboard both ways**: read the PC clipboard on the tablet, or put text from the tablet onto the PC clipboard (optionally pasted straight in).
- Optional *Open shared links automatically* switch.

### Transfer files between the PC and the tablet (#25)
- **Tablet -> PC**: pick or drop files and they are saved in a `PhoneRemote` folder inside the PC's Downloads. Existing files are never overwritten (a `(1)` suffix is added).
- **PC -> tablet**: browse the PC's home folder from the tablet and save any file, or *Send* a file so every device gets a one-tap download.
- Security: the file browser is confined to the user's home folder — absolute paths, drive letters, `..` traversal and symlinks leading outside are refused (404) — every route requires auth, uploads are capped at 200 MB, and filenames are sanitised.

### Making the tablet a real second screen — without buying a monitor (#25)
- The in-app guide now says it plainly: **no extra hardware is needed**. A free *virtual display driver* (Parsec VDD / spacedesk) adds an extra screen to Windows in software, and the tablet shows it over the Wi-Fi you already have — then you can drag a browser window off the PC screen onto the tablet and work there.
- New buttons open the driver download page and Windows display settings on the PC (fixed, allowlisted targets only), plus *Rescan displays*.

## 6.3 — 2026-12-25

### Tablet mode is now literally just a screen (#24)
- **Every button is gone from tablet view.** No text box, no *SEND TO PC*, no key rows, no arrow pad, no click buttons, no Task Manager button. The mirror fills the whole tablet display like a real monitor.
- **Writing is direct — no box to click.** Whatever you type on the tablet's keyboard is typed on the PC, immediately, wherever the PC's cursor and focus are. There is nothing to focus and nothing to press Send on: the tablet behaves like a computer. Keystrokes are injected as real key events (`raw: true` -> `kb.type`), so your clipboard is never touched (the phone's Send box still pastes in one go for speed).
- The small bottom-left hint is the only thing on screen besides the picture; a single gear in the corner opens Settings as an overlay, keeping the screen clean.

### The tablet can be another display for the PC (#24)
- **Multi-monitor support.** New `/api/monitors` enumerates the PC's displays with their real position in the Windows desktop, and Settings -> *This tablet IS a PC display* lets you choose which one the tablet shows.
- **The mouse genuinely travels onto the tablet's screen.** Tapping the tablet now maps to an absolute point *inside that display's region of the desktop* (`map_pct_to_monitor`), and drags are clamped to the whole desktop instead of one screen, so you can move the mouse from the PC's monitor onto the tablet and work there.
- `/api/screen` returns the mirrored display's geometry, so taps are letterbox-correct on any screen shape.
- A trusted device remembers which display it is.
- In-app guidance (Settings -> *Only one display? Add a new screen for the tablet*) explains how to give Windows an extra display (a free virtual display driver such as Parsec VDD or spacedesk, a second monitor, or an HDMI dummy plug), plus a *Rescan displays* button.

## 6.2 — 2026-12-25

### Tablet mode + device detection (#23)
- **The app now knows what kind of device it is.** Detection uses the User-Agent *and* real capabilities (touch points + screen size), so an iPad running Safari in "desktop" mode — which claims to be a Mac — is still recognised as a tablet.
- **Two views:**
  - 📱 **Phone view** — everything, exactly as before (button grids, touchpad, tabs).
  - 📲 **Tablet view** — big screen mirror + keyboard only. All the phone button grids are hidden; the screen and keyboard sit side by side in landscape and stacked in portrait.
- **Physical keyboard support (the point of tablet mode).** Tap *⌨️ Use this keyboard* and your tablet's own keyboard types straight onto the PC: letters are batched into one request, Enter/Tab/Arrows/Esc/F-keys go through the key endpoint, and Ctrl/Alt/Win combinations work too. The page never steals keys while you are typing in its own text boxes.
- Tablet view also keeps a compact key row (Esc, Tab, Copy, Paste, Alt+Tab, Desktop, Lock), arrow keys, click buttons and Task Manager, plus a text box for when the keyboard is detached.
- **You choose:** Auto (detected) / Phone / Tablet, in Settings → *This Device*. The choice is remembered on the device itself, so your tablet always opens in tablet view and your phone in phone view.

### Several devices at the same time (#23)
- **Any number of devices can be connected at once** and control the PC together — a tablet and a phone, or two people in two places.
- Each device now has its own identity bound to its session token, so they no longer overwrite each other in the device list.
- **Per-device mirror quality:** every device picks its own resolution (Default/480p/720p/1080p) and it is sent with each frame request (`/api/screen?res=…&monitor=…`) without changing the PC-wide setting — a tablet can watch 1080p while a phone watches 480p simultaneously.
- New **Settings → Connected right now** panel lists every device currently connected, with its type, view and IP.
- Merely opening the login page no longer registers a device; only authenticated devices appear in the list.
- New endpoints: `GET/POST /api/device` (this device's type + view), richer `/api/devices` (the full connected list).
- Trusted devices now remember their `type` and `mode`, so a device returns in the view you chose for it.

### Fixes
- `/api/checklocal` now reports `mode` and `view` for remote devices too (was missing for untrusted internet clients).

## 6.1 — 2026-12-25

### Trusted-device auto-login (#21)
- Tick **“Remember this device”** when you enter the PIN and that device never asks again — every tab, every browser restart, every PC restart, and from any network.
- 256-bit random device key stored in the browser (`localStorage`) **and** in an HttpOnly 1-year cookie (`pcr_device`), so the installed home-screen app and new tabs log in by themselves.
- Only the **SHA-256 hash** of each key is stored on the PC (in `PhoneRemote_settings.json`) with constant-time comparison — the settings file can never be used to impersonate a device.
- New **⚙️ Settings → Trusted Devices** panel: list every device with last-seen time, rename, revoke one, or revoke all. “Trust this device” / “Forget this device” buttons.
- New `trust_devices` setting to switch auto-login off instantly (kills all device keys).
- New `/api/trust` (list/add/rename/revoke/revokeall); `/api/pin` and `/api/checklocal` accept a device key/cookie.
- Session tokens are now kept in `localStorage` (not just `sessionStorage`), so trusted devices survive closing the browser.
- CLI: `--list-devices`, `--forget-device <id>|all`.
- `--pin` comparison now constant-time (`hmac.compare_digest`).

### One-click updates + downloadable EXE (#22)
- **⚙️ Settings → Update System** now checks GitHub for a newer version, shows installed vs latest, and updates in one tap (`/api/update/check`, `/api/update/github`) — download, syntax-check, timestamped backup, install, restart.
- **Download EXE** button fetches the prebuilt `PhoneRemote.exe` from the latest GitHub release (`/api/update/download-exe`). Running as an EXE, it can swap the new build in place and relaunch.
- Update source is configurable (`update_repo`, default `Henon5/hmm`); HTTPS-only downloads with size caps and a `VERSION` sanity check before anything is installed.
- CLI: `--check-update`, `--update`. `GetUpdate.bat` now pulls from GitHub and rebuilds the EXE for you.
- New `.github/workflows/build-exe.yml`: builds `PhoneRemote.exe` on GitHub's Windows runners on every push, and attaches it to the Release when you push a `v*` tag.
- New `VERSION` file (source of truth for update checks).
- Manual paste-an-update is still available, now under *Advanced*.

### Reliability
- Settings/history/log paths can be overridden (`PHONEREMOTE_SETTINGS_FILE`, …) — the test suite uses this so it can never write to your real settings.
- In-app restart after an update is now a real restart (detached helper) instead of relying on a fragile batch file.
- Test suite grown to 73 tests (trusted-device auth, hashing, revocation, updater guards, end-to-end update flow).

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
