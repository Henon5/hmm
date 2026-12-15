import sys,os,threading,socket,time,random,io,base64,subprocess,json,datetime,ctypes

VERSION="5.0"
APP_DIR=os.path.dirname(os.path.abspath(sys.executable if getattr(sys,'frozen',False) else __file__))
SETTINGS_FILE=os.path.join(APP_DIR,"PhoneRemote_settings.json")
HISTORY_FILE=os.path.join(APP_DIR,"PhoneRemote_history.txt")

DEFAULT_SETTINGS={
    "auto_start":True,"auto_connect":True,"background_mode":True,
    "allow_remote":True,"allow_local":True,"screen_mirror":True,
    "save_history":True,"pin":"","resolution":"480p"
}

def load_settings():
    try:
        with open(SETTINGS_FILE,'r') as f:
            s=json.load(f)
            for k,v in DEFAULT_SETTINGS.items():
                if k not in s: s[k]=v
            return s
    except:
        save_settings(DEFAULT_SETTINGS)
        return DEFAULT_SETTINGS.copy()

def save_settings(s):
    try:
        with open(SETTINGS_FILE,'w') as f: json.dump(s,f,indent=2)
    except: pass

settings=load_settings()

def ensure_admin():
    try:
        if not ctypes.windll.shell32.IsUserAnAdmin():
            ctypes.windll.shell32.ShellExecuteW(None,"runas",sys.executable," ".join(sys.argv),None,1)
            sys.exit(0)
    except: pass
ensure_admin()

try:
    subprocess.run(['netsh','advfirewall','firewall','add','rule',
        'name=PhoneRemote','dir=in','action=allow','protocol=TCP','localport=5000'],
        capture_output=True,creationflags=0x08000000)
except: pass

def set_auto_start(enable):
    try:
        import winreg
        key=winreg.OpenKey(winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",0,winreg.KEY_ALL_ACCESS)
        exe=sys.executable if getattr(sys,'frozen',False) else os.path.abspath(__file__)
        if enable:
            winreg.SetValueEx(key,"PhoneRemote",0,winreg.REG_SZ,f'"{exe}"')
        else:
            try: winreg.DeleteValue(key,"PhoneRemote")
            except: pass
        winreg.CloseKey(key)
    except: pass

if settings["auto_start"]: set_auto_start(True)

# ===== IMPORTS =====
from flask import Flask,request,render_template_string,jsonify,send_file
from pynput.keyboard import Controller,Key
from pynput.mouse import Controller as MC,Button

HAS_SCREEN=False
try:
    import mss
    from PIL import Image,ImageDraw
    HAS_SCREEN=True
except: pass

app=Flask(__name__)
kb=Controller()
mouse=MC()
PIN=settings.get("pin","") or str(random.randint(100000,999999))
settings["pin"]=PIN; save_settings(settings)
SRES=(1920,1080)
ICON_BYTES=None
SERVER_IP='127.0.0.1'
connected_devices=set()
device_lock=threading.Lock()
connection_status="starting"
history_lock=threading.Lock()

RES_MAP={"480p":(854,480),"720p":(1280,720),"768p":(1366,768),"1080p":(1920,1080)}
RES_QUAL={"480p":45,"720p":55,"768p":55,"1080p":65}

if HAS_SCREEN:
    try:
        with mss.mss() as sct:
            SRES=(sct.monitors[1]['width'],sct.monitors[1]['height'])
    except: pass
    try:
        img=Image.new('RGB',(192,192),'#0a0a0a')
        d=ImageDraw.Draw(img)
        d.rounded_rectangle([16,40,176,152],radius=18,fill='#00ff88')
        d.rounded_rectangle([28,55,164,137],radius=10,fill='#000')
        buf=io.BytesIO(); img.save(buf,format='PNG')
        ICON_BYTES=buf.getvalue()
    except: pass

SK={
    'enter':Key.enter,'backspace':Key.backspace,'tab':Key.tab,
    'esc':Key.esc,'space':Key.space,'up':Key.up,'down':Key.down,
    'left':Key.left,'right':Key.right,'delete':Key.delete,
    'f1':Key.f1,'f2':Key.f2,'f3':Key.f3,'f4':Key.f4,
    'f5':Key.f5,'f6':Key.f6,'f7':Key.f7,'f8':Key.f8,
    'f9':Key.f9,'f10':Key.f10,'f11':Key.f11,'f12':Key.f12,
    'home':Key.home,'end':Key.end,'pgup':Key.page_up,'pgdn':Key.page_down,'insert':Key.insert,
}
CB={
    'win':[Key.cmd],'win_d':[Key.cmd,'d'],'win_e':[Key.cmd,'e'],
    'win_l':[Key.cmd,'l'],'win_r':[Key.cmd,'r'],'win_tab':[Key.cmd,Key.tab],
    'win_i':[Key.cmd,'i'],'win_s':[Key.cmd,Key.shift,'s'],
    'win_a':[Key.cmd,'a'],'win_v':[Key.cmd,'v'],
    'alt_tab':[Key.alt,Key.tab],'alt_f4':[Key.alt,Key.f4],
    'ctrl_c':[Key.ctrl,'c'],'ctrl_v':[Key.ctrl,'v'],'ctrl_z':[Key.ctrl,'z'],
    'ctrl_a':[Key.ctrl,'a'],'ctrl_s':[Key.ctrl,'s'],'ctrl_x':[Key.ctrl,'x'],
    'ctrl_y':[Key.ctrl,'y'],'ctrl_w':[Key.ctrl,'w'],'ctrl_t':[Key.ctrl,'t'],
    'ctrl_n':[Key.ctrl,'n'],'ctrl_f':[Key.ctrl,'f'],'ctrl_p':[Key.ctrl,'p'],
    'ctrl_shift_esc':[Key.ctrl,Key.shift,Key.esc],
}
MK={
    'play':Key.media_play_pause,'volup':Key.media_volume_up,
    'voldn':Key.media_volume_down,'mute':Key.media_volume_mute,
    'next':Key.media_next,'prev':Key.media_previous,
}

def get_ip():
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        s.connect(('10.255.255.255',1)); ip=s.getsockname()[0]; s.close()
        if ip.startswith('127.'): raise Exception
        return ip
    except:
        try:
            for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
                if not ip.startswith('127.'): return ip
        except: pass
        return '127.0.0.1'

def has_internet():
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        s.settimeout(2); s.connect(('8.8.8.8',80)); s.close(); return True
    except: return False

def is_local_client():
    try:
        c=request.remote_addr or ''
        if c.startswith('127.'): return True
        return c.split('.')[:2]==SERVER_IP.split('.')[:2]
    except: return False

def do_combo(n):
    ks=CB.get(n,[])
    if not ks: return
    for k in ks: kb.press(k)
    time.sleep(0.03)
    for k in reversed(ks): kb.release(k)

def launch_app(a):
    kb.press(Key.cmd); kb.press('r')
    kb.release('r'); kb.release(Key.cmd)
    time.sleep(0.3); kb.type(a); time.sleep(0.1)
    kb.press(Key.enter); kb.release(Key.enter)

# ===== INSTANT PASTE VIA CLIPBOARD =====
def instant_paste(text):
    if not text: return
    try:
        # Use PowerShell Set-Clipboard for full Unicode support
        ps=f'Set-Clipboard -Value {repr(text)}'
        subprocess.run(['powershell','-NoProfile','-Command',ps],
            capture_output=True,creationflags=0x08000000,timeout=5)
        time.sleep(0.03)
        kb.press(Key.ctrl); kb.press('v')
        time.sleep(0.02)
        kb.release('v'); kb.release(Key.ctrl)
    except:
        # Fallback to slow type
        try: kb.type(text)
        except: pass

def cap_screen():
    if not HAS_SCREEN or not settings.get("screen_mirror",True): return None
    try:
        res=settings.get("resolution","480p")
        size=RES_MAP.get(res,(854,480))
        qual=RES_QUAL.get(res,45)
        with mss.mss() as sct:
            img=sct.grab(sct.monitors[1])
            p=Image.frombytes('RGB',img.size,img.bgra,'raw','BGRX')
            p.thumbnail(size)
            b=io.BytesIO(); p.save(b,format='JPEG',quality=qual)
            return base64.b64encode(b.getvalue()).decode()
    except: return None

def save_history(text,action="typed"):
    if not settings.get("save_history",True): return
    try:
        ts=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with history_lock:
            with open(HISTORY_FILE,'a',encoding='utf-8') as f:
                f.write(f"[{ts}] [{action}] {text}\n")
    except: pass

def get_history(limit=200):
    try:
        with history_lock:
            if not os.path.exists(HISTORY_FILE): return []
            with open(HISTORY_FILE,'r',encoding='utf-8') as f:
                lines=f.readlines()
            return [l.strip() for l in lines[-limit:] if l.strip()]
    except: return []

def monitor_connection():
    global connection_status
    while True:
        try:
            if has_internet(): connection_status="internet"
            elif get_ip()!='127.0.0.1': connection_status="local"
            else: connection_status="offline"
        except: connection_status="offline"
        time.sleep(10)

MANIFEST={"name":"PC Remote","short_name":"PC Remote","start_url":"/",
    "display":"standalone","background_color":"#000","theme_color":"#00ff88",
    "orientation":"any",
    "icons":[{"src":"/icon-192.png","sizes":"192x192","type":"image/png","purpose":"any maskable"}]}
SW_JS="""const C='pcr-v6';self.addEventListener('install',e=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(clients.claim()));
self.addEventListener('fetch',e=>{if(e.request.url.includes('/api/'))return;
e.respondWith(fetch(e.request).then(r=>{const c=r.clone();caches.open(C).then(ca=>ca.put(e.request,c));return r}).catch(()=>caches.match(e.request)))});"""

HTML=r"""<!DOCTYPE html><html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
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
#pinB{margin-top:12px;padding:14px 40px;font-size:17px;border:none;border-radius:10px;background:#00ff88;color:#000;font-weight:bold}
#pinE{color:#ff3b30;margin-top:8px;display:none}
#main{display:none}
#mir{width:100%;background:#111;position:relative;border-bottom:2px solid #00ff88;min-height:60px;overflow:hidden}
#sImg{width:100%;display:block;transition:all .3s}
#mLbl{position:absolute;top:4px;left:6px;background:#000a;padding:2px 6px;border-radius:4px;font-size:10px;color:#00ff88;z-index:2}
#mTap{position:absolute;bottom:4px;right:6px;background:#000a;padding:2px 6px;border-radius:4px;font-size:10px;color:#ff9500;z-index:2}
#mFps{position:absolute;top:4px;right:6px;background:#000a;padding:2px 6px;border-radius:4px;font-size:9px;color:#555;z-index:2}
#mFull{position:absolute;bottom:4px;left:6px;background:#000a;padding:4px 8px;border-radius:4px;font-size:12px;color:#007aff;z-index:2;cursor:pointer;border:none}
#noS{padding:20px;text-align:center;color:#555;font-size:12px;display:none}
#ctrl{padding:8px 10px 30px}
textarea{width:100%;height:50px;font-size:17px;padding:8px;border-radius:10px;border:1px solid #333;background:#1a1a1a;color:#fff;outline:none;resize:none}
.b{padding:10px 3px;border:none;border-radius:8px;font-size:11px;font-weight:600;cursor:pointer;text-align:center}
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
.startB{width:100%;padding:14px;font-size:18px;background:linear-gradient(90deg,#007aff,#00ff88);color:#fff;border:none;border-radius:12px;font-weight:bold}
label{font-size:11px;color:#777}
#liveBadge{display:none;background:#ff3b30;color:#fff;padding:2px 8px;border-radius:4px;font-size:10px;font-weight:bold;animation:pulse 1.5s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.5}}
.tabs{display:flex;gap:0;margin-top:8px;border-radius:10px;overflow:hidden;border:1px solid #333}
.tab{flex:1;padding:10px;text-align:center;font-size:12px;font-weight:bold;background:#1a1a1a;color:#888;border:none;cursor:pointer}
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
#installBox button{padding:12px 24px;background:#00ff88;color:#000;border:none;border-radius:8px;font-weight:bold;font-size:14px;margin-top:6px}
.iosH{font-size:11px;color:#aaa;margin-top:4px}
/* FULLSCREEN MIRROR */
#fullScreen{display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:#000;z-index:9999;flex-direction:column}
#fullScreen.show{display:flex}
#fsImg{width:100%;height:100%;object-fit:contain}
#fsClose{position:absolute;top:10px;right:10px;background:#ff3b30;color:#fff;border:none;padding:10px 20px;border-radius:8px;font-size:16px;font-weight:bold;z-index:10000}
#fsLbl{position:absolute;top:10px;left:10px;color:#00ff88;font-size:12px;z-index:10000;background:#000a;padding:4px 8px;border-radius:4px}
</style></head><body>

<div id="pinS">
<h1>🔐 PC Remote</h1>
<p>Enter 6-digit PIN from PC<br>iPhone · Android · iPad · Tablets</p>
<input id="pinI" type="tel" maxlength="6" placeholder="------" inputmode="numeric" autocomplete="off">
<button id="pinB" onclick="chkPin()">CONNECT</button>
<p id="pinE">❌ Wrong PIN!</p>
</div>

<div id="main">
<div id="mir">
<div id="mLbl">🖥️ PC Screen</div>
<div id="mFps">--</div>
<button id="mFull" onclick="goFull()">⛶ Full</button>
<div id="mTap">👆 Tap to click</div>
<img id="sImg" src="">
<div id="noS">Screen loading...</div>
</div>
<div id="ctrl">

<div class="tabs">
<button class="tab active" onclick="switchTab('kb',this)">⌨️ Keyboard</button>
<button class="tab" onclick="switchTab('hist',this)">📜 History</button>
<button class="tab" onclick="switchTab('set',this)">⚙️ Settings</button>
</div>

<!-- KEYBOARD TAB -->
<div id="tab-kb" class="tabPage active">
<textarea id="t" placeholder="Type or use phone mic 🎤"></textarea>
<div class="row">
<button class="b g" style="flex:2" onclick="sendT()">SEND TO PC ➤</button>
<button class="b wh" style="flex:0.6" onclick="sendEnter()">⏎</button>
<button class="b gr" onclick="clr()">✕</button>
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

<div class="sec"><button class="startB" onclick="cb('win')">⊞ START / WINDOWS</button></div>
<div class="sec"><h3>🪟 Windows</h3><div class="gd">
<button class="b bl" onclick="cb('win_d')">⊞D Desktop</button>
<button class="b bl" onclick="cb('win_e')">⊞E Files</button>
<button class="b bl" onclick="cb('win_l')">⊞L Lock</button>
<button class="b bl" onclick="cb('win_r')">⊞R Run</button>
<button class="b bl" onclick="cb('win_tab')">⊞Tab Tasks</button>
<button class="b bl" onclick="cb('win_i')">⊞I Settings</button>
<button class="b bl" onclick="cb('win_s')">⊞⇧S Snip</button>
<button class="b bl" onclick="cb('win_a')">⊞A Notif</button>
</div></div>
<div class="sec"><h3>🚀 Open Apps</h3><div class="gd">
<button class="b t" onclick="la('cmd')">CMD</button>
<button class="b t" onclick="la('powershell')">PowerShell</button>
<button class="b t" onclick="la('notepad')">Notepad</button>
<button class="b t" onclick="la('calc')">Calc</button>
<button class="b t" onclick="la('mspaint')">Paint</button>
<button class="b t" onclick="la('explorer')">Files</button>
<button class="b t" onclick="la('taskmgr')">TaskMgr</button>
<button class="b t" onclick="la('chrome')">Chrome</button>
</div></div>
<div class="sec"><h3>🪟 Tabs</h3><div class="gd">
<button class="b p" onclick="cb('alt_tab')">Alt+Tab</button>
<button class="b p" onclick="cb('alt_f4')">Alt+F4</button>
<button class="b p" onclick="cb('ctrl_w')">Ctrl+W</button>
<button class="b p" onclick="cb('ctrl_t')">Ctrl+T</button>
</div></div>
<div class="sec"><h3>✏️ Edit</h3><div class="gd">
<button class="b o" onclick="cb('ctrl_c')">Copy</button>
<button class="b o" onclick="cb('ctrl_v')">Paste</button>
<button class="b o" onclick="cb('ctrl_x')">Cut</button>
<button class="b o" onclick="cb('ctrl_z')">Undo</button>
<button class="b o" onclick="cb('ctrl_y')">Redo</button>
<button class="b o" onclick="cb('ctrl_a')">SelAll</button>
<button class="b o" onclick="cb('ctrl_s')">Save</button>
<button class="b o" onclick="cb('ctrl_f')">Find</button>
</div></div>
<div class="sec"><h3>⬆️ Navigation</h3>
<div style="display:grid;grid-template-columns:repeat(3,52px);gap:4px;justify-content:center">
<div></div><button class="b gr" onclick="ky('up')">▲</button><div></div>
<button class="b gr" onclick="ky('left')">◀</button>
<button class="b gr" onclick="ky('down')">▼</button>
<button class="b gr" onclick="ky('right')">▶</button>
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
<div class="sec"><h3>🎵 Media</h3><div class="gd">
<button class="b pk" onclick="md('prev')">⏮</button>
<button class="b pk" onclick="md('play')">⏯</button>
<button class="b pk" onclick="md('next')">⏭</button>
<button class="b pk" onclick="md('mute')">🔇</button>
<button class="b pk" onclick="md('voldn')">🔉</button>
<button class="b pk" onclick="md('volup')">🔊</button>
</div></div>
<div class="sec"><h3>⚡ Custom</h3><div class="row">
<select id="m1" style="flex:1;padding:8px;border-radius:8px;background:#1a1a1a;color:#fff;border:1px solid #444;font-size:13px"><option value="">None</option><option value="ctrl">Ctrl</option><option value="alt">Alt</option><option value="win">Win</option><option value="shift">Shift</option></select>
<select id="m2" style="flex:1;padding:8px;border-radius:8px;background:#1a1a1a;color:#fff;border:1px solid #444;font-size:13px"><option value="">None</option><option value="ctrl">Ctrl</option><option value="alt">Alt</option><option value="win">Win</option><option value="shift">Shift</option></select>
<input id="ck" placeholder="Key" maxlength="1" style="flex:1;padding:8px;border-radius:8px;background:#1a1a1a;color:#fff;border:1px solid #444;text-align:center;font-size:16px">
<button class="b g" onclick="cGo()">GO</button>
</div></div>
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
</div>
<div class="sec"><h3>🔄 Update System</h3>
<p style="font-size:11px;color:#888">Paste new Python code below and tap Apply. App will update and restart. No CMD needed.</p>
<textarea id="updateCode" placeholder="Paste new PhoneRemote.py code here..." style="height:120px;font-size:12px;font-family:monospace"></textarea>
<div class="row">
<button class="b g" onclick="applyUpdate()">Apply Update</button>
<button class="b gr" onclick="document.getElementById('updateCode').value=''">Clear</button>
</div>
<p id="updateStatus" style="font-size:11px;color:#ff9500;margin-top:4px"></p>
</div>
</div>

<p class="st" id="st">Connected ✓</p>
</div></div>

<!-- FULLSCREEN MIRROR -->
<div id="fullScreen">
<div id="fsLbl">🖥️ Full Screen · Tap to click · Pinch to zoom</div>
<button id="fsClose" onclick="closeFull()">✕ Close</button>
<img id="fsImg" src="">
</div>

<script>
let ok=false,ls='',lt=null,scrT=null,deferredPrompt=null,fc=0,ft=Date.now(),isFull=false,fsT=null;

window.addEventListener('beforeinstallprompt',e=>{e.preventDefault();deferredPrompt=e;document.getElementById('installBox').style.display='block'});
function doInstall(){if(!deferredPrompt)return;deferredPrompt.prompt();deferredPrompt.userChoice.then(r=>{if(r.outcome==='accepted')document.getElementById('installBox').style.display='none';deferredPrompt=null})}
if(/iPhone|iPad|iPod/.test(navigator.userAgent)){document.getElementById('installBox').style.display='block';document.getElementById('installBtn').style.display='none';document.getElementById('iosHint').style.display='block'}

function switchTab(t,btn){
    document.querySelectorAll('.tab').forEach(b=>b.classList.remove('active'));
    document.querySelectorAll('.tabPage').forEach(p=>p.classList.remove('active'));
    document.getElementById('tab-'+t).classList.add('active');
    btn.classList.add('active');
    if(t==='hist')loadHist();
    if(t==='set')loadSettings();
}

function chkPin(){
    fetch('/api/pin',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pin:document.getElementById('pinI').value})})
    .then(r=>r.json()).then(d=>{if(d.ok)goMain();else{document.getElementById('pinE').style.display='block';document.getElementById('pinI').value=''}})
    .catch(()=>{document.getElementById('pinE').innerText='Cannot reach PC';document.getElementById('pinE').style.display='block'})
}
document.getElementById('pinI').addEventListener('keyup',e=>{if(e.key==='Enter')chkPin()});
fetch('/api/checklocal').then(r=>r.json()).then(d=>{if(d.local)goMain()}).catch(()=>{});

function goMain(){
    ok=true;document.getElementById('pinS').style.display='none';document.getElementById('main').style.display='block';startScr();
}

function P(u,d){if(!ok)return Promise.reject();return fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)}).catch(()=>{document.getElementById('st').innerText='⚠️ Lost!'})}
function G(u){if(!ok)return Promise.reject();return fetch(u).catch(()=>{})}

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

function loadHist(){
    G('/api/history').then(r=>r.json()).then(d=>{
        const c=document.getElementById('histContent');
        if(!d.items||!d.items.length){c.innerHTML='<p style="color:#555;text-align:center">No history yet</p>';return}
        c.innerHTML=d.items.map(i=>{
            const p=i.match(/\[(.*?)\]\s*\[(.*?)\]\s*(.*)/);
            if(!p)return `<div class="histItem"><div class="histText">${i}</div></div>`;
            return `<div class="histItem"><div class="histTime">${p[1]}</div><div class="histAction">${p[2]}</div><div class="histText">${p[3]}</div></div>`;
        }).reverse().join('');
    }).catch(()=>{});
}
function clearHist(){if(!confirm('Delete all?'))return;P('/api/clearhistory',{}).then(()=>loadHist())}

const SETS=[
    {key:'auto_start',label:'Auto-Start with Windows',desc:'Starts when PC turns on'},
    {key:'auto_connect',label:'Auto-Connect Local',desc:'No PIN for local devices'},
    {key:'background_mode',label:'Background Mode',desc:'Runs in tray when closed'},
    {key:'allow_remote',label:'Allow Remote (Internet)',desc:'Internet users need PIN'},
    {key:'allow_local',label:'Allow Local Network',desc:'Hotspot/WiFi users'},
    {key:'screen_mirror',label:'Screen Mirror',desc:'Show PC screen on phone'},
    {key:'save_history',label:'Save History',desc:'Save to notepad file'},
];
function loadSettings(){
    G('/api/settings').then(r=>r.json()).then(d=>{
        document.getElementById('setRows').innerHTML=SETS.map(s=>`
            <div class="setRow"><div><div class="setLabel">${s.label}</div><div class="setDesc">${s.desc}</div></div>
            <label class="toggle"><input type="checkbox" ${d[s.key]?'checked':''} onchange="setSetting('${s.key}',this.checked)"><span class="slider"></span></label></div>`).join('');
        document.getElementById('connInfo').innerHTML=`Status: <b style="color:#00ff88">${d.connection||'--'}</b><br>IP: ${d.ip||'--'}<br>Devices: ${d.devices||0}<br>PIN: ${d.pin||'--'}`;
        document.getElementById('resInfo').innerText='Current: '+(d.resolution||'480p');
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

function startScr(){rScr();scrT=setInterval(rScr,800)}
function rScr(){
    if(!ok)return;
    fetch('/api/screen').then(r=>r.json()).then(d=>{
        if(d.img){
            const src='data:image/jpeg;base64,'+d.img;
            document.getElementById('sImg').src=src;
            document.getElementById('sImg').style.display='block';
            document.getElementById('noS').style.display='none';
            if(isFull)document.getElementById('fsImg').src=src;
            fc++;const now=Date.now();
            if(now-ft>3000){document.getElementById('mFps').innerText=(fc/((now-ft)/1000)).toFixed(1)+' fps';fc=0;ft=now}
        }else{document.getElementById('sImg').style.display='none';document.getElementById('noS').style.display='block'}
    }).catch(()=>{});
}

document.getElementById('sImg').addEventListener('click',function(e){
    const r=this.getBoundingClientRect();
    P('/api/click',{x:parseFloat(((e.clientX-r.left)/r.width*100).toFixed(2)),y:parseFloat(((e.clientY-r.top)/r.height*100).toFixed(2))});
    document.getElementById('st').innerText='👆 Clicked';
});

function goFull(){
    isFull=true;
    document.getElementById('fullScreen').classList.add('show');
    document.getElementById('fsImg').src=document.getElementById('sImg').src;
    document.getElementById('mLbl').innerText='🖥️ '+document.getElementById('mFps').innerText;
}
function closeFull(){isFull=false;document.getElementById('fullScreen').classList.remove('show')}
document.getElementById('fsImg').addEventListener('click',function(e){
    const r=this.getBoundingClientRect();
    P('/api/click',{x:parseFloat(((e.clientX-r.left)/r.width*100).toFixed(2)),y:parseFloat(((e.clientY-r.top)/r.height*100).toFixed(2))});
});

if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js').catch(()=>{});
</script></body></html>"""

# ===== ROUTES =====
@app.route("/")
def index():
    with device_lock: connected_devices.add(request.remote_addr)
    return render_template_string(HTML)
@app.route("/manifest.json")
def manifest(): return jsonify(MANIFEST)
@app.route("/sw.js")
def sw(): return app.response_class(SW_JS,mimetype='application/javascript')
@app.route("/icon-192.png")
def icon():
    if ICON_BYTES: return send_file(io.BytesIO(ICON_BYTES),mimetype='image/png')
    return '',404
@app.route("/api/checklocal")
def api_checklocal():
    local=is_local_client() and settings.get("allow_local",True)
    if local:
        with device_lock: connected_devices.add(request.remote_addr)
    return jsonify(local=local)
@app.route("/api/pin",methods=["POST"])
def api_pin():
    if is_local_client() and settings.get("allow_local",True):
        with device_lock: connected_devices.add(request.remote_addr); return jsonify(ok=True)
    if settings.get("allow_remote",True) and request.get_json().get("pin")==PIN:
        with device_lock: connected_devices.add(request.remote_addr); return jsonify(ok=True)
    return jsonify(ok=False)
@app.route("/api/devices")
def api_devices():
    with device_lock: return jsonify(count=len(connected_devices),status=connection_status)
@app.route("/api/history")
def api_history(): return jsonify(items=get_history())
@app.route("/api/clearhistory",methods=["POST"])
def api_clearhistory():
    try:
        with history_lock: open(HISTORY_FILE,'w').close()
    except: pass
    return jsonify(ok=True)
@app.route("/api/settings")
def api_settings():
    with device_lock: n=len(connected_devices)
    return jsonify(**settings,connection=connection_status,ip=SERVER_IP,devices=n,pin=PIN)
@app.route("/api/setting",methods=["POST"])
def api_setting():
    d=request.get_json(); k,v=d.get("key",""),d.get("value")
    if k in settings and v is not None:
        settings[k]=v; save_settings(settings)
        if k=="auto_start": set_auto_start(v)
    return jsonify(ok=True)
@app.route("/api/type",methods=["POST"])
def api_type():
    t=request.get_json().get("text","")
    if t:
        instant_paste(t)
        save_history(t,"typed")
    return jsonify(ok=True)
@app.route("/api/key",methods=["POST"])
def api_key():
    k=request.get_json().get("key","")
    if k in SK:
        try: kb.press(SK[k]); kb.release(SK[k])
        except: pass
        save_history(k,"key")
    return jsonify(ok=True)
@app.route("/api/combo",methods=["POST"])
def api_combo():
    c=request.get_json().get("combo","")
    try: do_combo(c)
    except: pass
    save_history(c,"combo")
    return jsonify(ok=True)
@app.route("/api/launch",methods=["POST"])
def api_launch():
    a=request.get_json().get("app","")
    if a:
        try: launch_app(a)
        except: pass
        save_history(a,"launch")
    return jsonify(ok=True)
@app.route("/api/media",methods=["POST"])
def api_media():
    m=request.get_json().get("action","")
    if m in MK:
        try: kb.press(MK[m]); kb.release(MK[m])
        except: pass
    return jsonify(ok=True)
@app.route("/api/custom",methods=["POST"])
def api_custom():
    mm={'ctrl':Key.ctrl,'alt':Key.alt,'win':Key.cmd,'shift':Key.shift}
    rs=[]
    for k in request.get_json().get("keys",[]):
        if k in mm: rs.append(mm[k])
        elif len(k)==1: rs.append(k)
        elif k in SK: rs.append(SK[k])
    if rs:
        try:
            for k in rs: kb.press(k)
            time.sleep(0.03)
            for k in reversed(rs): kb.release(k)
        except: pass
    return jsonify(ok=True)
@app.route("/api/click",methods=["POST"])
def api_click():
    d=request.get_json()
    try:
        x=int(SRES[0]*d.get("x",0)/100)
        y=int(SRES[1]*d.get("y",0)/100)
        mouse.position=(x,y); time.sleep(0.02)
        mouse.click(Button.left,1)
    except: pass
    return jsonify(ok=True)
@app.route("/api/screen")
def api_screen(): return jsonify(img=cap_screen())
@app.route("/api/update",methods=["POST"])
def api_update():
    code=request.get_json().get("code","")
    if len(code)<100: return jsonify(ok=False,msg="Code too short")
    try:
        new_py=os.path.join(APP_DIR,"PhoneRemote_new.py")
        with open(new_py,'w',encoding='utf-8') as f: f.write(code)
        bat=os.path.join(APP_DIR,"_auto_update.bat")
        exe=sys.executable if getattr(sys,'frozen',False) else ""
        py_path=os.path.join(os.path.dirname(exe),"..","..","Python312","python.exe") if exe else "python"
        with open(bat,'w') as f:
            f.write('@echo off\ntimeout /t 2 /nobreak >nul\n')
            f.write(f'copy /y "{new_py}" "{os.path.join(APP_DIR,"PhoneRemote.py")}"\n')
            f.write(f'del "{new_py}"\n')
            if exe:
                f.write(f'"{py_path}" -m PyInstaller --onefile --noconsole --name PhoneRemote "{os.path.join(APP_DIR,"PhoneRemote.py")}" --distpath "{APP_DIR}" --workpath "%TEMP%\\prb" --specpath "%TEMP%\\prb" -y 2>nul\n')
            f.write(f'del "%~f0"\n')
            if exe: f.write(f'start "" "{exe}"\n')
        subprocess.Popen([bat],creationflags=0x08000000)
        return jsonify(ok=True,msg="Update applied! Restarting...")
    except Exception as e:
        return jsonify(ok=False,msg=str(e))

def run_flask():
    try:
        from werkzeug.serving import make_server
        srv=make_server('0.0.0.0',5000,app,threaded=True)
        srv.serve_forever()
    except: pass

def run_tray():
    try:
        import pystray
        from PIL import Image as PI
        icon_img=PI.new('RGB',(64,64),'#00ff88')
        d=ImageDraw.Draw(icon_img)
        d.rounded_rectangle([8,16,56,48],radius=6,fill='#000')
        def on_quit(i,_): i.stop(); os._exit(0)
        def on_open(i,_):
            try: import webbrowser; webbrowser.open(f"http://{SERVER_IP}:5000")
            except: pass
        menu=pystray.Menu(
            pystray.MenuItem("Open",on_open),
            pystray.MenuItem(f"PIN: {PIN}",lambda:None,enabled=False),
            pystray.MenuItem("Quit",on_quit))
        pystray.Icon("PR",icon_img,"Phone Remote",menu).run()
    except: pass

if __name__=='__main__':
    SERVER_IP=get_ip()
    url=f"http://{SERVER_IP}:5000"
    threading.Thread(target=monitor_connection,daemon=True).start()
    threading.Thread(target=run_flask,daemon=True).start()
    time.sleep(2)
    if settings.get("background_mode",True):
        threading.Thread(target=run_tray,daemon=True).start()
    import tkinter as tk
    root=tk.Tk()
    root.title(f"Phone Remote v{VERSION}")
    root.geometry("440x460")
    root.configure(bg='#111')
    root.resizable(False,False)
    try: root.attributes('-topmost',True)
    except: pass
    def on_close():
        if settings.get("background_mode",True): root.withdraw()
        else: os._exit(0)
    root.protocol("WM_DELETE_WINDOW",on_close)
    tk.Label(root,text=f"🖥️  Phone Remote v{VERSION}",font=("Arial",16,"bold"),bg='#111',fg='#00ff88').pack(pady=(10,3))
    pf=tk.Frame(root,bg='#1a1a2e',padx=20,pady=8)
    pf.pack(pady=3)
    tk.Label(pf,text=f"🔐  PIN:  {PIN}",font=("Arial",22,"bold"),bg='#1a1a2e',fg='#fff').pack()
    tk.Label(pf,text="(remote users only)",font=("Arial",9),bg='#1a1a2e',fg='#666').pack()
    tk.Label(root,text="✅ Local = auto-connect · No PIN needed",font=("Arial",10,"bold"),bg='#111',fg='#30d158').pack(pady=(4,2))
    tk.Label(root,text="Open on any phone:",font=("Arial",11),bg='#111',fg='#888').pack(pady=(4,2))
    uv=tk.StringVar(value=url)
    tk.Entry(root,textvariable=uv,font=("Arial",13,"bold"),bg='#1a1a1a',fg='#007aff',
        insertbackground='#007aff',relief='flat',bd=5,width=35,justify='center',state='readonly').pack(pady=2)
    def copy_url():
        root.clipboard_clear(); root.clipboard_append(url)
        cb2.config(text="✅ Copied!"); root.after(2000,lambda:cb2.config(text="📋 Copy URL"))
    cb2=tk.Button(root,text="📋 Copy URL",font=("Arial",11,"bold"),bg='#00ff88',fg='#000',relief='flat',padx=20,pady=6,command=copy_url)
    cb2.pack(pady=4)
    tk.Label(root,text="✅ iPhone  ✅ Android  ✅ iPad  ✅ Tablets",font=("Arial",9),bg='#111',fg='#666').pack(pady=2)
    sl=tk.Label(root,text="🟢 Starting...",font=("Arial",9),bg='#111',fg='#30d158')
    sl.pack(pady=2)
    tk.Label(root,text=f"📁 {HISTORY_FILE}",font=("Arial",7),bg='#111',fg='#333').pack()
    tk.Label(root,text="Close = tray · Right-click tray to quit",font=("Arial",8),bg='#111',fg='#444').pack(side='bottom',pady=6)
    def us():
        while True:
            time.sleep(3)
            try:
                with device_lock: n=len(connected_devices)
                ic={"internet":"🌐","local":"📶","offline":"⏳","starting":"🔄"}
                sl.config(text=f"{ic.get(connection_status,'❓')} {connection_status.upper()} · {settings.get('resolution','480p')} · {n} device(s)")
            except: break
    threading.Thread(target=us,daemon=True).start()
    root.mainloop()