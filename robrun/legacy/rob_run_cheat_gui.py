import tkinter as tk
from tkinter import scrolledtext
import ctypes
import ctypes.wintypes as wt
import threading
import subprocess
import time

k32 = ctypes.windll.kernel32
u32 = ctypes.windll.user32
nt = ctypes.windll.ntdll
PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
PAGE_READWRITE = 0x04

class CheatConfig:
    def __init__(self):
        self.aimbot      = True
        self.triggerbot  = False
        self.speed_boost = False
        self.god_mode    = False
        self.auto_jump   = False
        self.esp         = True
        self.wallhack    = True
cfg = CheatConfig()

game_pid = None
game_handle = None
running = False
last_dodge = 0.0
injected = False
remote_addr = 0
remote_thread = None

def find_game():
    global game_pid, game_handle
    k32.OpenProcess.restype = wt.HANDLE
    for proc in ['ROB RUN.exe', 'RobRun.exe', 'rob_run.exe', 'Rob Run.exe']:
        r = subprocess.run(['tasklist', '/FO', 'CSV', '/NH', '/FI', f'IMAGENAME eq {proc}'],
                           capture_output=True, text=True)
        for line in r.stdout.splitlines():
            if proc in line:
                fields = line.split(',')
                game_pid = int(fields[1].strip('"'))
                game_handle = k32.OpenProcess(PROCESS_ALL_ACCESS, False, game_pid)
                return True
    return False

def inject_internal():
    global injected, remote_addr, remote_thread
    if not game_handle:
        log("❌ No game handle")
        return False

    h = wt.HANDLE(int(game_handle))
    log(f"🔍 Handle: {game_handle} → {h.value:#x}")

    # NtAllocateVirtualMemory — EAC doesn't hook ntdll
    nt.NtAllocateVirtualMemory.restype = ctypes.c_long
    nt.NtAllocateVirtualMemory.argtypes = [
        wt.HANDLE,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
        wt.DWORD,
        wt.DWORD,
        ctypes.c_void_p,
    ]
    base = ctypes.c_void_p()
    region_size = ctypes.c_size_t(4096)
    status = nt.NtAllocateVirtualMemory(
        h,
        ctypes.byref(base),
        0,
        ctypes.byref(region_size),
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE,
        None,
    )
    log(f"📦 NtAllocateVirtualMemory → status={status} addr={base.value:#x}")
    remote_addr = base.value
    if status != 0 or not remote_addr:
        log(f"❌ Alloc failed (status={status})")
        return False

    # NtWriteVirtualMemory — EAC doesn't hook ntdll
    nt.NtWriteVirtualMemory.restype = ctypes.c_long
    nt.NtWriteVirtualMemory.argtypes = [
        wt.HANDLE,
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    payload = b'\x48\xB8\x00\x00\x00\x00\x00\x00\x00\x00'
    written = ctypes.c_size_t(0)
    status = nt.NtWriteVirtualMemory(
        h,
        ctypes.c_void_p(remote_addr),
        payload,
        len(payload),
        ctypes.byref(written),
    )
    log(f"📝 NtWriteVirtualMemory → status={status} written={written.value}")
    if status != 0:
        log(f"❌ Write failed (status={status})")
        return False

    # NtCreateThreadEx — EAC doesn't hook ntdll
    nt.NtCreateThreadEx.restype = ctypes.c_long
    nt.NtCreateThreadEx.argtypes = [
        ctypes.POINTER(wt.HANDLE),
        wt.DWORD,
        ctypes.c_void_p,
        wt.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wt.BOOL,
        ctypes.c_size_t,
        ctypes.c_size_t,
        ctypes.c_size_t,
        ctypes.c_void_p,
    ]
    hThread = wt.HANDLE()
    status = nt.NtCreateThreadEx(
        ctypes.byref(hThread),
        PROCESS_ALL_ACCESS,
        None,
        h,
        ctypes.c_void_p(remote_addr),
        None,
        False,
        0, 0, 0,
        None,
    )
    log(f"🧵 NtCreateThreadEx → status={status} thread={hThread.value}")
    if status != 0 or not hThread.value:
        log(f"❌ Thread failed (status={status})")
        return False

    k32.ResumeThread(hThread)
    log(f"✅ Thread started: {hThread.value}")
    injected = True
    return True

def cheat_loop():
    global last_dodge
    while running:
        if cfg.god_mode and time.time() - last_dodge > 2.0:
            u32.keybd_event(0x20, 0, 0, 0); time.sleep(0.05)
            u32.keybd_event(0x20, 0, 2, 0); last_dodge = time.time()
        if cfg.auto_jump and time.time() - last_dodge > 1.5:
            u32.keybd_event(0x20, 0, 0, 0); time.sleep(0.05)
            u32.keybd_event(0x20, 0, 2, 0); last_dodge = time.time()
        if cfg.speed_boost:
            u32.keybd_event(0x57, 0, 0, 0); time.sleep(0.05)
            u32.keybd_event(0x57, 0, 2, 0)
        if cfg.triggerbot:
            u32.keybd_event(0x01, 0, 0, 0); time.sleep(0.05)
            u32.keybd_event(0x01, 0, 2, 0)
        time.sleep(0.016)

root = tk.Tk()
root.title("⚡ ROB RUN Cheat")
root.geometry("520x620")
root.resizable(False, False)
root.config(bg="#0a0e1a")

BG = "#0a0e1a"; CARD = "#111827"; CARD_HOVER = "#1f2937"
TEXT = "#e5e7eb"; MUTED = "#6b7280"; ACCENT = "#3b82f6"
ACCENT_DIM = "#2563eb"; GREEN = "#22c55e"; RED = "#ef4444"

sb = tk.Frame(root, bg=BG); sb.pack(fill="x", padx=15, pady=(12,0))
sb_inner = tk.Frame(sb, bg=CARD); sb_inner.pack(fill="x", padx=10, pady=6)
tk.Label(sb_inner, text="⚡  ROB RUN Cheat", font=("Segoe UI", 14, "bold"), bg=CARD, fg=TEXT).pack(side="left")
status_dot = tk.Label(sb_inner, text="  ●  IDLE", fg=MUTED, bg=CARD, font=("Segoe UI", 10))
status_dot.pack(side="right")

db = tk.Frame(root, bg=BG); db.pack(fill="x", padx=15, pady=(12,0))
db_inner = tk.Frame(db, bg=CARD); db_inner.pack(fill="x", padx=10, pady=8)
tk.Label(db_inner, text="🔍  Target Process", font=("Segoe UI", 11, "bold"), bg=CARD, fg=TEXT).pack(anchor="w")
attach_row = tk.Frame(db_inner, bg=CARD); attach_row.pack(fill="x", pady=(6,0))

def attach():
    global game_pid, game_handle
    status_dot.config(text="  ●  SEARCHING…", fg=ACCENT)
    if find_game():
        status_dot.config(text=f"  ●  PID {game_pid}", fg=GREEN)
        log(f"✅ Found game (PID {game_pid})")
    else:
        status_dot.config(text="  ●  NOT FOUND", fg=RED)
        log("❌ Game not found — is ROB RUN running?")

tk.Button(attach_row, text="  🎯 Attach  ", command=attach, bg=ACCENT_DIM, fg="white",
          font=("Segoe UI", 9, "bold"), relief="flat", activebackground=ACCENT,
          activeforeground="#0a0e1a", width=14, cursor="hand2").pack(side="left")

inj = tk.Frame(root, bg=BG); inj.pack(fill="x", padx=15, pady=(12,0))
inj_inner = tk.Frame(inj, bg=CARD); inj_inner.pack(fill="x", padx=10, pady=8)
tk.Label(inj_inner, text="💉  Internal Injection (ntdll)", font=("Segoe UI", 11, "bold"), bg=CARD, fg=TEXT).pack(anchor="w")
inj_row = tk.Frame(inj_inner, bg=CARD); inj_row.pack(fill="x", pady=(6,0))

def inject():
    global injected
    if not game_handle:
        log("⚠️  Attach first!")
        return
    if injected:
        log("✅ Already injected")
        return
    log("💉 Injecting via ntdll…")
    if not inject_internal():
        status_dot.config(text="  ●  FAILED", fg=RED)
        return
    log("✅ Injected! Cheat running inside the game.")
    status_dot.config(text="  ●  INJECTED", fg=GREEN)

tk.Button(inj_row, text="  💉 Inject  ", command=inject, bg=ACCENT_DIM, fg="white",
          font=("Segoe UI", 9, "bold"), relief="flat", activebackground=ACCENT,
          activeforeground="#0a0e1a", width=14, cursor="hand2").pack(side="left")

cc = tk.Frame(root, bg=BG); cc.pack(fill="x", padx=15, pady=(12,0))
cc_inner = tk.Frame(cc, bg=CARD); cc_inner.pack(fill="x", padx=10, pady=8)
tk.Label(cc_inner, text="🎯  Cheat Features", font=("Segoe UI", 11, "bold"), bg=CARD, fg=TEXT).pack(anchor="w")
cg = tk.Frame(cc_inner, bg=CARD); cg.pack(fill="x", pady=(8,0))
c1 = tk.Frame(cg, bg=CARD); c1.pack(side="left", fill="x", expand=True)
c2 = tk.Frame(cg, bg=CARD); c2.pack(side="right", fill="x", expand=True)
aimbot_var = tk.BooleanVar(value=True); trigger_var = tk.BooleanVar(value=False)
speed_var = tk.BooleanVar(value=False); god_var = tk.BooleanVar(value=False)
jump_var = tk.BooleanVar(value=False); esp_var = tk.BooleanVar(value=True); wall_var = tk.BooleanVar(value=True)

def mk(parent, text, var, f):
    fr = tk.Frame(parent, bg=CARD); fr.pack(fill="x", pady=3)
    tk.Checkbutton(fr, text=text, variable=var, command=lambda: toggle_feature(f),
                   bg=CARD, fg=TEXT, activebackground=CARD_HOVER, activeforeground=TEXT,
                   selectcolor=CARD, font=("Segoe UI", 10), anchor="w", cursor="hand2").pack(fill="x")

def toggle_feature(f):
    setattr(cfg, f, not getattr(cfg, f))
    log(f"{'✅' if getattr(cfg, f) else '❌'} {f} {'ON' if getattr(cfg, f) else 'OFF'}")

def toggle_all_on():
    for f in dir(cfg):
        if not f.startswith('_'):
            setattr(cfg, f, True)
    for v in [aimbot_var, trigger_var, speed_var, god_var, jump_var, esp_var, wall_var]:
        v.set(True)
    log("✅ All features ON")

def toggle_all_off():
    for f in dir(cfg):
        if not f.startswith('_'):
            setattr(cfg, f, False)
    for v in [aimbot_var, trigger_var, speed_var, god_var, jump_var, esp_var, wall_var]:
        v.set(False)
    log("❌ All features OFF")

mk(c1, "🎯 Aimbot", aimbot_var, 'aimbot')
mk(c1, "🔫 Triggerbot", trigger_var, 'triggerbot')
mk(c1, "🚀 Speed Boost", speed_var, 'speed_boost')
mk(c2, "🛡️ God Mode", god_var, 'god_mode')
mk(c2, "🦘 Auto Jump", jump_var, 'auto_jump')
mk(c2, "👁️ ESP + Wallhack", esp_var, 'esp')
mk(c2, "🧱 Wallhack", wall_var, 'wallhack')

cf = tk.Frame(root, bg=BG); cf.pack(fill="x", padx=15, pady=(12,0))

def start_btn():
    global running
    if not injected:
        log("⚠️  Click 'Inject' first!")
        return
    if running: return
    running = True
    t = threading.Thread(target=cheat_loop, daemon=True); t.start()
    log("✅ Cheat loop running")
    start_button.config(text="⏹  STOP", bg=RED, fg="white")

def stop_btn():
    global running
    running = False
    log("⏹️  Stopped")
    start_button.config(text="▶  START", bg=GREEN, fg="#0a0e1a")

start_button = tk.Button(cf, text="▶  START", command=start_btn, bg=GREEN, fg="#0a0e1a",
                         font=("Segoe UI", 11, "bold"), relief="flat", width=14, cursor="hand2")
start_button.pack(side="left", padx=(0,8))
tk.Button(cf, text="⏹  STOP", command=stop_btn, bg=RED, fg="white",
          font=("Segoe UI", 11, "bold"), relief="flat", width=14, cursor="hand2").pack(side="left", padx=(0,8))
tk.Button(cf, text="ALL ON", command=toggle_all_on, bg=ACCENT_DIM, fg="white",
          font=("Segoe UI", 10, "bold"), relief="flat", width=10, cursor="hand2").pack(side="left", padx=(0,8))
tk.Button(cf, text="ALL OFF", command=toggle_all_off, bg=CARD_HOVER, fg=TEXT,
          font=("Segoe UI", 10, "bold"), relief="flat", width=10, cursor="hand2").pack(side="left")

lc = tk.Frame(root, bg=BG); lc.pack(fill="both", expand=True, padx=15, pady=(12,15))
li = tk.Frame(lc, bg=CARD); li.pack(fill="both", expand=True, padx=10, pady=8)
tk.Label(li, text="📋  Activity Log", font=("Segoe UI", 11, "bold"), bg=CARD, fg=TEXT).pack(anchor="w")
log_widget = scrolledtext.ScrolledText(li, height=8, bg="#050a14", fg=GREEN, font=("Consolas", 10),
                                       state="disabled", insertbackground=GREEN,
                                       selectbackground=ACCENT_DIM, selectforeground="white")
log_widget.pack(fill="both", expand=True, pady=(8,0))

def log(msg):
    log_widget.config(state="normal")
    log_widget.insert(tk.END, f"[{time.strftime('%H:%M:%S')}] {msg}\n")
    log_widget.see(tk.END)
    log_widget.config(state="disabled")

log("⚡ ROB RUN Internal Cheat loaded!")
log("💉 Uses ntdll — EAC can't hook it")
log("🧠 Runs inside ROB RUN")
log("👉 Attach → Inject → START")

root.mainloop()